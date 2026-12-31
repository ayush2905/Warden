import { createEngine } from "@agent-compliance/core";
import {
  ChainError,
  GasPriceTooHighError,
  PAYMENT_INTENT_TYPES,
  paymentIntentDomain,
  safeTxHash,
  type BlockSearch,
  type SafeDeployment,
  type SafeExecution,
  type SafeSetup,
  type SafeTx,
} from "@agent-compliance/evm";
import { createSigner, localKeyProvider } from "@agent-compliance/signer";
import { keccak256, toHex, type Address, type Hex } from "viem";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { inject } from "vitest";
import { createAdmin } from "../../src/admin.js";
import { createIdentity } from "../../src/console/identity.js";
import { createOnboarding } from "../../src/console/onboarding.js";
import { createPolicyChanges } from "../../src/console/policy-changes.js";
import { createSweeper } from "../../src/jobs.js";
import type { EmailMessage, EmailPort } from "../../src/notifications.js";
import { createPool } from "../../src/db.js";
import { createHttpApp } from "../../src/http.js";
import { PostgresApprovalLedger } from "../../src/ledger.js";
import { migrate } from "../../src/migrations.js";
import type { ChainPort } from "../../src/ports.js";
import { createSanctionsList } from "../../src/sanctions-list.js";
import type { ScreeningPort } from "../../src/screening.js";
import { createPaymentService, engineConfigFor, type IntentView } from "../../src/service.js";
import { createDatabase } from "./postgres.js";
import { sdnXml } from "./sdn.js";

/** Deterministic TEST-ONLY keys. */
export const testKey = (label: string): Hex => keccak256(toHex(`agent-compliance-api-test:${label}`));
const addressOf = (label: string) => privateKeyToAccount(testKey(label)).address.toLowerCase() as Address;

export const CHAIN_ID = 84532;
export const ORIGIN = "http://localhost:8787";
export const USDC = "0x036cbd53842c5426634e7929541ec2318f3dcf7e" as Address;
export const usdc = (whole: number) => BigInt(whole) * 1_000_000n;

export const actors = {
  agent: privateKeyToAccount(testKey("agent")),
  engine: privateKeyToAccount(testKey("engine")),
  backup: privateKeyToAccount(testKey("backup")),
  stranger: privateKeyToAccount(testKey("stranger")),
  northwind: addressOf("northwind"),
  contoso: addressOf("contoso"),
  unknown: addressOf("unknown"),
};

/**
 * An in-memory chain for state-machine tests: Safe nonces, sends, executions. It does
 * not verify signatures; packages/integration runs the same flows on a real Base
 * Sepolia fork where the Safe contract does.
 */
export class FakeChain implements ChainPort {
  readonly chainId = CHAIN_ID;
  readonly setups = new Map<string, SafeSetup>();
  readonly nonces = new Map<string, bigint>();
  readonly executions = new Map<string, SafeExecution>();
  readonly sent: { safe: Address; safeTx: SafeTx; signatures: Hex; hash: Hex }[] = [];
  block = 1_000n;
  feesTooHigh = false;
  /** Next send throws before reaching the network. */
  failNextSend = false;
  /** Next send: it executes on-chain, but the RPC response is lost, so we never learn its hash. */
  loseNextSendResponse = false;
  /** Blocks one findExecution call may search, like a provider with a low limit. */
  searchBudget = 1_000_000n;
  /** Next confirm: executes on-chain but the receipt wait fails (e.g. timeout). */
  loseNextReceipt = false;
  /** Next confirm: the tx stays pending and the wait fails. */
  stallNextConfirm = false;
  /** Contract wallets, for hasContract. Safes in `setups` count too. */
  readonly contracts = new Set<string>();
  readonly deployments: { safe: Address; deployment: SafeDeployment; hash: Hex }[] = [];
  /** Next deployment: fails before the network, or deploys but its response or receipt is lost. */
  nextDeploy: "ok" | "fails" | "response_lost" | "receipt_lost" = "ok";
  /** Changes what the deployed Safe looks like on-chain. */
  tamperDeployment: Partial<SafeSetup> = {};

  hasContract(address: Address): Promise<boolean> {
    return Promise.resolve(this.contracts.has(address.toLowerCase()) || this.setups.has(address.toLowerCase()));
  }
  predictSafe(deployment: SafeDeployment): Promise<Address> {
    return Promise.resolve<Address>(`0x${keccak256(toHex(`${deployment.owners.join()}:${String(deployment.threshold)}:${String(deployment.saltNonce)}`)).slice(26)}`);
  }
  async deploySafe(deployment: SafeDeployment): Promise<Hex> {
    const mode = this.nextDeploy;
    if (mode !== "receipt_lost") this.nextDeploy = "ok";
    if (mode === "fails") throw new GasPriceTooHighError("fees too high");
    const safe = await this.predictSafe(deployment);
    if (this.setups.has(safe)) throw new ChainError("reverted: already deployed");
    const hash = keccak256(toHex(`deploy-${safe}`));
    this.setups.set(safe, { owners: deployment.owners, threshold: BigInt(deployment.threshold), modules: [], nonce: 0n, ...this.tamperDeployment });
    this.deployments.push({ safe, deployment, hash });
    if (mode === "response_lost") throw new ChainError("response lost");
    return hash;
  }
  confirmDeployment(): Promise<void> {
    if (this.nextDeploy !== "receipt_lost") return Promise.resolve();
    this.nextDeploy = "ok";
    return Promise.reject(new ChainError("timed out"));
  }

  readSafeSetup(safe: Address): Promise<SafeSetup> {
    const setup = this.setups.get(safe.toLowerCase());
    return setup === undefined ? Promise.reject(new ChainError(`No contract at ${safe}.`)) : Promise.resolve(setup);
  }
  readSafeNonce(safe: Address): Promise<bigint> {
    return Promise.resolve(this.nonces.get(safe.toLowerCase()) ?? 0n);
  }
  blockNumber(): Promise<bigint> {
    return Promise.resolve(this.block);
  }
  settledBlock(): Promise<bigint> {
    return Promise.resolve(this.block);
  }
  assertFeesAcceptable(): Promise<void> {
    return this.feesTooHigh ? Promise.reject(new GasPriceTooHighError("fees too high")) : Promise.resolve();
  }
  send(safe: Address, safeTx: SafeTx, signatures: Hex): Promise<Hex> {
    if (this.failNextSend) {
      this.failNextSend = false;
      const error = new Error("connection reset");
      error.name = "HttpRequestError";
      return Promise.reject(error);
    }
    if (!/^0x[0-9a-f]{260}$/.test(signatures)) return Promise.reject(new ChainError("bad signatures"));
    const hash = keccak256(toHex(`eth-tx-${String(this.sent.length)}-${safe}`));
    this.sent.push({ safe, safeTx, signatures, hash });
    if (this.loseNextSendResponse) {
      this.loseNextSendResponse = false;
      this.execute(safe, safeTxHash(safeTx, { chainId: CHAIN_ID, safe }), hash);
      return Promise.reject(new ChainError("response lost"));
    }
    return Promise.resolve(hash);
  }
  confirm(hash: Hex, safe: Address, expected: Hex): Promise<SafeExecution> {
    const sent = this.sent.find((s) => s.hash === hash);
    if (sent === undefined) return Promise.reject(new ChainError("unknown tx"));
    if (this.stallNextConfirm) {
      this.stallNextConfirm = false;
      const error = new Error("timed out");
      error.name = "WaitForTransactionReceiptTimeoutError";
      return Promise.reject(error);
    }
    const nonce = this.nonces.get(safe.toLowerCase()) ?? 0n;
    if (sent.safeTx.nonce !== nonce || safeTxHash(sent.safeTx, { chainId: CHAIN_ID, safe }) !== expected) {
      return Promise.reject(new ChainError("reverted"));
    }
    const execution = this.execute(safe, expected, hash);
    if (this.loseNextReceipt) {
      this.loseNextReceipt = false;
      const error = new Error("timed out");
      error.name = "WaitForTransactionReceiptTimeoutError";
      return Promise.reject(error);
    }
    return Promise.resolve(execution);
  }
  readExecution(ethTxHash: Hex, safe: Address, hash: Hex): Promise<SafeExecution | null> {
    const execution = this.executions.get(`${safe.toLowerCase()}:${hash}`);
    return Promise.resolve(execution?.transactionHash === ethTxHash ? execution : null);
  }
  findExecution(safe: Address, hash: Hex, from: bigint, to: bigint): Promise<BlockSearch<SafeExecution>> {
    const searchedTo = from + this.searchBudget - 1n < to ? from + this.searchBudget - 1n : to;
    const execution = this.executions.get(`${safe.toLowerCase()}:${hash}`);
    const found = execution !== undefined && execution.blockNumber >= from && execution.blockNumber <= searchedTo ? execution : null;
    return Promise.resolve({ found, searchedTo });
  }
  /** Some other transaction (e.g. the client's backup-key recovery) uses the Safe's next nonce. */
  executeOther(safe: Address): void {
    this.execute(safe, keccak256(toHex(`other-${String(this.block)}`)), keccak256(toHex(`other-eth-${String(this.block)}`)));
  }
  private execute(safe: Address, safeTxHashValue: Hex, transactionHash: Hex): SafeExecution {
    this.block += 1n;
    this.nonces.set(safe.toLowerCase(), (this.nonces.get(safe.toLowerCase()) ?? 0n) + 1n);
    const execution = { transactionHash, blockNumber: this.block };
    this.executions.set(`${safe.toLowerCase()}:${safeTxHashValue}`, execution);
    return execution;
  }
}

export function acmePolicy(overrides: Record<string, unknown> = {}) {
  return {
    policyId: "policy-acme-treasury",
    perTxCap: usdc(50_000).toString(),
    rolling24hCap: usdc(100_000).toString(),
    approvalThreshold: usdc(10_000).toString(),
    holdTtlMs: 24 * 60 * 60_000,
    whitelist: [actors.northwind, actors.contoso],
    ...overrides,
  };
}

export type Stack = Awaited<ReturnType<typeof createStack>>;

/** A full API on a fresh Postgres database, with a fake chain and a movable clock. */
export async function createStack() {
  const url = await createDatabase(inject("pgUrl"));
  const pool = createPool(url);
  await migrate(pool);
  const clock = { now: 1_800_000_000_000 };
  const now = () => clock.now;
  const chain = new FakeChain();
  const sanctioned = new Set<string>();
  /** Set to make the screening provider report "unavailable" (D19: hold). */
  const screeningState = { down: false };
  const screening: ScreeningPort = {
    screen: (address, at) =>
      Promise.resolve({
        address,
        status: screeningState.down ? "unavailable" : sanctioned.has(address.toLowerCase()) ? "sanctioned" : "clear",
        provider: "test-list",
        checkedAt: at,
      }),
  };
  const engine = createEngine({ config: engineConfigFor(CHAIN_ID) });
  const ledger = new PostgresApprovalLedger(pool, now);
  const keyProvider = localKeyProvider(testKey("engine"));
  const signer = createSigner({ keyProvider, ledger, assets: engine.config.assets, now });
  const service = createPaymentService({ pool, engine, signer, ledger, chain, screening, now });
  const admin = createAdmin({ pool, chain, engineAddress: keyProvider.address, now });
  const identity = createIdentity({ pool, now, webauthn: { origin: ORIGIN, rpId: "localhost", rpName: "Warden" } });
  const policyChanges = createPolicyChanges({ pool, now });
  const logs: string[] = [];
  const onboarding = createOnboarding({ pool, chain, screening, engineAddress: keyProvider.address, now, log: (line) => logs.push(line) });
  /** What the sanctions source returns next; an Error is thrown. */
  const ofac: { next: string | Error } = { next: sdnXml() };
  const sanctions = createSanctionsList({ pool, now, source: () => (ofac.next instanceof Error ? Promise.reject(ofac.next) : Promise.resolve(ofac.next)) });
  const emails: EmailMessage[] = [];
  const mailbox: EmailPort = {
    send(message) {
      emails.push(message);
      return Promise.resolve();
    },
  };
  const sweeper = createSweeper({
    pool,
    service,
    policyChanges,
    email: mailbox,
    now,
    log: (line) => logs.push(line),
    extra: [{ name: "agent onboarding", run: () => onboarding.runDue() }],
  });
  const app = createHttpApp({
    pool,
    service,
    onboarding,
    console: { pool, engine, service, identity, policyChanges, onboarding, sanctions, origin: ORIGIN, chainId: CHAIN_ID, now },
    log: (line) => logs.push(line),
  });

  async function call(method: string, path: string, key: string | null, body?: unknown) {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (key !== null) headers["authorization"] = `Bearer ${key}`;
    const init: RequestInit = { method, headers };
    if (body !== undefined) init.body = typeof body === "string" ? body : JSON.stringify(body);
    const response = await app.request(path, init);
    return { status: response.status, body: (await response.json()) as Record<string, unknown> & Partial<IntentView> & { error?: { code: string; message: string } } };
  }

  /** Creates a tenant with an API key, a registered agent and its Safe, and an active policy. */
  async function onboard(tenantId = "tenant-acme", agentId = "agent-treasury-1", policy = acmePolicy()) {
    const safe = addressOf(`safe-${tenantId}-${agentId}`);
    chain.setups.set(safe, { owners: [actors.agent.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n });
    await admin.createTenant(tenantId, `${tenantId} Inc.`);
    const apiKey = await admin.createApiKey(tenantId, "agent key");
    await admin.registerAgent({ tenantId, agentId, safe, agentAddress: actors.agent.address });
    await admin.setPolicy({ tenantId, agentId, policy, actor: "user-admin" });
    return { tenantId, agentId, safe, apiKey };
  }

  return {
    pool,
    clock,
    chain,
    sanctioned,
    screeningState,
    engine,
    ledger,
    signer,
    service,
    admin,
    identity,
    policyChanges,
    onboarding,
    sanctions,
    ofac,
    sweeper,
    emails,
    app,
    logs,
    call,
    onboard,
    close: () => pool.end(),
  };
}

export type Tenant = Awaited<ReturnType<Stack["onboard"]>>;

/** The agent's side: an EIP-712 payment intent, valid for 5 minutes. */
export async function signIntent(
  stack: Stack,
  tenant: Tenant,
  params: { intentId: string; to: Address; amount: bigint; signer?: PrivateKeyAccount; safe?: Address; agentId?: string; tenantId?: string; validForMs?: number },
) {
  const safe = params.safe ?? tenant.safe;
  const intent = {
    intentId: params.intentId,
    tenantId: params.tenantId ?? tenant.tenantId,
    agentId: params.agentId ?? tenant.agentId,
    token: USDC,
    to: params.to,
    amount: params.amount,
    validUntilMs: BigInt(stack.clock.now + (params.validForMs ?? 5 * 60_000)),
  };
  const signature = await (params.signer ?? actors.agent).signTypedData({
    domain: paymentIntentDomain(CHAIN_ID, safe),
    types: PAYMENT_INTENT_TYPES,
    primaryType: "PaymentIntent",
    message: intent,
  });
  return {
    chainId: CHAIN_ID,
    safe,
    intent: { ...intent, amount: intent.amount.toString(), validUntilMs: intent.validUntilMs.toString() },
    signature,
  };
}

/** The agent signs the Safe tx hash it was given (a real agent first re-checks the Safe tx, D47). */
export async function signSafeTx(view: { signing?: IntentView["signing"] }, signer: PrivateKeyAccount = actors.agent) {
  if (view.signing == null) throw new Error("intent is not awaiting a signature");
  return { agentSignature: await signer.sign({ hash: view.signing.safeTxHash as Hex }) };
}
