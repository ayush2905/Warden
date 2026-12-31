import { createEngine } from "@agent-compliance/core";
import { createSigner, localKeyProvider } from "@agent-compliance/signer";
import { createPublicClient, createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { createAdmin } from "./admin.js";
import { createIdentity } from "./console/identity.js";
import { createOnboarding } from "./console/onboarding.js";
import { createPolicyChanges } from "./console/policy-changes.js";
import type { Config } from "./config.js";
import { createPool } from "./db.js";
import { createHttpApp } from "./http.js";
import { createSweeper } from "./jobs.js";
import { PostgresApprovalLedger } from "./ledger.js";
import { consoleEmail, resendEmail, type EmailPort } from "./notifications.js";
import { viemChainPort, type ChainPort } from "./ports.js";
import { createSanctionsList, ofacSource, type SanctionsSource } from "./sanctions-list.js";
import { combineScreening, staticListScreening } from "./screening.js";
import { createPaymentService, engineConfigFor } from "./service.js";

/**
 * Wires the agent API, the dashboard and the sweeper from configuration. The signer runs in this process,
 * behind its own interface; it moves to its own process with KMS before real money (D13).
 */
export function bootstrap(
  config: Config,
  options: {
    now?: () => number;
    /** Tests only: wraps the chain adapter, e.g. to inject network faults. */
    decorateChain?: (chain: ChainPort) => ChainPort;
    /** How often viem polls for receipts. Lower it for local nodes that mine instantly. */
    pollingIntervalMs?: number;
    /** Tests only: 0 for a local node, which mines one block per transaction. */
    settleBlocks?: bigint;
    /** Tests only: where emails go. Defaults to Resend when configured, else the console. */
    email?: EmailPort;
    /** Tests only: where the sanctions list comes from. Defaults to OFAC. */
    sanctionsSource?: SanctionsSource;
  } = {},
) {
  const now = options.now ?? (() => Date.now());
  const pool = createPool(config.databaseUrl);
  const transport = http(config.rpcUrl);
  const polling = options.pollingIntervalMs === undefined ? {} : { pollingInterval: options.pollingIntervalMs };
  const publicClient = createPublicClient({ chain: baseSepolia, transport, ...polling });
  const gasWallet = createWalletClient({ account: privateKeyToAccount(config.gasWalletPrivateKey), chain: baseSepolia, transport, ...polling });
  const realChain = viemChainPort({ chainId: config.chainId, publicClient, gasWallet, maxFeePerGas: config.maxFeePerGas, ...(options.settleBlocks === undefined ? {} : { settleBlocks: options.settleBlocks }) });
  const chain = options.decorateChain === undefined ? realChain : options.decorateChain(realChain);

  const engine = createEngine({ config: engineConfigFor(config.chainId) });
  const ledger = new PostgresApprovalLedger(pool, now);
  const keyProvider = localKeyProvider(config.enginePrivateKey);
  const signer = createSigner({ keyProvider, ledger, assets: engine.config.assets, now });
  const sanctions = createSanctionsList({ pool, now, source: options.sanctionsSource ?? ofacSource() });
  const screening = combineScreening([sanctions.screening, staticListScreening(config.sanctioned)]);
  const service = createPaymentService({ pool, engine, signer, ledger, chain, screening, now });
  const admin = createAdmin({ pool, chain, engineAddress: keyProvider.address, now });
  const identity = createIdentity({ pool, now, webauthn: { origin: config.dashboard.origin, rpId: config.dashboard.rpId, rpName: "Warden" } });
  const policyChanges = createPolicyChanges({ pool, now });
  const onboarding = createOnboarding({
    pool,
    chain,
    screening,
    engineAddress: keyProvider.address,
    now,
    log: (line) => {
      console.error(line);
    },
  });
  const email =
    options.email ?? (config.email === null ? consoleEmail() : resendEmail({ apiKey: config.email.resendApiKey, from: config.email.from }));
  const sweeper = createSweeper({ pool, service, policyChanges, email, now, extra: [
    { name: "agent onboarding", run: () => onboarding.runDue() },
    { name: "refresh sanctions list", run: () => sanctions.refreshDue() },
  ] });
  const app = createHttpApp({
    pool,
    service,
    onboarding,
    console: { pool, engine, service, identity, policyChanges, onboarding, sanctions, origin: config.dashboard.origin, chainId: config.chainId, now },
  });

  return { pool, engine, chain, signer, service, admin, identity, policyChanges, onboarding, sanctions, sweeper, app, close: () => pool.end() };
}
