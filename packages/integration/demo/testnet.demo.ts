/**
 * L3 on the real Base Sepolia testnet, with your own funded gas wallet.
 *
 *   TESTNET_GAS_PRIVATE_KEY=0x… pnpm demo:testnet
 *
 * Optional: TESTNET_RPC_URL (default https://sepolia.base.org), TESTNET_MAX_FEE_GWEI
 * (default 1), TESTNET_USDC_WAIT_MIN (default 15), TESTNET_STATE_FILE (where keys are kept).
 *
 * First run: makes testnet-only keys for the Safe's owners (agent, engine, client backup)
 * and two payees, deploys a 2-of-3 Safe with your gas wallet, and waits for you to send it
 * USDC from https://faucet.circle.com (Base Sepolia). The keys and the Safe address stay in
 * packages/integration/.testnet/state.json (mode 0600, git-ignored), so a later run reuses
 * them. Your gas key is read from the environment only and never written anywhere.
 *
 * Then, with Postgres, the API and the dashboard running locally against the testnet:
 *   1. the agent pays 0.50 USDC to a whitelisted payee: approved and executed on-chain;
 *   2. the agent pays 1.50 USDC: held above the 1 USDC threshold; an admin joins from an
 *      invitation in a headless browser with a passkey and approves it; it executes on-chain;
 *   3. the agent pays a non-whitelisted address: rejected, nothing sent;
 *   4. the audit chain is verified and every decision is re-run.
 * It prints Basescan links for each transaction. It costs about 3 USDC per run (2 USDC paid out) plus a little gas.
 */
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { bootstrap, migrate, verifyAuditChain } from "@agent-compliance/api";
import { CHAIN, PAYMENT_INTENT_TYPES, deploySafe, erc20Abi, paymentIntentDomain, usdcAddress } from "@agent-compliance/evm";
import { serve } from "@hono/node-server";
import { createPublicClient, createWalletClient, formatEther, http, isHex, parseEther, type Address, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { it } from "vitest";
import { createDatabase, startPostgres } from "../../api/test/support/postgres.js";
import { agentChecksAndSigns, agentClient, freePort } from "../test/support/api.js";
import { launchBrowser, person } from "../test/support/people.js";

const log = (line = "") => {
  console.log(line);
};
const STATE_FILE = process.env["TESTNET_STATE_FILE"] ?? join(dirname(fileURLToPath(import.meta.url)), "..", ".testnet", "state.json");
const CHAIN_ID = CHAIN.BASE_SEPOLIA;
const USDC = usdcAddress(CHAIN_ID);
const EXPLORER = "https://sepolia.basescan.org";
const AUTO = 500_000n; // 0.50 USDC
const HELD = 1_500_000n; // 1.50 USDC, above the 1 USDC threshold
const NEEDED = AUTO + HELD;
const fmt = (base: bigint) => `${(Number(base) / 1e6).toFixed(2)} USDC`;

interface State {
  agentKey: Hex;
  engineKey: Hex;
  backupKey: Hex;
  payeeA: Address;
  payeeB: Address;
  stranger: Address;
  safe?: Address;
}

async function loadState(): Promise<State> {
  try {
    return JSON.parse(await readFile(STATE_FILE, "utf8")) as State;
  } catch {
    const state: State = {
      agentKey: generatePrivateKey(),
      engineKey: generatePrivateKey(),
      backupKey: generatePrivateKey(),
      payeeA: privateKeyToAccount(generatePrivateKey()).address,
      payeeB: privateKeyToAccount(generatePrivateKey()).address,
      stranger: privateKeyToAccount(generatePrivateKey()).address,
    };
    await saveState(state);
    log(`New testnet-only keys saved to ${STATE_FILE}`);
    return state;
  }
}

async function saveState(state: State) {
  await mkdir(dirname(STATE_FILE), { recursive: true, mode: 0o700 });
  await writeFile(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  await chmod(STATE_FILE, 0o600);
}

it("L3 on Base Sepolia", { timeout: 60 * 60_000 }, async () => {
  const gasKey = process.env["TESTNET_GAS_PRIVATE_KEY"] ?? "";
  if (!isHex(gasKey) || gasKey.length !== 66) {
    throw new Error("Set TESTNET_GAS_PRIVATE_KEY to the 0x-prefixed private key of a wallet holding Base Sepolia ETH.");
  }
  const rpcUrl = process.env["TESTNET_RPC_URL"] ?? "https://sepolia.base.org";
  const maxFeeGwei = Number(process.env["TESTNET_MAX_FEE_GWEI"] ?? "1");
  const waitMin = Number(process.env["TESTNET_USDC_WAIT_MIN"] ?? "15");

  const transport = http(rpcUrl, { retryCount: 5 });
  const publicClient = createPublicClient({ chain: baseSepolia, transport, pollingInterval: 2_000 });
  if ((await publicClient.getChainId()) !== CHAIN_ID) throw new Error(`${rpcUrl} is not Base Sepolia (chain ${String(CHAIN_ID)}).`);
  const gas = privateKeyToAccount(gasKey);
  const ethBalance = await publicClient.getBalance({ address: gas.address });
  log(`\nGas wallet ${gas.address}: ${formatEther(ethBalance)} ETH`);
  if (ethBalance < parseEther("0.0005")) throw new Error("The gas wallet needs at least 0.0005 Base Sepolia ETH (a faucet gives more than enough).");

  const state = await loadState();
  const agent = privateKeyToAccount(state.agentKey);
  const engine = privateKeyToAccount(state.engineKey);
  const backup = privateKeyToAccount(state.backupKey);
  if ([agent, engine, backup].some((a) => a.address === gas.address)) throw new Error("The gas wallet must not be a Safe owner.");

  if (state.safe === undefined) {
    log("Deploying a 2-of-3 Safe (agent, engine, client backup)…");
    const walletClient = createWalletClient({ account: gas, chain: baseSepolia, transport, pollingInterval: 2_000 });
    state.safe = await deploySafe({
      publicClient,
      walletClient,
      owners: [agent.address, engine.address, backup.address],
      threshold: 2,
      saltNonce: BigInt(Date.now()),
    });
    await saveState(state);
  }
  const safe = state.safe;
  log(`Safe ${safe}  ${EXPLORER}/address/${safe}`);

  const balanceOf = (address: Address) => publicClient.readContract({ address: USDC, abi: erc20Abi, functionName: "balanceOf", args: [address] });
  let balance = await balanceOf(safe);
  if (balance < NEEDED) {
    log(`\nThe Safe holds ${fmt(balance)}; it needs ${fmt(NEEDED)}. Send it USDC on Base Sepolia from https://faucet.circle.com`);
    log(`  to: ${safe}`);
    log(`Waiting up to ${String(waitMin)} minutes (rerun later to pick up where this left off)…`);
    const deadline = Date.now() + waitMin * 60_000;
    while (balance < NEEDED) {
      if (Date.now() > deadline) throw new Error("No USDC arrived in time. Fund the Safe, then rerun.");
      await new Promise((resolve) => setTimeout(resolve, 10_000));
      balance = await balanceOf(safe);
    }
  }
  log(`Safe balance: ${fmt(balance)}\n`);

  // The stack: Postgres, the API and the dashboard, all local; the chain is the real testnet.
  const postgres = await startPostgres();
  const browser = await launchBrowser();
  const server = {
    close: (done: () => void) => {
      done();
    },
  };
  let api: ReturnType<typeof bootstrap> | undefined;
  try {
    const databaseUrl = await createDatabase(postgres.url, "testnet");
    const port = await freePort();
    const origin = `http://localhost:${String(port)}`;
    api = bootstrap({
      databaseUrl,
      rpcUrl,
      chainId: CHAIN_ID,
      enginePrivateKey: state.engineKey,
      gasWalletPrivateKey: gasKey,
      maxFeePerGas: BigInt(Math.round(maxFeeGwei * 1e9)),
      sanctioned: [],
      port,
      dashboard: { origin, rpId: "localhost" },
      email: null,
    }, { pollingIntervalMs: 2_000, email: { send: () => Promise.resolve() } });
    await migrate(api.pool);
    const list = await api.sanctions.refresh();
    log(`OFAC list of ${list.published}: ${String(list.addresses.length)} EVM addresses`);
    const listening = serve({ fetch: api.app.fetch, port, hostname: "127.0.0.1" });
    await new Promise<void>((resolve) => listening.once("listening", resolve));
    server.close = (done) => {
      listening.close(() => {
        done();
      });
    };

    const tenantId = "tenant-testnet";
    const agentId = "agent-testnet-1";
    await api.admin.createTenant(tenantId, "Testnet Co");
    const apiKey = await api.admin.createApiKey(tenantId, "testnet agent");
    await api.admin.registerAgent({ tenantId, agentId, safe, agentAddress: agent.address });
    await api.admin.setPolicy({
      tenantId,
      agentId,
      actor: "operator",
      policy: {
        policyId: "policy-testnet",
        perTxCap: "5000000",
        rolling24hCap: "10000000",
        approvalThreshold: "1000000",
        holdTtlMs: 60 * 60_000,
        whitelist: [state.payeeA, state.payeeB],
      },
    });
    log(`Policy: auto up to 1 USDC, cap 5 per tx and 10 per 24h, whitelist ${state.payeeA.slice(0, 10)}…, ${state.payeeB.slice(0, 10)}…`);
    const client = agentClient(`http://127.0.0.1:${String(port)}`, apiKey);
    const run = Date.now().toString(36);

    async function submit(label: string, to: Address, amount: bigint) {
      const intentId = `tn-${run}-${label}`;
      const intent = { intentId, tenantId, agentId, token: USDC, to, amount, validUntilMs: BigInt(Date.now() + 5 * 60_000) };
      const signature = await agent.signTypedData({ domain: paymentIntentDomain(CHAIN_ID, safe), types: PAYMENT_INTENT_TYPES, primaryType: "PaymentIntent", message: intent });
      const result = await client.submit({
        chainId: CHAIN_ID,
        safe,
        intent: { ...intent, amount: amount.toString(), validUntilMs: intent.validUntilMs.toString() },
        signature,
      });
      log(`  ${intentId}: ${fmt(amount)} → ${to.slice(0, 10)}…  ${String(result.body.status ?? result.body.error?.code)}${result.body.decision?.reasons.length ? ` (${result.body.decision.reasons.map((r) => r.code).join(", ")})` : ""}`);
      return { intentId, result };
    }
    async function signAndExecute(intentId: string, to: Address, amount: bigint) {
      const view = await client.get(intentId);
      const signed = await client.sign(intentId, await agentChecksAndSigns(view.body, { to, amount, safe }, agent));
      const hash = signed.body.execution?.transactionHash;
      if (signed.body.status !== "executed" || hash === undefined) throw new Error(`${intentId} did not execute: ${JSON.stringify(signed.body.error ?? signed.body.status)}`);
      log(`    executed on-chain: ${EXPLORER}/tx/${hash}`);
    }

    log("\n1. A payment under the threshold");
    const first = await submit("auto", state.payeeA, AUTO);
    if (first.result.body.status !== "awaiting_signature") throw new Error("Expected the first payment to be approved.");
    await signAndExecute(first.intentId, state.payeeA, AUTO);

    log("\n2. A payment above the threshold, approved by a person with a passkey");
    const second = await submit("held", state.payeeB, HELD);
    if (second.result.body.status !== "held") throw new Error("Expected the second payment to be held.");
    const { inviteUrl } = await api.identity.createFirstAdmin(tenantId, { email: "admin@testnet.test", name: "Admin" });
    const admin = await person(browser);
    await admin.page.goto(inviteUrl);
    await admin.page.click("#register-passkey");
    await admin.page.waitForURL(/\/dashboard\/approvals$/);
    await admin.page.click("text=Approve with passkey");
    await admin.page.waitForURL(/ok=approved/);
    log("    approved in the dashboard (headless Chromium, virtual passkey, fresh step-up)");
    await signAndExecute(second.intentId, state.payeeB, HELD);

    log("\n3. A payment to an address that isn't whitelisted");
    const third = await submit("stranger", state.stranger, 250_000n);
    if (third.result.body.status !== "rejected") throw new Error("Expected the third payment to be rejected.");

    const verification = await verifyAuditChain(api.pool, tenantId, api.engine);
    if (!verification.ok) throw new Error(`Audit chain broken at #${String(verification.seq)}: ${verification.problem}`);
    log(`\n4. Audit chain verified: ${String(verification.entries)} entries, ${String(verification.decisionsReplayed)} decisions re-run with identical results`);
    if (admin.problems.length > 0) throw new Error(`Browser errors: ${admin.problems.join("; ")}`);
    log(`\nSafe balance now ${fmt(await balanceOf(safe))}. Done.\n`);
  } finally {
    await browser.close();
    await new Promise<void>((resolve) => {
      server.close(resolve);
    });
    await api?.close();
    await postgres.stop();
  }
});
