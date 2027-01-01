/**
 * Hands-on testing on the real Base Sepolia testnet: you make the agent pay, approve in your
 * own browser, and watch every step here.
 *
 *   Terminal 1:  pnpm live            (needs TESTNET_GAS_PRIVATE_KEY in the environment)
 *   Terminal 2:  pnpm agent help
 *
 * It uses the funded Safe from `pnpm demo:testnet` (.testnet/state.json). "you" is your gas
 * wallet's own address, so the USDC the agent pays comes back to you. The log lines marked
 * with a number are read from the audit log as it grows: what the system recorded, not a script.
 *
 * The database is thrown away on exit; what happened on-chain stays. Your gas key is read from
 * the environment only. Optional: TESTNET_RPC_URL, TESTNET_MAX_FEE_GWEI (default 1).
 */
import { randomBytes } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { bootstrap, migrate, type IntentView } from "@agent-compliance/api";
import {
  CHAIN,
  PAYMENT_INTENT_TYPES,
  buildTransferTx,
  encodeExecTransaction,
  erc20Abi,
  packSignatures,
  paymentIntentDomain,
  readSafeNonce,
  safeTxHash,
  usdcAddress,
} from "@agent-compliance/evm";
import { serve } from "@hono/node-server";
import { createPublicClient, formatEther, http, isAddress, isHex, parseUnits, type Address, type Hex, type TypedDataDefinition } from "viem";
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { it } from "vitest";
import { createDatabase, startPostgres } from "../../api/test/support/postgres.js";
import { agentChecksAndSigns, agentClient } from "../test/support/api.js";

const CHAIN_ID = CHAIN.BASE_SEPOLIA;
const USDC = usdcAddress(CHAIN_ID);
const EXPLORER = "https://sepolia.basescan.org";
const PORT = 8787;
/** Also in agent.ts. */
const CONTROL_PORT = 8790;
const TENANT = "tenant-live";
const MAIN_AGENT = "agent-1";
const STATE_DIR = fileURLToPath(new URL("../.testnet/", import.meta.url));

const color = (code: number) => (text: string) => `\u001b[${String(code)}m${text}\u001b[0m`;
const [red, green, yellow, cyan, dim, bold] = [color(31), color(32), color(33), color(36), color(2), color(1)];
const fmt = (base: bigint | string) => `${String(Number(base) / 1e6)} USDC`;

/** One log line: time, who did it, what happened. */
function log(who: string, text: string) {
  console.log(`${dim(new Date().toLocaleTimeString("en-GB"))} ${cyan(who.padEnd(9))} ${text}`);
}
const detail = (text: string) => {
  console.log(`${" ".repeat(19)}${text}`);
};

type Json = Record<string, unknown>;
interface RuleLine {
  readonly ruleId: string;
  readonly verdict: string;
  readonly message: string;
}

/** Tells the story of one audit entry. */
function narrate(entry: { seq: number; kind: string; intent_id: string | null; body: string }) {
  const b = JSON.parse(entry.body) as Json;
  const head = `#${String(entry.seq)} ${bold(entry.kind)}${entry.intent_id === null ? "" : ` ${entry.intent_id}`}`;
  const str = (key: string) => String(b[key]);
  switch (entry.kind) {
    case "decision": {
      const input = b["input"] as { screening: { status: string; provider: string }; rolling24hCommitted: string };
      const decision = b["decision"] as { outcome: string; results: RuleLine[]; fingerprint: string | null };
      const paint = decision.outcome === "approve" ? green : decision.outcome === "hold" ? yellow : red;
      log("engine", `${head}: ${paint(decision.outcome.toUpperCase())}`);
      detail(dim(`screening: ${input.screening.status} (${input.screening.provider}); spent in the last 24h: ${fmt(input.rolling24hCommitted)}`));
      for (const r of decision.results) detail(`${r.verdict === "pass" ? green("pass") : r.verdict === "hold" ? yellow("hold") : red("FAIL")} ${r.ruleId}${r.verdict === "pass" ? "" : `: ${r.message}`}`);
      detail(dim(`fingerprint ${String(decision.fingerprint).slice(0, 16)}… (lets anyone re-run this decision)`));
      return;
    }
    case "prepared":
      log("api", `${head}: built the Safe transaction, nonce ${str("nonce")}, hash ${str("safeTxHash")}`);
      return;
    case "human_approval":
      log("human", `${head}: ${green("approved")} by ${str("approverId")} with a passkey; the engine decides again with fresh data`);
      return;
    case "human_rejection":
      log("human", `${head}: ${red("rejected")} by ${str("memberId")}`);
      return;
    case "cosigned":
      log("signer", `${head}: re-checked the transaction and the agent's signature, then co-signed with ${str("engineSigner")}`);
      detail(dim("2 of 3 signatures: sending from the gas wallet and waiting for the block…"));
      return;
    case "executed":
      log("chain", `${head}: ${green("USDC moved")} in block ${str("blockNumber")}`);
      detail(bold(`${EXPLORER}/tx/${str("transactionHash")}`));
      return;
    case "agent_proposed":
      log("human", `${head}: agent ${str("agentId")}, backup key ${str("backupAddress")}. The Safe will be at ${str("safe")}`);
      return;
    case "agent_key_proven":
      log("api", `${head}: the ${str("role")} key's signature is valid`);
      return;
    case "agent_registered":
      log("chain", `${head}: ${green(`${str("agentId")} is active`)}; checked on-chain: threshold ${str("threshold")}, owners ${(b["owners"] as string[]).map((o) => o.slice(0, 8)).join(", ")}`);
      detail(bold(`${EXPLORER}/address/${str("safe")}`));
      return;
    default:
      log("audit", `${head}${b["reason"] === undefined ? "" : `: ${str("reason")}`}`);
  }
}

interface LiveAgent {
  readonly account: PrivateKeyAccount;
  safe: Address | null;
}

it("live", { timeout: 24 * 60 * 60_000 }, async () => {
  const raw = (process.env["TESTNET_GAS_PRIVATE_KEY"] ?? "").trim();
  const gasKey = raw.startsWith("0x") ? raw : `0x${raw}`;
  if (!isHex(gasKey) || gasKey.length !== 66) throw new Error("Set TESTNET_GAS_PRIVATE_KEY to your testnet wallet's private key (64 hex characters).");
  const you = privateKeyToAccount(gasKey).address;

  let state: { agentKey: Hex; engineKey: Hex; stranger: Address; safe?: Address };
  try {
    state = JSON.parse(await readFile(`${STATE_DIR}state.json`, "utf8")) as typeof state;
  } catch {
    throw new Error("No testnet Safe yet. Run `pnpm demo:testnet` once to create and fund it.");
  }
  if (state.safe === undefined) throw new Error("The testnet Safe isn't deployed yet. Run `pnpm demo:testnet` once.");

  // The key of a second agent, for trying onboarding. Kept, since you may fund its Safe.
  const secondFile = `${STATE_DIR}live-agent-2.json`;
  let second: { agentKey: Hex };
  try {
    second = JSON.parse(await readFile(secondFile, "utf8")) as typeof second;
  } catch {
    second = { agentKey: generatePrivateKey() };
    await mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
    await writeFile(secondFile, `${JSON.stringify(second)}\n`, { mode: 0o600, flag: "wx" });
  }

  const agents = new Map<string, LiveAgent>([
    [MAIN_AGENT, { account: privateKeyToAccount(state.agentKey), safe: state.safe }],
    ["agent-2", { account: privateKeyToAccount(second.agentKey), safe: null }],
  ]);

  const rpcUrl = process.env["TESTNET_RPC_URL"] ?? "https://sepolia.base.org";
  const publicClient = createPublicClient({ chain: baseSepolia, transport: http(rpcUrl, { retryCount: 5 }) });
  if ((await publicClient.getChainId()) !== CHAIN_ID) throw new Error("The RPC is not Base Sepolia.");
  const balance = (address: Address) => publicClient.readContract({ address: USDC, abi: erc20Abi, functionName: "balanceOf", args: [address] });

  // `skip` moves our clock forward, to try the 24h waits. The chain keeps its own time.
  let offsetMs = 0;
  const now = () => Date.now() + offsetMs;

  const postgres = await startPostgres();
  const closers: (() => unknown)[] = [() => postgres.stop()];
  try {
    const origin = `http://localhost:${String(PORT)}`;
    const api = bootstrap(
      {
        databaseUrl: await createDatabase(postgres.url, "live"),
        rpcUrl,
        chainId: CHAIN_ID,
        enginePrivateKey: state.engineKey,
        gasWalletPrivateKey: gasKey,
        maxFeePerGas: BigInt(Math.round(Number(process.env["TESTNET_MAX_FEE_GWEI"] ?? "1") * 1e9)),
        sanctioned: [],
        port: PORT,
        dashboard: { origin, rpId: "localhost" },
        email: null,
      },
      {
        now,
        pollingIntervalMs: 1_000,
        email: {
          send: (message) => {
            log("email", `to ${message.to}: ${message.subject}`);
            const link = /http\S+\/invite\/\S+/.exec(message.text)?.[0];
            if (link !== undefined) detail(link);
            return Promise.resolve();
          },
        },
      },
    );
    closers.push(() => api.close());
    await migrate(api.pool);
    const server = serve({ fetch: api.app.fetch, port: PORT, hostname: "127.0.0.1" });
    await new Promise<void>((resolve, reject) => {
      server.once("listening", resolve);
      server.once("error", reject);
    });
    closers.push(() => server.close());

    log("setup", "downloading the official OFAC list (30 MB)…");
    const list = await api.sanctions.refresh();
    log("setup", `OFAC list of ${list.published}: ${String(list.records)} records, ${String(list.addresses.length)} EVM addresses`);
    const payees: Readonly<Record<string, Address>> = { you, sanctioned: list.addresses[0] as Address, unknown: state.stranger };

    await api.admin.createTenant(TENANT, "My Company");
    await api.admin.setSecurityContact(TENANT, "security@example.test");
    const client = agentClient(`http://127.0.0.1:${String(PORT)}`, await api.admin.createApiKey(TENANT, "live agents"));
    await api.admin.registerAgent({ tenantId: TENANT, agentId: MAIN_AGENT, safe: state.safe, agentAddress: privateKeyToAccount(state.agentKey).address });
    await api.admin.setPolicy({
      tenantId: TENANT,
      agentId: MAIN_AGENT,
      actor: "operator",
      policy: { policyId: "live", perTxCap: "5000000", rolling24hCap: "10000000", approvalThreshold: "1000000", holdTtlMs: 86_400_000, whitelist: [you, payees["sanctioned"]] },
    });
    const { inviteUrl } = await api.identity.createFirstAdmin(TENANT, { email: "you@example.test", name: "You" });

    // Follow the audit log. Setup entries are skipped.
    const last = await api.pool.query<{ seq: string | null }>("select max(seq) as seq from audit_log where tenant_id = $1", [TENANT]);
    let seen = Number(last.rows[0]?.seq ?? 0);
    async function follow() {
      const rows = await api.pool.query<{ seq: string; kind: string; intent_id: string | null; body: string }>(
        "select seq, kind, intent_id, body from audit_log where tenant_id = $1 and seq > $2 order by seq",
        [TENANT, seen],
      );
      for (const row of rows.rows) {
        seen = Number(row.seq);
        narrate({ ...row, seq: seen });
      }
    }

    // The agents: each pays when told to, and signs once its payment is allowed.
    const signed = new Map<string, unknown>();
    const waiting = new Map<string, { agent: LiveAgent; safe: Address; to: Address; amount: bigint }>();
    async function pay(agentId: string, to: Address, amount: bigint): Promise<Partial<IntentView> & { error?: { code: string; message: string } }> {
      const agent = agents.get(agentId);
      if (agent === undefined) throw new Error(`No such agent: ${agentId}. Use ${[...agents.keys()].join(" or ")}.`);
      agent.safe ??= ((await api.onboarding.agents(TENANT)).find((a) => a.agent_id === agentId)?.safe as Address | undefined) ?? null;
      if (agent.safe === null) throw new Error(`${agentId} isn't set up yet. Add it in the dashboard under Agents.`);
      const { safe } = agent;
      const intentId = `pay-${randomBytes(3).toString("hex")}`;
      const intent = { intentId, tenantId: TENANT, agentId, token: USDC, to, amount, validUntilMs: BigInt(now() + 5 * 60_000) };
      const signature = await agent.account.signTypedData({ domain: paymentIntentDomain(CHAIN_ID, safe), types: PAYMENT_INTENT_TYPES, primaryType: "PaymentIntent", message: intent });
      const body = { chainId: CHAIN_ID, safe, intent: { ...intent, amount: amount.toString(), validUntilMs: intent.validUntilMs.toString() }, signature };
      console.log();
      log("agent", `${bold(`${agentId} asks to pay ${fmt(amount)} to ${to}`)} (signed intent ${intentId})`);
      const result = await client.submit(body);
      signed.set(intentId, body);
      await follow();
      if (result.body.error !== undefined) log("api", red(`${result.body.error.code}: ${result.body.error.message}`));
      if (result.body.status === "held") log("api", yellow(`waiting for a person: ${origin}/dashboard/approvals`));
      if (result.body.status === "rejected") log("api", red("stopped: nothing was signed and nothing was sent"));
      if (result.body.status === "held" || result.body.status === "awaiting_signature") waiting.set(intentId, { agent, safe, to, amount });
      await signReady(intentId);
      return (await client.get(intentId)).body;
    }

    const busy = new Set<string>();
    const failures = new Map<string, string>();
    async function signReady(intentId: string) {
      const expected = waiting.get(intentId);
      if (expected === undefined || busy.has(intentId)) return;
      busy.add(intentId);
      try {
        const view = (await client.get(intentId)).body;
        if (view.status === "held") return;
        waiting.delete(intentId);
        if (view.status !== "awaiting_signature") {
          log("agent", `${intentId} ended: ${String(view.status)}`);
          return;
        }
        const signature = await agentChecksAndSigns(view, expected, expected.agent.account);
        log("agent", `${intentId}: recomputed the Safe hash, it is the payment I asked for; signing`);
        const done = (await client.sign(intentId, signature)).body;
        await follow();
        if (done.status === "executed") log("chain", `Safe ${fmt(await balance(expected.safe))}, your wallet ${fmt(await balance(you))}`);
        else {
          const reason = String(done.error?.message ?? done.status);
          failures.set(intentId, reason);
          log("api", red(`${intentId}: ${reason}`));
        }
      } finally {
        busy.delete(intentId);
      }
    }

    /** What a hacked agent can do with only its own key: simulated against the real Safe contract. */
    async function hack() {
      const { account, safe } = agents.get(MAIN_AGENT) as { account: PrivateKeyAccount; safe: Address };
      const tx = buildTransferTx({ token: USDC, to: state.stranger, amount: 5_000_000n, nonce: await readSafeNonce(publicClient, safe) });
      const hash = safeTxHash(tx, { chainId: CHAIN_ID, safe });
      const agentSignature = { signer: account.address, signature: await account.sign({ hash }) };
      const fake = privateKeyToAccount(generatePrivateKey());
      console.log();
      log("attacker", bold("has the agent's key, skips our API and sends 5 USDC straight to the Safe contract"));
      const results: string[] = [];
      for (const [name, signatures] of [
        ["the agent's signature alone", packSignatures([agentSignature])],
        ["the agent's signature plus a forged second one", packSignatures([agentSignature, { signer: fake.address, signature: await fake.sign({ hash }) }])],
      ] as const) {
        try {
          await publicClient.call({ account: you, to: safe, data: encodeExecTransaction(tx, signatures) });
          throw new Error("THE SAFE ACCEPTED IT");
        } catch (error) {
          const text = error instanceof Error ? error.message : "";
          if (text.includes("THE SAFE ACCEPTED IT")) throw error;
          const code = /GS0\d\d/.exec(text)?.[0];
          if (code === undefined) throw new Error("The simulation failed for another reason (RPC error?). Try again.", { cause: error });
          const line = `${name}: refused by the Safe contract (${code}${code === "GS020" ? ", too few signatures" : code === "GS026" ? ", invalid owner" : ""})`;
          log("chain", green(line));
          results.push(line);
        }
      }
      return results;
    }

    async function replay() {
      const latest = [...signed.entries()].at(-1);
      if (latest === undefined) throw new Error("Make a payment first.");
      console.log();
      log("attacker", bold(`sends the agent's signed intent ${latest[0]} a second time`));
      const reply = await client.submit(latest[1]);
      const text = `HTTP ${String(reply.status)} ${String(reply.body.error?.code ?? reply.body.status)}`;
      log("api", reply.status === 409 ? green(`refused: ${text}`) : red(text));
      return [text];
    }

    async function balances() {
      const lines = [`your wallet ${you}: ${fmt(await balance(you))}, ${formatEther(await publicClient.getBalance({ address: you }))} ETH for gas`];
      for (const [id, a] of agents) if (a.safe !== null) lines.push(`${id} Safe ${a.safe}: ${fmt(await balance(a.safe))}`);
      return lines;
    }

    async function command(args: readonly string[]): Promise<readonly string[]> {
      const [name, ...rest] = args;
      if (name === "pay") {
        const [payee = "", amount = "", agentId = MAIN_AGENT] = rest;
        const to = Object.hasOwn(payees, payee) ? payees[payee] : isAddress(payee, { strict: false }) ? payee : undefined;
        if (to === undefined || !/^\d{1,6}(\.\d{1,6})?$/.test(amount)) throw new Error("Usage: pnpm agent pay <you|unknown|sanctioned|0x…> <USDC> [agent-1|agent-2]");
        const view = await pay(agentId, to, parseUnits(amount, 6));
        if (view.error !== undefined) return [`${view.error.code}: ${view.error.message}`];
        const lines = [`${String(view.intentId)}: ${String(view.status)}`, ...(view.decision?.reasons ?? []).map((r) => `  ${r.code}: ${r.message}`)];
        const failure = failures.get(String(view.intentId));
        if (failure !== undefined) lines.push(`  ${failure}`);
        if (view.status === "held") lines.push(`  Approve it: ${origin}/dashboard/approvals`);
        if (view.execution != null) lines.push(`  ${EXPLORER}/tx/${view.execution.transactionHash}`);
        return lines;
      }
      if (name === "hack") return hack();
      if (name === "replay") return replay();
      if (name === "balances") return balances();
      if (name === "skip") {
        const hours = Number(rest[0]);
        if (!(hours > 0 && hours <= 72)) throw new Error("Usage: pnpm agent skip <hours, up to 72>");
        offsetMs += hours * 3_600_000;
        log("clock", `our clock moved ${String(hours)}h ahead (the chain's didn't); refreshing the OFAC list, which is now too old, then running the time-based work`);
        await api.sanctions.refresh();
        await api.sweeper.runOnce();
        await follow();
        return [`Our clock is now ${new Date(now()).toISOString()}. Sign in to the dashboard again.`];
      }
      return [
        "pnpm agent pay <you|unknown|sanctioned|0x…> <USDC> [agent-1|agent-2]",
        "pnpm agent hack       a stolen agent key, without us",
        "pnpm agent replay     send the last signed intent again",
        "pnpm agent balances",
        "pnpm agent skip <h>   move our clock ahead, e.g. 24 for the policy delay",
      ];
    }

    // Local control: 127.0.0.1 only, and a custom header so no web page can call it.
    const control = createServer((req, res) => {
      void (async () => {
        if (req.method !== "POST" || req.headers["x-live-control"] !== "1") {
          res.writeHead(403).end();
          return;
        }
        let body = "";
        for await (const chunk of req as AsyncIterable<Buffer>) body += chunk.toString();
        res.end(`${(await command(JSON.parse(body) as string[])).join("\n")}\n`);
      })().catch((error: unknown) => {
        res.writeHead(400).end(`${error instanceof Error ? error.message : "error"}\n`);
      });
    });
    await new Promise<void>((resolve, reject) => {
      control.once("error", reject);
      control.listen(CONTROL_PORT, "127.0.0.1", resolve);
    });
    closers.push(() => control.close());

    console.log(`\n${bold("Ready, on the real Base Sepolia testnet")}`);
    for (const line of await balances()) console.log(`  ${line}`);
    console.log(`  policy: automatic up to 1 USDC, a person approves up to 5, at most 10 per 24h`);
    console.log(`  payees: you (whitelisted), sanctioned (whitelisted, but on the OFAC list), unknown (not whitelisted)`);
    console.log(`\n  ${bold("1. Open this one-time link and create a passkey:")}\n     ${inviteUrl}`);
    console.log(`     Later: ${origin}/dashboard`);
    console.log(`  ${bold("2. In a second terminal:")} pnpm agent pay you 0.5`);
    console.log(`\n  For trying onboarding: agent id agent-2, agent key address ${privateKeyToAccount(second.agentKey).address}`);
    console.log(`  Ctrl+C stops everything.\n`);

    const deploying = new Set<string>();
    async function tick() {
      await follow();
      for (const intentId of waiting.keys()) await signReady(intentId);
      for (const s of await api.onboarding.list(TENANT)) {
        const agent = agents.get(s.agent_id);
        if (s.status === "awaiting_proofs" && s.agent_signature === null && agent?.account.address.toLowerCase() === s.agent_address) {
          const view = await api.onboarding.get(TENANT, s.onboarding_id);
          log("agent", `${s.agent_id}: signing the key proof over the API`);
          await client.call("POST", `/v1/onboardings/${s.onboarding_id}/proof`, { signature: await agent.account.signTypedData(view.agentProof as TypedDataDefinition) });
        }
        if (s.deploy_tx_hash !== null && !deploying.has(s.onboarding_id)) {
          deploying.add(s.onboarding_id);
          log("chain", `deploying the Safe for ${s.agent_id}: ${EXPLORER}/tx/${s.deploy_tx_hash}`);
        }
      }
    }
    closers.push(api.sweeper.start(3_000));
    for (;;) {
      await tick().catch((error: unknown) => {
        log("error", red(error instanceof Error ? error.message : "unknown"));
      });
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  } finally {
    for (const close of closers.reverse()) await close();
  }
});
