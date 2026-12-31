/**
 * Narrated L2 demo: the same Acme story as `demo:chain`, but the agent now talks HTTP to
 * the real API, backed by real Postgres, and every step lands in a hash-chained audit log.
 *
 *   pnpm demo:api                    runs the story and stops everything
 *   KEEP_RUNNING=1 pnpm demo:api     leaves the API, Postgres and Anvil up so you can curl them
 *   ANVIL_URL=http://127.0.0.1:8545  use an Anvil you started yourself (see README)
 */
import { readAudit, verifyAuditChain } from "@agent-compliance/api";
import { buildTransferTx, encodeExecTransaction, packSignatures, readSafeNonce, safeTxHash } from "@agent-compliance/evm";
import { it } from "vitest";
import { startAnvil, type Anvil } from "../test/support/anvil.js";
import { agentChecksAndSigns, agentClient, onboardAcme, sanctionedSupplier, startApi, type HttpResult } from "../test/support/api.js";
import { agentSignsIntent } from "../test/support/flow.js";
import { CHAIN_ID, USDC, actors, createWorld, usdc } from "../test/support/world.js";

const fmt = (base: bigint | string) => `${(Number(base) / 1e6).toLocaleString("en-US")} USDC`;
const log = (line = "") => {
  console.log(line);
};
const keepRunning = process.env["KEEP_RUNNING"] === "1";

function show(request: string, response: HttpResult) {
  const b = response.body;
  const detail = b.error
    ? `${b.error.code}: ${b.error.message}`
    : [
        `status=${String(b.status)}`,
        b.decision && b.decision.reasons.length > 0 ? `reasons=${b.decision.reasons.map((r) => r.code).join(",")}` : "",
        b.signing ? `safeTxHash=${b.signing.safeTxHash.slice(0, 18)}… nonce=${b.signing.safeTx.nonce}` : "",
        b.execution ? `tx=${b.execution.transactionHash} block=${b.execution.blockNumber}` : "",
      ]
        .filter((s) => s.length > 0)
        .join("  ");
  log(`  → ${request}`);
  log(`  ← ${String(response.status)} ${detail}`);
}

it("Acme Payments through the L2 API", { timeout: keepRunning ? 24 * 60 * 60_000 : 300_000 }, async () => {
  const external = process.env["ANVIL_URL"];
  const anvil: Anvil = external === undefined ? await startAnvil() : { url: external, forkBlock: 0, stop: () => Promise.resolve() };
  const world = await createWorld(anvil.url);
  const api = await startApi(world, anvil.url);
  try {
    const apiKey = await onboardAcme(api, world);
    const agent = agentClient(api.baseUrl, apiKey);

    log(`\nAPI:      ${api.baseUrl}   (Postgres 18 embedded, chain: Base Sepolia fork at ${anvil.url})`);
    log(`Tenant:   tenant-acme, API key ${apiKey.slice(0, 10)}… (stored only as a SHA-256)`);
    log(`Agent:    agent-treasury-1, key ${actors.agent.address}`);
    log(`Safe:     ${world.safe}  2-of-3: agent, engine ${api.signer.address}, client backup`);
    log(`Policy:   v1, auto up to 10,000 USDC, cap 50,000 per tx and 100,000 per 24h, whitelist Northwind, Contoso, one sanctioned supplier`);
    log(`Balance:  ${fmt(await world.balanceOf(world.safe))}\n`);

    async function pay(label: string, intentId: string, to: `0x${string}`, amount: bigint) {
      log(label);
      const submitted = await agent.submit(await agentSignsIntent(world, { intentId, to, amount }));
      show(`POST /v1/intents  {intentId: ${intentId}, to: ${to.slice(0, 10)}…, amount: ${fmt(amount)}}`, submitted);
      return submitted;
    }
    async function sign(intentId: string, view: HttpResult["body"], to: `0x${string}`, amount: bigint) {
      const signature = await agentChecksAndSigns(view, { to, amount, safe: world.safe });
      const signed = await agent.sign(intentId, signature);
      show(`POST /v1/intents/${intentId}/signature  (agent re-checked the Safe tx, then signed its hash)`, signed);
    }

    const first = await pay("1. Pay Northwind 4,200 USDC", "inv-1001", actors.northwind, usdc(4_200));
    await sign("inv-1001", first.body, actors.northwind, usdc(4_200));

    await pay("\n2. Pay Contoso 18,000 USDC (above the 10,000 threshold)", "inv-1002", actors.contoso, usdc(18_000));
    world.clock.now += 2 * 60 * 60_000;
    const approved = await api.service.approveHold("tenant-acme", "inv-1002", "user-alice");
    log(`  ✓ 2h later, Alice approves (here through the service; in L3 she uses the dashboard and her passkey). Engine re-decides with fresh data: ${approved.status}`);
    const ready = await agent.get("inv-1002");
    show("GET /v1/intents/inv-1002", ready);
    await sign("inv-1002", ready.body, actors.contoso, usdc(18_000));

    await pay("\n3. Pay an address not on the whitelist", "inv-1003", actors.unknown, usdc(900));
    await pay("\n4. Pay a whitelisted supplier that screening flags as sanctioned", "inv-1004", sanctionedSupplier, usdc(500));

    log("\n5. Replay: resubmit the already-paid signed intent inv-1001");
    show("POST /v1/intents  (same signed intent again)", await agent.submit(await agentSignsIntent(world, { intentId: "inv-1001", to: actors.northwind, amount: usdc(4_200) })));

    log("\n6. Hacked agent: its key is stolen, the attacker tries to drain the Safe");
    await pay("   a) through us: get a small payment approved…", "inv-bait", actors.northwind, usdc(1));
    const balance = await world.balanceOf(world.safe);
    const drain = buildTransferTx({ token: USDC, to: actors.stranger.address, amount: balance, nonce: await readSafeNonce(world.publicClient, world.safe) });
    const drainHash = safeTxHash(drain, { chainId: CHAIN_ID, safe: world.safe });
    show("POST /v1/intents/inv-bait/signature  (…then attach a signature over a drain instead)", await agent.sign("inv-bait", await actors.agent.sign({ hash: drainHash })));
    const onlyAgent = packSignatures([{ signer: actors.agent.address, signature: await actors.agent.sign({ hash: drainHash }) }]);
    const direct = await world
      .walletFor(actors.agent)
      .sendTransaction({ to: world.safe, data: encodeExecTransaction(drain, onlyAgent) })
      .then(
        () => "went through (!)",
        (error: unknown) => (String(error).includes("GS020") ? "refused by the Safe contract in simulation (GS020: needs 2 signatures), never sent" : "failed"),
      );
    log(`   b) around us: submit to the Safe with only the agent's signature → ${direct}`);

    log(`\nFinal balances: Safe ${fmt(await world.balanceOf(world.safe))} | Northwind ${fmt(await world.balanceOf(actors.northwind))} | Contoso ${fmt(await world.balanceOf(actors.contoso))} | attacker ${fmt(await world.balanceOf(actors.stranger.address))}`);

    log("\nAudit log for tenant-acme (append-only; each entry hashes the previous one):");
    for (const entry of await readAudit(api.pool, "tenant-acme")) {
      log(`  #${String(entry.seq).padStart(2)} ${entry.kind.padEnd(16)} ${(entry.intentId ?? "").padEnd(9)} hash ${entry.hash.slice(0, 16)}…  prev ${entry.prevHash.slice(0, 16)}…`);
    }
    const verification = await verifyAuditChain(api.pool, "tenant-acme", api.engine);
    log(
      verification.ok
        ? `  ✓ chain verified: ${String(verification.entries)} entries, head ${verification.head.slice(0, 16)}…, ${String(verification.decisionsReplayed)} decisions re-run with identical results`
        : `  ✗ chain broken at #${String(verification.seq)}: ${verification.problem}`,
    );

    if (keepRunning) {
      log(`\nStill running. Try, in another terminal:`);
      log(`  curl -s -H 'authorization: Bearer ${apiKey}' ${api.baseUrl}/v1/intents/inv-1001`);
      log(`  curl -s -H 'authorization: Bearer ${apiKey}' ${api.baseUrl}/v1/intents/inv-1003`);
      log(`  curl -s -H 'authorization: Bearer ak_wrong' ${api.baseUrl}/v1/intents/inv-1001`);
      log(`The chain is at ${anvil.url} (README: "Verify it yourself"). Press Ctrl+C to stop; all state is discarded.\n`);
      await new Promise<never>(() => undefined);
    }
    log("");
  } finally {
    await api.stop();
    await anvil.stop();
  }
});
