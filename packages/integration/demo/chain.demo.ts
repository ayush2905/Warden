/**
 * Narrated L1 demo on a local Base Sepolia fork: Acme's agent pays invoices from a
 * 2-of-3 Safe, and real USDC moves only when the engine and the co-signer agree.
 *
 *   pnpm demo:chain                                  starts and stops its own Anvil
 *   ANVIL_URL=http://127.0.0.1:8545 pnpm demo:chain  uses an Anvil you started, and leaves
 *                                                    it running so you can inspect every tx
 */
import { buildTransferTx, encodeExecTransaction, packSignatures, readSafeNonce, safeTxHash } from "@agent-compliance/evm";
import { it } from "vitest";
import { startAnvil, type Anvil } from "../test/support/anvil.js";
import { agentSignsIntent, agentSignsSafeTx, approveHeld, coSignAndBroadcast, prepare, submitIntent } from "../test/support/flow.js";
import { CHAIN_ID, USDC, actors, createWorld, usdc } from "../test/support/world.js";

const fmt = (base: bigint) => `${(Number(base) / 1e6).toLocaleString("en-US")} USDC`;

it("Acme Payments on a Base Sepolia fork", async () => {
  const external = process.env["ANVIL_URL"];
  const anvil: Anvil = external === undefined ? await startAnvil() : { url: external, forkBlock: 0, stop: () => Promise.resolve() };
  const log = (line = "") => {
    console.log(line);
  };
  try {
    const world = await createWorld(anvil.url);
    const executed: string[] = [];

    log(`\nForked Base Sepolia (chain ${String(CHAIN_ID)}) at ${anvil.url}`);
    log(`Deployed Acme's 2-of-3 Safe: ${world.safe}`);
    log(`  owner  agent          ${actors.agent.address}`);
    log(`  owner  engine (us)    ${actors.engine.address}`);
    log(`  owner  client backup  ${actors.backup.address}`);
    log(`  balance: ${fmt(await world.balanceOf(world.safe))}\n`);

    async function pay(label: string, intentId: string, to: `0x${string}`, amount: bigint, screening: "clear" | "sanctioned" = "clear") {
      const s = await submitIntent(world, await agentSignsIntent(world, { intentId, to, amount }), screening);
      if (s.stage !== "decided") throw new Error(s.stage);
      let { decision } = s;
      let note = decision.reasons.map((r) => r.code).join(", ");
      if (decision.outcome === "hold") {
        log(`HOLD     ${label.padEnd(36)} ${note}`);
        world.clock.now += 2 * 60 * 60_000;
        decision = approveHeld(world, s, "user-alice");
        label = "  ...Alice approves 2h later";
        note = "";
      }
      if (decision.outcome !== "approve") {
        log(`REJECT   ${label.padEnd(36)} ${note}`);
        return;
      }
      const { safeTx, safeTxHash: hash } = await prepare(world, decision, s.input);
      const result = await coSignAndBroadcast(world, await agentSignsSafeTx(safeTx, hash, world.safe));
      if (!result.ok) throw new Error(result.code);
      executed.push(result.receipt.transactionHash);
      log(`EXECUTED ${label.padEnd(36)} Safe nonce ${String(safeTx.nonce)}, block ${String(result.receipt.blockNumber)}`);
      log(`         tx hash: ${result.receipt.transactionHash}`);
    }

    await pay("1. Pay Northwind 4,200 USDC", "inv-1001", actors.northwind, usdc(4_200));
    await pay("2. Pay Contoso 18,000 USDC", "inv-1002", actors.contoso, usdc(18_000));
    await pay("3. Pay an unknown address", "inv-1003", actors.unknown, usdc(900));
    await pay("4. Pay Northwind, now sanctioned", "inv-1004", actors.northwind, usdc(500), "sanctioned");

    // 6. The agent's key is stolen. The attacker signs a drain with it and submits it directly.
    const drain = buildTransferTx({ token: USDC, to: actors.stranger.address, amount: await world.balanceOf(world.safe), nonce: await readSafeNonce(world.publicClient, world.safe) });
    const hash = safeTxHash(drain, { chainId: CHAIN_ID, safe: world.safe });
    const coSign = await world.signer.coSign(await agentSignsSafeTx(drain, hash, world.safe));
    const onlyAgent = packSignatures([{ signer: actors.agent.address, signature: await actors.agent.sign({ hash }) }]);
    const direct = await world.walletFor(actors.agent).sendTransaction({ to: world.safe, data: encodeExecTransaction(drain, onlyAgent) }).then(
      () => "went through (!)",
      () => "refused by the Safe in simulation (GS020), never sent",
    );
    log(`BLOCKED  6. Hacked agent drains the Safe      co-signer: ${coSign.ok ? "signed (!)" : coSign.code}; direct submit: ${direct}`);

    log(`\nFinal balances: Safe ${fmt(await world.balanceOf(world.safe))} | Northwind ${fmt(await world.balanceOf(actors.northwind))} | Contoso ${fmt(await world.balanceOf(actors.contoso))} | attacker ${fmt(await world.balanceOf(actors.stranger.address))}`);

    log(`\nAddresses to check:`);
    log(`  USDC       ${USDC}`);
    log(`  Safe       ${world.safe}`);
    log(`  Northwind  ${actors.northwind}`);
    log(`  Contoso    ${actors.contoso}`);
    log(`  Attacker   ${actors.stranger.address}`);
    log(
      external === undefined
        ? `\nAnvil has been stopped, so these hashes can no longer be looked up. To inspect them, start your own Anvil and set ANVIL_URL (see README).\n`
        : `\nAnvil is still running at ${anvil.url}. Every transaction above can be inspected there (see README: "Verify it yourself").\n`,
    );
  } finally {
    await anvil.stop();
  }
});
