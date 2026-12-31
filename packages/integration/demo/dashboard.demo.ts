/**
 * Interactive L3 demo: the dashboard, with your own passkey, against a Base Sepolia fork.
 *
 *   pnpm demo:dashboard
 *
 * It starts Anvil, Postgres and the API; onboards Acme; makes a few payments so the pages
 * aren't empty; and prints a one-time link to join as Acme's first admin. Open it in your
 * browser and create a passkey (Touch ID, Windows Hello, a phone or a security key).
 *
 * A simulated agent keeps running: it pays when you ask it to (see the curl commands it
 * prints) and signs as soon as a payment is approved, so approvals execute on the fork.
 * Emails print here instead of being sent. Ctrl+C stops everything; all state is discarded.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { it } from "vitest";
import { startAnvil, type Anvil } from "../test/support/anvil.js";
import { agentChecksAndSigns, agentClient, onboardAcme, startApi, type HttpResult } from "../test/support/api.js";
import { agentSignsIntent } from "../test/support/flow.js";
import { actors, createWorld, usdc } from "../test/support/world.js";

const log = (line = "") => {
  console.log(line);
};
const fmt = (base: bigint) => `${(Number(base) / 1e6).toLocaleString("en-US")} USDC`;
const PAYEES = { northwind: actors.northwind, contoso: actors.contoso, unknown: actors.unknown } as const;
type Payee = keyof typeof PAYEES;
const isPayee = (name: string): name is Payee => Object.hasOwn(PAYEES, name);

it("Acme Payments on the L3 dashboard", { timeout: 24 * 60 * 60_000 }, async () => {
  const external = process.env["ANVIL_URL"];
  const anvil: Anvil = external === undefined ? await startAnvil() : { url: external, forkBlock: 0, stop: () => Promise.resolve() };
  const world = await createWorld(anvil.url);

  // The API's clock follows real time; `advance` moves it forward to skip the 24h waits.
  let offsetMs = 0;
  world.clock.now = Date.now();
  const tick = setInterval(() => {
    world.clock.now = Date.now() + offsetMs;
  }, 200);

  const api = await startApi(world, anvil.url, { printEmails: true });
  const stopSweeper = api.sweeper.start(1_000);
  const apiKey = await onboardAcme(api, world);
  await api.admin.setSecurityContact("tenant-acme", "security@acme.test");
  const agent = agentClient(api.baseUrl, apiKey);

  // The agent: submits payments, then signs each one once it is allowed (after approval for holds).
  const waiting = new Map<string, { to: `0x${string}`; amount: bigint }>();
  let next = 5001;
  async function pay(payee: Payee, amount: bigint): Promise<HttpResult> {
    const intentId = `inv-${String(next++)}`;
    const to = PAYEES[payee];
    const result = await agent.submit(await agentSignsIntent(world, { intentId, to, amount }));
    log(`\n  agent → pay ${payee} ${fmt(amount)} as ${intentId}: ${String(result.body.status ?? result.body.error?.code)}`);
    if (result.body.status === "awaiting_signature" || result.body.status === "held") waiting.set(intentId, { to, amount });
    await signReady();
    return result;
  }
  let signing = false;
  async function signReady() {
    if (signing) return;
    signing = true;
    try {
      for (const [intentId, expected] of waiting) {
        const view = await agent.get(intentId);
        if (view.body.status === "awaiting_signature") {
          const signed = await agent.sign(intentId, await agentChecksAndSigns(view.body, { ...expected, safe: world.safe }));
          log(`  agent → signed ${intentId}: ${String(signed.body.status)}${signed.body.execution ? ` in tx ${signed.body.execution.transactionHash}` : ""}`);
          waiting.delete(intentId);
        } else if (view.body.status !== "held") {
          log(`  agent → ${intentId} ended ${String(view.body.status)}`);
          waiting.delete(intentId);
        }
      }
    } catch (error) {
      log(`  agent → error: ${error instanceof Error ? error.message : "unknown"}`);
    } finally {
      signing = false;
    }
  }
  const poll = setInterval(() => void signReady(), 1_000);

  // Local control for the demo only: bound to 127.0.0.1, never part of the product.
  const control = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      let reply: unknown;
      if (req.method === "POST" && url.pathname === "/pay") {
        const to = url.searchParams.get("to") ?? "";
        const amount = Number(url.searchParams.get("amount"));
        if (!isPayee(to) || !Number.isInteger(amount) || amount <= 0 || amount > 1_000_000) {
          res.writeHead(400).end("Use ?to=northwind|contoso|unknown&amount=<whole USDC>\n");
          return;
        }
        reply = (await pay(to, usdc(amount))).body;
      } else if (req.method === "POST" && url.pathname === "/advance") {
        const hours = Number(url.searchParams.get("hours") ?? "24");
        if (!Number.isFinite(hours) || hours <= 0 || hours > 24 * 30) {
          res.writeHead(400).end("Use ?hours=<1..720>\n");
          return;
        }
        offsetMs += hours * 60 * 60_000;
        world.clock.now = Date.now() + offsetMs;
        const swept = await api.sweeper.runOnce();
        log(`\n  clock → +${String(hours)}h. Expired holds: ${String(swept.holdsExpired)}. Policy changes activated: ${String(swept.policiesActivated)}.`);
        reply = { clock: new Date(world.clock.now).toISOString(), ...swept };
      } else {
        res.writeHead(404).end("POST /pay?to=…&amount=… or POST /advance?hours=…\n");
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(`${JSON.stringify(reply, null, 2)}\n`);
    })().catch((error: unknown) => {
      res.writeHead(500).end(`${error instanceof Error ? error.message : "error"}\n`);
    });
  });
  await new Promise<void>((resolve) => control.listen(0, "127.0.0.1", resolve));
  const controlUrl = `http://127.0.0.1:${String((control.address() as AddressInfo).port)}`;

  try {
    log("\nSetting the scene: one paid, one held for approval, one rejected.");
    await pay("northwind", usdc(4_200));
    await pay("contoso", usdc(18_000));
    await pay("unknown", usdc(900));

    const { inviteUrl } = await api.identity.createFirstAdmin("tenant-acme", { email: "you@acme.test", name: "You" });
    log(`\n━━━ Acme Payments is ready (Base Sepolia fork at ${anvil.url}) ━━━`);
    log(`\n1. Open this link in Chrome, Safari or Firefox and create a passkey (one-time, valid 72h):`);
    log(`\n   ${inviteUrl}\n`);
    log(`   Later visits: ${api.dashboardUrl}  (use "localhost", not 127.0.0.1: passkeys are bound to the host name)`);
    log(`\n2. Approve the 18,000 USDC payment in the approval queue. The agent signs, and it executes on the fork.`);
    log(`\n3. Make the agent pay (above 10,000 USDC is held; "unknown" is not whitelisted):`);
    log(`   curl -X POST '${controlUrl}/pay?to=contoso&amount=25000'`);
    log(`   curl -X POST '${controlUrl}/pay?to=unknown&amount=900'`);
    log(`\n4. Loosen the policy (e.g. whitelist the unknown address). It waits 24h; skip ahead with:`);
    log(`   curl -X POST '${controlUrl}/advance?hours=24'`);
    log(`   Unapproved holds expire after 24h too. Skipping ahead also ends your session (30 min idle): sign in again with your passkey.`);
    log(`\n5. Invite a colleague in Members. Their email (with the link) prints here.`);
    log(`\nThe passkey you create is for "localhost"; delete it afterwards in your password manager or OS settings.`);
    log(`Press Ctrl+C to stop. All state is discarded.\n`);
    await new Promise<never>(() => undefined);
  } finally {
    clearInterval(tick);
    clearInterval(poll);
    stopSweeper();
    control.close();
    await api.stop();
    await anvil.stop();
  }
});
