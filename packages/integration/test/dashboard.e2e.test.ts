/**
 * L3 end to end: people in real browsers (headless Chromium) with passkeys use the dashboard
 * while the agent talks to the API, all against a Base Sepolia fork. Payments really move.
 *
 * Covers the L3 gate: sign-up from an invitation, passkey sign-in, approving a held payment
 * with a fresh passkey check, inviting a second admin, a loosening policy change activated
 * by that second admin, and the change taking effect on-chain.
 */
import { verifyAuditChain } from "@agent-compliance/api";
import type { Browser } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startAnvil, type Anvil } from "./support/anvil.js";
import { agentChecksAndSigns, agentClient, onboardAcme, startApi, type Api } from "./support/api.js";
import { agentSignsIntent } from "./support/flow.js";
import { launchBrowser, person, type Person } from "./support/people.js";
import { actors, createWorld, usdc, type World } from "./support/world.js";

let anvil: Anvil;
let world: World;
let api: Api;
let browser: Browser;
let agent: ReturnType<typeof agentClient>;
let alice: Person;
let bob: Person;

beforeAll(async () => {
  anvil = await startAnvil();
  world = await createWorld(anvil.url);
  api = await startApi(world, anvil.url);
  agent = agentClient(api.baseUrl, await onboardAcme(api, world));
  browser = await launchBrowser();
  alice = await person(browser);
  bob = await person(browser);
});

afterAll(async () => {
  await browser.close();
  await api.stop();
  await anvil.stop();
});

async function pay(intentId: string, to: `0x${string}`, amount: bigint) {
  return agent.submit(await agentSignsIntent(world, { intentId, to, amount }));
}

describe("the dashboard in a real browser", () => {
  it("Alice joins from the operator's invitation link by creating a passkey", async () => {
    const { inviteUrl } = await api.identity.createFirstAdmin("tenant-acme", { email: "alice@acme.test", name: "Alice" });
    await alice.page.goto(inviteUrl.replace(/^http:\/\/localhost:\d+/, api.dashboardUrl.replace(/\/dashboard$/, "")));
    await expect.poll(() => alice.page.textContent("h1")).toBe("Join Acme Payments");
    await alice.page.click("#register-passkey");
    await alice.page.waitForURL(/\/dashboard\/approvals$/);
    expect(await alice.page.textContent("h1")).toBe("Approval queue");
    expect(await alice.page.textContent("header .who")).toContain("Alice · Acme Payments · admin, approver");
  });

  it("she approves a held payment with a fresh passkey check, and the agent's payment executes", async () => {
    const held = await pay("inv-3001", actors.contoso, usdc(18_000));
    expect(held.body.status).toBe("held");
    await alice.page.goto(`${api.dashboardUrl}/approvals`);
    expect(await alice.page.textContent("table")).toContain("18,000 USDC");
    await alice.page.click("text=Approve with passkey");
    await alice.page.waitForURL(/ok=approved/);
    expect(await alice.page.textContent(".flash")).toContain("the agent can now sign");

    const ready = await agent.get("inv-3001");
    expect(ready.body.status).toBe("awaiting_signature");
    const signed = await agent.sign("inv-3001", await agentChecksAndSigns(ready.body, { to: actors.contoso, amount: usdc(18_000), safe: world.safe }));
    expect(signed.body.status).toBe("executed");
    expect(await world.balanceOf(actors.contoso)).toBe(usdc(18_000));

    await alice.page.goto(`${api.dashboardUrl}/transactions/inv-3001`);
    expect(await alice.page.textContent("h1")).toContain("executed");
    const link = await alice.page.getAttribute(`a[href^="https://sepolia.basescan.org/tx/"]`, "href");
    expect(link).toBe(`https://sepolia.basescan.org/tx/${signed.body.execution?.transactionHash ?? ""}`);
    expect(await alice.page.textContent("main")).toContain("human_approval");
  });

  it("she rejects a held payment", async () => {
    expect((await pay("inv-3002", actors.northwind, usdc(12_000))).body.status).toBe("held");
    await alice.page.goto(`${api.dashboardUrl}/approvals`);
    await alice.page.click("text=Reject");
    await alice.page.waitForURL(/ok=rejected/);
    expect((await agent.get("inv-3002")).body.status).toBe("rejected");
  });

  it("she invites Bob as a second admin; Bob joins from the emailed link", async () => {
    await alice.page.goto(`${api.dashboardUrl}/members`);
    await alice.page.fill("#invite-name", "Bob");
    await alice.page.fill("#invite-email", "bob@acme.test");
    await alice.page.check('input[name=roles][value=admin]');
    await alice.page.uncheck('input[name=roles][value=viewer]');
    await alice.page.click("text=Invite with passkey");
    await alice.page.waitForURL(/ok=invited/);

    await api.sweeper.runOnce();
    const email = api.emails.find((m) => m.to === "bob@acme.test");
    const link = /(http:\/\/localhost:\d+\/dashboard\/invite\/\S+)/.exec(email?.text ?? "")?.[1];
    expect(link).toBeDefined();
    await bob.page.goto(link ?? "");
    await bob.page.click("#register-passkey");
    await bob.page.waitForURL(/\/dashboard\/approvals$/);
    expect(await bob.page.textContent("header .who")).toContain("Bob · Acme Payments · admin");
    // Alice was told too.
    expect(api.emails.some((m) => m.to === "alice@acme.test" && m.subject === "Bob was invited to Acme Payments")).toBe(true);
  });

  it("a loosening change waits; Bob can't activate it while new; later he can, and it takes effect on-chain", async () => {
    // The unknown address is not whitelisted yet.
    expect((await pay("inv-3003", actors.unknown, usdc(900))).body.status).toBe("rejected");

    await alice.page.goto(`${api.dashboardUrl}/policies`);
    const whitelist = alice.page.locator('textarea[name="whitelist"]');
    await whitelist.fill(`${(await whitelist.inputValue()).trim()}\n${actors.unknown}`);
    await alice.page.click("text=Review and confirm with passkey");
    await alice.page.waitForURL(/ok=pending/);
    expect(await alice.page.textContent("main")).toContain("Activates automatically at");
    // The proposer can't activate her own change.
    expect(await alice.page.locator("text=Activate now (second admin)").count()).toBe(0);

    await bob.page.goto(`${api.dashboardUrl}/policies`);
    await bob.page.click("text=Activate now (second admin)");
    await expect.poll(() => bob.page.textContent("#error")).toContain("after 24h of membership");

    // A day later (membership aged in the database; the change itself would also auto-activate now).
    await api.pool.query("update members set activated_ms = activated_ms - $1 where email = 'bob@acme.test'", [24 * 60 * 60_000]);
    await bob.page.reload();
    await bob.page.click("text=Activate now (second admin)");
    await bob.page.waitForURL(/ok=activated/);
    expect(await bob.page.textContent("main")).toContain("Active: version 2");

    const paid = await pay("inv-3004", actors.unknown, usdc(900));
    expect(paid.body).toMatchObject({ status: "awaiting_signature", decision: { policyVersion: 2 } });
    const signed = await agent.sign("inv-3004", await agentChecksAndSigns(paid.body, { to: actors.unknown, amount: usdc(900), safe: world.safe }));
    expect(signed.body.status).toBe("executed");
    expect(await world.balanceOf(actors.unknown)).toBe(usdc(900));
  });

  it("sign out, then back in with the passkey", async () => {
    await alice.page.goto(`${api.dashboardUrl}/approvals`);
    await alice.page.click("text=Sign out");
    await alice.page.waitForURL(/\/dashboard\/login$/);
    await alice.page.goto(`${api.dashboardUrl}/approvals`);
    await alice.page.waitForURL(/\/dashboard\/login$/);
    await alice.page.click("#login-passkey");
    await alice.page.waitForURL(/\/dashboard\/approvals$/);
    expect(await alice.page.textContent("header .who")).toContain("Alice");
  });

  it("the audit page verifies the whole chain, and no page hit a CSP violation or script error", async () => {
    await alice.page.goto(`${api.dashboardUrl}/audit`);
    expect(await alice.page.textContent(".flash")).toMatch(/Chain verified: \d+ entries/);
    const verification = await verifyAuditChain(api.pool, "tenant-acme", api.engine);
    expect(verification).toMatchObject({ ok: true });
    // The one expected error: the browser logs the 403 from Bob's refused early activation.
    const unexpected = [...alice.problems, ...bob.problems].filter((p) => !p.includes("403"));
    expect(unexpected).toEqual([]);
  });
});
