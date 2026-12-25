/**
 * Red team: attacks on the dashboard (L3). Each test is an attacker's attempt; each must fail.
 */
import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { NEW_MEMBER_COOLDOWN_MS } from "../../src/console/identity.js";
import { latestPolicy } from "../../src/console/policy-changes.js";
import { Browser, clearMailbox, firstAdmin, invite, policyForm } from "../support/console.js";
import { actors, createStack, signIntent, usdc, type Stack, type Tenant } from "../support/stack.js";

let stack: Stack;
let a: Tenant;
let b: Tenant;
let aliceA: Browser;
let bobA: Browser;
let eveB: Browser;

const wl = `${actors.northwind}\n${actors.contoso}`;

beforeAll(async () => {
  stack = await createStack();
  a = await stack.onboard("tenant-a", "agent-1");
  b = await stack.onboard("tenant-b", "agent-1");
  await stack.admin.setSecurityContact(b.tenantId, "sec@b.test");
  aliceA = await firstAdmin(stack, a.tenantId, "alice@a.test", "Alice");
  bobA = await invite(stack, aliceA, { email: "bob@a.test", name: "Bob", roles: ["admin", "approver"] });
  eveB = await firstAdmin(stack, b.tenantId, "eve@b.test", "Eve");
  await stack.call("POST", "/v1/intents", a.apiKey, await signIntent(stack, a, { intentId: "inv-a1", to: actors.contoso, amount: usdc(20_000) }));
});
afterAll(async () => {
  await stack.close();
});

describe("tenant isolation", () => {
  it("another tenant's admin can't see, approve or reject our payments", async () => {
    expect((await eveB.get("/dashboard/transactions/inv-a1")).status).toBe(404);
    expect((await eveB.get("/dashboard/approvals")).text).not.toContain("inv-a1");
    expect((await eveB.get("/dashboard/transactions")).text).not.toContain("inv-a1");
    expect((await eveB.post("/dashboard/approvals/inv-a1/approve", { _stage: "options" }, "application/json")).status).toBe(404);
    expect((await eveB.post("/dashboard/approvals/inv-a1/reject")).status).toBe(404);
    expect((await stack.call("GET", "/v1/intents/inv-a1", a.apiKey)).body.status).toBe("held");
  });

  it("another tenant's admin can't touch our members, policy changes or audit log", async () => {
    await aliceA.stepUp("/dashboard/policies/agent-1/propose", policyForm({ whitelist: wl, perTxCap: "60000" }));
    const change = await stack.pool.query<{ change_id: string }>("select change_id from policy_changes where tenant_id = 'tenant-a' and status = 'pending'");
    const changeId = change.rows[0]?.change_id as string;
    expect((await eveB.post(`/dashboard/policy-changes/${changeId}/cancel`)).status).toBe(404);
    expect((await eveB.stepUp(`/dashboard/policy-changes/${changeId}/activate`)).status).toBe(404);
    const bobId = (await stack.identity.listMembers(a.tenantId)).find((m) => m.email === "bob@a.test")?.member_id as string;
    expect((await eveB.stepUp(`/dashboard/members/${bobId}/remove`)).status).toBe(404);
    expect((await eveB.get("/dashboard/members")).text).not.toContain("bob@a.test");
    expect((await eveB.get("/dashboard/audit")).text).not.toContain("inv-a1");
    // Same agent id in both tenants: Eve's proposal changes only tenant B's agent.
    await eveB.stepUp("/dashboard/policies/agent-1/propose", policyForm({ whitelist: actors.northwind, perTxCap: "100", approvalThreshold: "50" }));
    expect((await latestPolicy(stack.pool, a.tenantId, "agent-1"))?.version).toBe(1);
    expect((await latestPolicy(stack.pool, b.tenantId, "agent-1"))?.version).toBe(2);
    await aliceA.post(`/dashboard/policy-changes/${changeId}/cancel`);
  });

  it("a step-up challenge issued in one tenant can't be redeemed in another", async () => {
    // Tenant B has a hold with the same intent id.
    const held = await stack.call("POST", "/v1/intents", b.apiKey, await signIntent(stack, b, { intentId: "inv-a1", to: actors.northwind, amount: usdc(60) }));
    expect(held.body.status).toBe("held");
    const options = await aliceA.stepUpOptions("/dashboard/approvals/inv-a1/approve");
    const assertion = JSON.stringify(aliceA.authenticator.get(options));
    const reply = await eveB.post("/dashboard/approvals/inv-a1/approve", { assertion }, "application/json");
    expect(reply.status).toBe(403);
    expect(reply.json().error?.code).toBe("STEP_UP_MISMATCH");
    expect((await stack.call("GET", "/v1/intents/inv-a1", b.apiKey)).body.status).toBe("held");
  });
});

describe("stolen credentials", () => {
  it("a stolen session cookie can browse but can't approve: approval needs the passkey itself", async () => {
    const thief = new Browser(stack);
    thief.cookie = bobA.cookie;
    expect((await thief.get("/dashboard/approvals")).status).toBe(200);
    // The thief's own authenticator has no passkey for Bob.
    const attempt = await thief.post("/dashboard/approvals/inv-a1/approve", { _stage: "options" }, "application/json");
    const options = attempt.json<PublicKeyCredentialRequestOptionsJSON>();
    expect(() => thief.authenticator.get(options)).toThrow(/NotAllowedError/);
    // So it signs with a passkey of its own making.
    thief.authenticator.create({ challenge: "AAAA", rp: { id: "localhost", name: "x" }, user: { id: "AAAA", name: "x", displayName: "x" }, pubKeyCredParams: [] });
    const forged = thief.authenticator.get({ ...options, allowCredentials: [] });
    const reply = await thief.post("/dashboard/approvals/inv-a1/approve", { assertion: JSON.stringify(forged) }, "application/json");
    expect(reply.status).toBe(401);
    expect((await stack.call("GET", "/v1/intents/inv-a1", a.apiKey)).body.status).toBe("held");
  });

  it("a tampered passkey signature is refused", async () => {
    const options = await bobA.stepUpOptions("/dashboard/approvals/inv-a1/approve");
    const assertion = bobA.authenticator.get(options);
    const signature = Buffer.from(assertion.response.signature, "base64url");
    signature[signature.length - 1] = (signature.at(-1) ?? 0) ^ 0xff;
    const forged = { ...assertion, response: { ...assertion.response, signature: signature.toString("base64url") } };
    const reply = await bobA.post("/dashboard/approvals/inv-a1/approve", { assertion: JSON.stringify(forged) }, "application/json");
    expect(reply.json().error?.code).toBe("PASSKEY_INVALID");
  });

  it("a confirmation can't be replayed after it was used", async () => {
    await stack.call("POST", "/v1/intents", a.apiKey, await signIntent(stack, a, { intentId: "inv-a2", to: actors.contoso, amount: usdc(11_000) }));
    const options = await bobA.stepUpOptions("/dashboard/approvals/inv-a2/approve");
    const assertion = JSON.stringify(bobA.authenticator.get(options));
    expect((await bobA.post("/dashboard/approvals/inv-a2/approve", { assertion })).status).toBe(303);
    await stack.call("POST", "/v1/intents/inv-a2/cancel", a.apiKey);
    const replay = await bobA.post("/dashboard/approvals/inv-a2/approve", { assertion }, "application/json");
    expect(replay.status).toBe(409);
  });

  it("the agent's API key opens nothing in the dashboard, and the agent API has no policy or approval routes", async () => {
    const reply = await stack.app.request("/dashboard/approvals", { headers: { authorization: `Bearer ${a.apiKey}` } });
    expect(reply.status).toBe(303);
    for (const path of ["/v1/policies", "/v1/intents/inv-a1/approve", "/v1/members"]) {
      expect((await stack.call("POST", path, a.apiKey, {})).status, path).toBe(404);
    }
  });

  it("a session token we didn't issue is never accepted (no fixation)", async () => {
    // The attacker plants a cookie value in the victim's browser, then the victim signs in.
    const planted = "A".repeat(43);
    const victim = new Browser(stack, aliceA.authenticator);
    victim.cookie = planted;
    expect((await victim.get("/dashboard/approvals")).status).toBe(303);
    expect((await victim.login()).status).toBe(200);
    expect(victim.cookie).not.toBe(planted);
    const attacker = new Browser(stack);
    attacker.cookie = planted;
    expect((await attacker.get("/dashboard/approvals")).status).toBe(303);
  });

  it("invitation links can't be guessed", async () => {
    for (const token of ["x", "A".repeat(43), "../../login"]) {
      expect((await new Browser(stack).get(`/dashboard/invite/${encodeURIComponent(token)}`)).status).toBe(404);
    }
  });
});

describe("hijacked admin account (D21, D28)", () => {
  it("can't skip the 24h delay by inviting a fresh second admin, and everyone hears about it", async () => {
    await clearMailbox(stack);
    // The attacker controls Alice's session and passkey. They invite an accomplice as admin…
    const mallory = await invite(stack, aliceA, { email: "mallory@evil.test", name: "Mallory", roles: ["admin"] });
    // …and propose adding their own address to the whitelist.
    await aliceA.stepUp("/dashboard/policies/agent-1/propose", policyForm({ whitelist: `${wl}\n${actors.stranger.address}` }));
    const change = await stack.pool.query<{ change_id: string }>("select change_id from policy_changes where tenant_id = 'tenant-a' and status = 'pending'");
    const changeId = change.rows[0]?.change_id as string;
    const early = await mallory.stepUp(`/dashboard/policy-changes/${changeId}/activate`);
    expect(early.status).toBe(403);
    expect(early.text).toContain("after 24h of membership");

    // Bob was told about both, and cancels the change and removes Mallory.
    await stack.sweeper.runOnce();
    const toBob = stack.emails.filter((m) => m.to === "bob@a.test").map((m) => m.subject);
    expect(toBob).toEqual(expect.arrayContaining(["Mallory was invited to tenant-a Inc.", "Pending policy change for agent-1: activates in 24h"]));
    expect((await bobA.post(`/dashboard/policy-changes/${changeId}/cancel`)).status).toBe(303);
    const malloryId = (await stack.identity.listMembers(a.tenantId)).find((m) => m.email === "mallory@evil.test")?.member_id as string;
    expect((await bobA.stepUp(`/dashboard/members/${malloryId}/remove`)).status).toBe(303);
    expect((await latestPolicy(stack.pool, a.tenantId, "agent-1"))?.parsed.whitelist).not.toContain(actors.stranger.address.toLowerCase());
  });

  it("even after 24h, the proposer can never be their own second admin", async () => {
    await aliceA.stepUp("/dashboard/policies/agent-1/propose", policyForm({ whitelist: wl, rolling24hCap: "500000" }));
    const change = await stack.pool.query<{ change_id: string }>("select change_id from policy_changes where tenant_id = 'tenant-a' and status = 'pending'");
    await stack.pool.query("update members set activated_ms = activated_ms - $1 where tenant_id = 'tenant-a'", [NEW_MEMBER_COOLDOWN_MS]);
    const self = await aliceA.stepUp(`/dashboard/policy-changes/${change.rows[0]?.change_id ?? ""}/activate`);
    expect(self.status).toBe(403);
    expect(self.text).toContain("A second admin must activate");
  });
});
