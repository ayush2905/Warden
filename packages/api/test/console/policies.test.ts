import { parsePolicy, type Policy } from "@agent-compliance/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readAudit } from "../../src/audit.js";
import { NEW_MEMBER_COOLDOWN_MS, type Session, type StepUpEvidence } from "../../src/console/identity.js";
import { POLICY_DELAY_MS, classify, latestPolicy } from "../../src/console/policy-changes.js";
import { parsePolicyForm } from "../../src/console/routes.js";
import { afterQuery, clearMailbox, firstAdmin, invite, policyForm, type Browser } from "../support/console.js";
import { actors, createStack, signIntent, usdc, type Stack } from "../support/stack.js";

let stack: Stack;
let n = 0;

beforeAll(async () => {
  stack = await createStack();
});
afterAll(async () => {
  await stack.close();
});

const DAY = 24 * 60 * 60_000;
const wl = `${actors.northwind}\n${actors.contoso}`;

/** Acme's policy as the form shows it: 50k / 100k / 10k / 24h / Northwind + Contoso. */
const current = (overrides: Parameters<typeof policyForm>[0] = {}) => policyForm({ whitelist: wl, ...overrides });

async function tenantWithAdmins(admins = 2) {
  n += 1;
  const tenant = await stack.onboard(`tenant-pol-${String(n)}`, "agent-1");
  const alice = await firstAdmin(stack, tenant.tenantId);
  const others: Browser[] = [];
  for (let i = 1; i < admins; i += 1) others.push(await invite(stack, alice, { email: `admin${String(i)}@acme.test`, name: `Admin ${String(i)}`, roles: ["admin"] }));
  return { tenant, alice, bob: others[0] as Browser };
}

const propose = (b: Browser, agentId: string, form: Record<string, string>) => b.stepUp(`/dashboard/policies/${agentId}/propose`, form);

async function pendingChange(tenantId: string) {
  const r = await stack.pool.query<{ change_id: string }>("select change_id from policy_changes where tenant_id = $1 and status = 'pending'", [tenantId]);
  return r.rows[0]?.change_id as string;
}

/** Fresh sessions after moving the clock past the idle timeout. */
async function relogin(...browsers: Browser[]) {
  for (const b of browsers) await b.login();
}

describe("classify (D21)", () => {
  const base = parsePolicy({
    tenantId: "t",
    agentId: "a",
    policyId: "p",
    version: 1,
    perTxCap: "100",
    rolling24hCap: "1000",
    approvalThreshold: "50",
    holdTtlMs: 1000,
    whitelist: ["0x00000000000000000000000000000000000000a1", "0x00000000000000000000000000000000000000a2"],
  }) as { ok: true; value: Policy };
  const with_ = (o: Partial<Policy>): Policy => ({ ...base.value, ...o });

  it("a first policy loosens; an identical one is no change", () => {
    expect(classify(null, base.value)).toBe("loosen");
    expect(classify(base.value, with_({ version: 2 }))).toBe("same");
  });
  it("lower limits, a lower threshold, shorter holds and a smaller whitelist tighten", () => {
    expect(classify(base.value, with_({ perTxCap: 99n }))).toBe("tighten");
    expect(classify(base.value, with_({ rolling24hCap: 1n, approvalThreshold: 0n, holdTtlMs: 1 }))).toBe("tighten");
    expect(classify(base.value, with_({ whitelist: ["0x00000000000000000000000000000000000000a1"] }))).toBe("tighten");
  });
  it("anything that allows more loosens", () => {
    expect(classify(base.value, with_({ perTxCap: 101n }))).toBe("loosen");
    expect(classify(base.value, with_({ rolling24hCap: 1001n }))).toBe("loosen");
    expect(classify(base.value, with_({ approvalThreshold: 51n }))).toBe("loosen");
    expect(classify(base.value, with_({ holdTtlMs: 1001 }))).toBe("loosen");
    expect(classify(base.value, with_({ whitelist: ["0x00000000000000000000000000000000000000a1", "0x00000000000000000000000000000000000000a3"] }))).toBe("loosen");
    // Tighter caps don't buy a new recipient.
    expect(classify(base.value, with_({ perTxCap: 1n, whitelist: [...base.value.whitelist, "0x00000000000000000000000000000000000000a3" as const].sort() }))).toBe("loosen");
  });
});

describe("tightening applies at once", () => {
  it("lowers the cap now, tells everyone, and the next decision uses it", async () => {
    const { tenant, alice } = await tenantWithAdmins(1);
    await clearMailbox(stack);
    const reply = await propose(alice, "agent-1", current({ perTxCap: "5000", approvalThreshold: "1000" }));
    expect(reply.location).toBe("/dashboard/policies?ok=tightened");
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.version).toBe(2);
    const paid = await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-t1", to: actors.northwind, amount: usdc(6_000) }));
    expect(paid.body).toMatchObject({ status: "rejected", decision: { policyVersion: 2 } });
    await stack.sweeper.runOnce();
    expect(stack.emails.some((m) => m.to === "alice@acme.test" && m.subject.includes("tightened"))).toBe(true);
    const audit = await readAudit(stack.pool, tenant.tenantId);
    const changed = audit.filter((e) => e.kind === "policy_changed").at(-1);
    expect(JSON.parse(changed?.body ?? "{}")).toMatchObject({ version: 2, activation: "immediate", direction: "tighten", stepUp: { action: { type: "propose_policy" } } });
    const page = await alice.get("/dashboard/policies");
    expect(page.text).toContain("Active: version 2");
    expect(page.text).toContain("immediate");
  });

  it("a tightening replaces a pending loosening", async () => {
    const { tenant, alice } = await tenantWithAdmins(1);
    await stack.admin.setSecurityContact(tenant.tenantId, "sec@acme.test");
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    const loosening = await pendingChange(tenant.tenantId);
    expect((await propose(alice, "agent-1", current({ perTxCap: "40000" }))).location).toBe("/dashboard/policies?ok=tightened");
    const rows = await stack.pool.query<{ status: string; resolution: string }>("select status, resolution from policy_changes where change_id = $1", [loosening]);
    expect(rows.rows[0]).toMatchObject({ status: "cancelled", resolution: expect.stringMatching(/^replaced by tightening/) as string });
    stack.clock.now += DAY + 1;
    await stack.sweeper.runOnce();
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.parsed.perTxCap).toBe(usdc(40_000));
  });
});

describe("loosening waits 24 hours (D21, D28)", () => {
  it("is pending, announced to everyone, and activates by itself after 24 hours", async () => {
    const { tenant, alice } = await tenantWithAdmins(2);
    await clearMailbox(stack);
    const reply = await propose(alice, "agent-1", current({ perTxCap: "80000", whitelist: `${wl}\n${actors.unknown}` }));
    expect(reply.location).toBe("/dashboard/policies?ok=pending");
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.version).toBe(1);
    await stack.sweeper.runOnce();
    const pendingMails = stack.emails.filter((m) => m.subject.startsWith("Pending policy change"));
    expect(pendingMails.map((m) => m.to).sort()).toEqual(["admin1@acme.test", "alice@acme.test"]);
    expect((await alice.get("/dashboard/policies")).text).toContain("Activates automatically at");

    // Still pending just before the deadline.
    stack.clock.now += POLICY_DELAY_MS - 1;
    expect((await stack.sweeper.runOnce()).policiesActivated).toBe(0);
    stack.clock.now += 1;
    expect((await stack.sweeper.runOnce()).policiesActivated).toBe(1);
    const active = await latestPolicy(stack.pool, tenant.tenantId, "agent-1");
    expect(active).toMatchObject({ version: 2, parsed: { perTxCap: usdc(80_000) } });
    const entry = (await readAudit(stack.pool, tenant.tenantId)).filter((e) => e.kind === "policy_changed").at(-1);
    expect(JSON.parse(entry?.body ?? "{}")).toMatchObject({ activation: "time_delay", activatedBy: "system" });
    await relogin(alice);
    expect((await alice.get("/dashboard/policies")).text).toContain("automatic (24h delay)");
  });

  it("only one change per policy can be pending", async () => {
    const { tenant, alice } = await tenantWithAdmins(2);
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    const second = await propose(alice, "agent-1", current({ rolling24hCap: "200000" }));
    expect(second.status).toBe(409);
    expect(second.text).toContain("Another change to this policy is pending");
    expect(await pendingChange(tenant.tenantId)).toBeDefined();
    expect((await alice.get("/dashboard/policies")).text).not.toContain("Propose a change");
  });

  it("a single-member tenant needs a security contact, who is then told", async () => {
    const { tenant, alice } = await tenantWithAdmins(1);
    const refused = await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    expect(refused.status).toBe(409);
    expect(refused.text).toContain("needs a security contact");
    await stack.admin.setSecurityContact(tenant.tenantId, "SOC@acme.test");
    await clearMailbox(stack);
    expect((await propose(alice, "agent-1", current({ perTxCap: "60000" }))).status).toBe(303);
    await stack.sweeper.runOnce();
    expect(stack.emails.map((m) => m.to).sort()).toEqual(["alice@acme.test", "soc@acme.test"]);
    await expect(stack.admin.setSecurityContact(tenant.tenantId, "not an email")).rejects.toMatchObject({ code: "INVALID_EMAIL" });
  });
});

describe("activating early and cancelling", () => {
  it("a second admin with 24h of membership activates early; the proposer can't", async () => {
    const { tenant, alice, bob } = await tenantWithAdmins(2);
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    const changeId = await pendingChange(tenant.tenantId);
    expect((await alice.get("/dashboard/policies")).text).not.toContain("Activate now");
    const self = await alice.stepUp(`/dashboard/policy-changes/${changeId}/activate`);
    expect(self.status).toBe(403);
    expect(self.text).toContain("A second admin must activate");

    // Bob just joined: a stolen admin account could have invited him to skip the delay.
    const tooNew = await bob.stepUp(`/dashboard/policy-changes/${changeId}/activate`);
    expect(tooNew.status).toBe(403);
    expect(tooNew.text).toContain("after 24h of membership");

    // Let Bob's membership age without the change activating first.
    await stack.pool.query("update members set activated_ms = activated_ms - $2 where tenant_id = $1", [tenant.tenantId, NEW_MEMBER_COOLDOWN_MS]);
    expect((await bob.get("/dashboard/policies")).text).toContain("Activate now (second admin)");
    const early = await bob.stepUp(`/dashboard/policy-changes/${changeId}/activate`);
    expect(early.location).toBe("/dashboard/policies?ok=activated");
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.version).toBe(2);
    const entry = (await readAudit(stack.pool, tenant.tenantId)).filter((e) => e.kind === "policy_changed").at(-1);
    expect(JSON.parse(entry?.body ?? "{}")).toMatchObject({ activation: "second_admin", stepUp: { action: { type: "activate_policy_change", changeId } } });
    expect((await bob.stepUp(`/dashboard/policy-changes/${changeId}/activate`)).status).toBe(409);
    expect((await bob.stepUp("/dashboard/policy-changes/pc_nope/activate")).status).toBe(404);
  });

  it("any admin or approver can cancel; viewers can't", async () => {
    const { tenant, alice } = await tenantWithAdmins(1);
    const approver = await invite(stack, alice, { email: "appr@acme.test", name: "Appr", roles: ["approver"] });
    const viewer = await invite(stack, alice, { email: "view@acme.test", name: "View", roles: ["viewer"] });
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    const changeId = await pendingChange(tenant.tenantId);
    expect((await viewer.get("/dashboard/policies")).text).not.toContain("Cancel change");
    expect((await viewer.post(`/dashboard/policy-changes/${changeId}/cancel`)).status).toBe(403);
    expect((await approver.get("/dashboard/policies")).text).toContain("Cancel change");
    expect((await approver.post(`/dashboard/policy-changes/${changeId}/cancel`)).location).toBe("/dashboard/policies?ok=cancelled");
    expect((await approver.post(`/dashboard/policy-changes/${changeId}/cancel`)).status).toBe(409);
    stack.clock.now += DAY + 1;
    await stack.sweeper.runOnce();
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.version).toBe(1);
    const kinds = (await readAudit(stack.pool, tenant.tenantId)).map((e) => e.kind);
    expect(kinds).toContain("policy_change_cancelled");
  });

  it("non-admins can't propose or activate, even calling the backend directly", async () => {
    const { tenant, alice } = await tenantWithAdmins(1);
    const approver = await invite(stack, alice, { email: "appr@acme.test", name: "Appr", roles: ["approver"] });
    expect((await approver.stepUp("/dashboard/policies/agent-1/propose", current({ perTxCap: "1" }))).status).toBe(403);
    expect((await approver.get("/dashboard/policies")).text).not.toContain("Propose a change");
    const session: Session = { tenantId: tenant.tenantId, tenantName: "x", memberId: "m", name: "x", email: "x@x.test", roles: ["approver"], credentialId: "c" };
    const evidence = {} as StepUpEvidence;
    await expect(stack.policyChanges.propose(session, "agent-1", {}, evidence)).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(stack.policyChanges.activateEarly(session, "x", evidence)).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(stack.policyChanges.cancel({ ...session, roles: ["viewer"] }, "x")).rejects.toMatchObject({ code: "FORBIDDEN" });
  });

  it("a change made stale by another policy write is cancelled, not applied", async () => {
    const { tenant, alice } = await tenantWithAdmins(2);
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    // An operator seeding (tests/demos only) moves the policy underneath the pending change.
    await stack.admin.setPolicy({ tenantId: tenant.tenantId, agentId: "agent-1", actor: "operator", policy: { policyId: "p", perTxCap: "1", rolling24hCap: "1", approvalThreshold: "1", holdTtlMs: 1000, whitelist: [] } });
    stack.clock.now += DAY + 1;
    expect((await stack.sweeper.runOnce()).policiesActivated).toBe(0);
    const latest = await latestPolicy(stack.pool, tenant.tenantId, "agent-1");
    expect(latest?.parsed.perTxCap).toBe(1n);
    const row = await stack.pool.query<{ status: string; resolution: string }>("select status, resolution from policy_changes where tenant_id = $1", [tenant.tenantId]);
    expect(row.rows[0]).toMatchObject({ status: "cancelled", resolution: expect.stringMatching(/^stale/) as string });
  });

  it("skips a due change that was cancelled while the sweeper ran", async () => {
    const { tenant, alice } = await tenantWithAdmins(2);
    await propose(alice, "agent-1", current({ perTxCap: "60000" }));
    const changeId = await pendingChange(tenant.tenantId);
    stack.clock.now += DAY + 1;
    await relogin(alice);
    const restore = afterQuery(stack, "select tenant_id, change_id from policy_changes", () => alice.post(`/dashboard/policy-changes/${changeId}/cancel`));
    expect(await stack.policyChanges.activateDue()).toBe(0);
    restore();
    expect((await latestPolicy(stack.pool, tenant.tenantId, "agent-1"))?.version).toBe(1);
  });
});

describe("a new agent's first policy", () => {
  it("is a loosening from 'refuse everything' and gets a default policy id", async () => {
    const { tenant, alice, bob } = await tenantWithAdmins(2);
    const safe = "0x00000000000000000000000000000000000000b2";
    stack.chain.setups.set(safe, { owners: [actors.agent.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n });
    await stack.admin.registerAgent({ tenantId: tenant.tenantId, agentId: "agent-2", safe, agentAddress: actors.agent.address });
    expect((await alice.get("/dashboard/policies")).text).toContain("No policy yet");
    expect((await propose(alice, "agent-2", current())).location).toBe("/dashboard/policies?ok=pending");
    await stack.pool.query("update members set activated_ms = activated_ms - $2 where tenant_id = $1", [tenant.tenantId, NEW_MEMBER_COOLDOWN_MS]);
    await bob.stepUp(`/dashboard/policy-changes/${await pendingChange(tenant.tenantId)}/activate`);
    expect(await latestPolicy(stack.pool, tenant.tenantId, "agent-2")).toMatchObject({ version: 1, raw: { policyId: "policy-agent-2" } });
  });
});

describe("input checks", () => {
  it("rejects bad amounts, hours, addresses and oversized whitelists before asking for a passkey", async () => {
    const { alice } = await tenantWithAdmins(1);
    const cases: [Record<string, string>, RegExp][] = [
      [current({ perTxCap: "1e6" }), /Per payment cap must be a USDC amount/],
      [current({ rolling24hCap: "-5" }), /24h cap must be/],
      [current({ approvalThreshold: "1.0000001" }), /Approval threshold must be/],
      [current({ holdTtlHours: "0" }), /whole number of hours/],
      [current({ holdTtlHours: "169" }), /whole number of hours/],
      [current({ holdTtlHours: "2.5" }), /whole number of hours/],
      [current({ whitelist: "0x1234" }), /Not an address/],
      [current({ whitelist: Array.from({ length: 501 }, (_, i) => `0x${i.toString(16).padStart(40, "0")}`).join("\n") }), /At most 500/],
      [current(), /same as the active policy/],
    ];
    for (const [form, message] of cases) {
      const reply = await propose(alice, "agent-1", form);
      expect(reply.status, String(message)).toBe(400);
      expect(reply.text).toMatch(message);
    }
    expect((await propose(alice, "agent-nope", current({ perTxCap: "1" }))).status).toBe(404);
  });

  it("parses the form to base units, deduplicated and sorted", () => {
    expect(parsePolicyForm({ ...current({ perTxCap: "1,250.5", whitelist: `${actors.contoso.toUpperCase().replace("0X", "0x")}, ${actors.northwind}\n${actors.contoso}` }) })).toEqual({
      perTxCap: "1250500000",
      rolling24hCap: usdc(100_000).toString(),
      approvalThreshold: usdc(10_000).toString(),
      holdTtlMs: DAY,
      whitelist: [actors.contoso, actors.northwind].sort(),
    });
    expect(() => parsePolicyForm({})).toThrow(/whole number of hours/);
  });

  it("the backend re-validates whatever reaches it", async () => {
    const { tenant } = await tenantWithAdmins(1);
    const session: Session = { tenantId: tenant.tenantId, tenantName: "x", memberId: "m", name: "x", email: "x@x.test", roles: ["admin"], credentialId: "c" };
    const evidence = {} as StepUpEvidence;
    await expect(stack.policyChanges.propose(session, "agent-1", { perTxCap: 5 }, evidence)).rejects.toMatchObject({ code: "INVALID_POLICY", message: "Policy fields are malformed." });
    await expect(
      stack.policyChanges.propose(session, "agent-1", { perTxCap: "1", rolling24hCap: "1", approvalThreshold: "1", holdTtlMs: 1000, whitelist: ["not-an-address"] }, evidence),
    ).rejects.toMatchObject({ code: "INVALID_POLICY", message: expect.stringMatching(/^Policy is invalid/) as string });
  });
});
