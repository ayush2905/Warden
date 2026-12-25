import { createHash, createPublicKey, verify } from "node:crypto";
import { canonicalize } from "@agent-compliance/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readAudit } from "../../src/audit.js";
import type { StepUpEvidence } from "../../src/console/identity.js";
import { Browser, afterQuery, clearMailbox, firstAdmin, invite } from "../support/console.js";
import type { StoredCredential } from "../support/authenticator.js";
import { actors, createStack, signIntent, signSafeTx, usdc, type Stack, type Tenant } from "../support/stack.js";

let stack: Stack;
let n = 0;

beforeAll(async () => {
  stack = await createStack();
});
afterAll(async () => {
  await stack.close();
});

/** A tenant with Alice (admin + approver), Bob (approver) and Vera (viewer), and one held payment. */
async function team() {
  n += 1;
  const tenant = await stack.onboard(`tenant-ap-${String(n)}`, "agent-1");
  const alice = await firstAdmin(stack, tenant.tenantId);
  const bob = await invite(stack, alice, { email: "bob@acme.test", name: "Bob", roles: ["approver"] });
  const vera = await invite(stack, alice, { email: "vera@acme.test", name: "Vera", roles: ["viewer"] });
  return { tenant, alice, bob, vera };
}

async function hold(tenant: Tenant, intentId: string, amount = usdc(18_000), to = actors.contoso) {
  const reply = await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId, to, amount }));
  expect(reply.body.status).toBe("held");
  return reply;
}

describe("approval queue", () => {
  it("a held payment is queued and every approver is emailed", async () => {
    const { tenant, vera } = await team();
    await clearMailbox(stack);
    await hold(tenant, "inv-q1");
    await stack.sweeper.runOnce();
    const recipients = stack.emails.filter((m) => m.subject.startsWith("Approval needed")).map((m) => m.to);
    expect(recipients.sort()).toEqual(["alice@acme.test", "bob@acme.test"]);
    expect(stack.emails.find((m) => m.to === "bob@acme.test")?.subject).toBe(`Approval needed: 18000 USDC to ${actors.contoso}`);
    const page = await vera.get("/dashboard/approvals");
    expect(page.text).toContain("inv-q1");
    expect(page.text).toContain("18,000 USDC");
    expect(page.text).toContain("Approvers only");
    expect(page.text).not.toContain("Approve with passkey");
  });

  it("approving needs a fresh passkey check bound to this payment, and the evidence verifies on its own", async () => {
    const { tenant, bob } = await team();
    await hold(tenant, "inv-q2");
    const page = await bob.get("/dashboard/approvals");
    expect(page.text).toContain("Approve with passkey");

    const approved = await bob.stepUp("/dashboard/approvals/inv-q2/approve");
    expect(approved.status).toBe(303);
    expect(approved.location).toBe("/dashboard/approvals?ok=approved");
    expect((await bob.get(approved.location ?? "")).text).toContain("the agent can now sign");
    const view = await stack.call("GET", "/v1/intents/inv-q2", tenant.apiKey);
    expect(view.body.status).toBe("awaiting_signature");
    const bobId = (await stack.identity.listMembers(tenant.tenantId)).find((m) => m.email === "bob@acme.test")?.member_id;
    expect(view.body.approval?.approverId).toBe(bobId);

    // Evidence: the approval entry holds the passkey assertion over a challenge that commits to the payment.
    const entry = (await readAudit(stack.pool, tenant.tenantId, "inv-q2")).find((e) => e.kind === "human_approval");
    const { stepUp } = JSON.parse(entry?.body ?? "{}") as { stepUp: StepUpEvidence };
    expect(stepUp.action).toEqual({
      type: "approve_hold",
      tenantId: tenant.tenantId,
      intentId: "inv-q2",
      agentId: "agent-1",
      token: expect.stringMatching(/^0x/) as string,
      to: actors.contoso,
      amount: usdc(18_000).toString(),
    });
    const challenge = createHash("sha256").update(canonicalize(stepUp.action)).update(stepUp.nonce).digest("base64url");
    expect(stepUp.challenge).toBe(challenge);
    const clientData = JSON.parse(Buffer.from(stepUp.assertion.clientDataJSON, "base64url").toString()) as { challenge: string; type: string };
    expect(clientData).toMatchObject({ challenge, type: "webauthn.get" });
    const publicKey = createPublicKey(bob.authenticator.credentials[0]?.privateKey ?? "");
    const signed = Buffer.concat([
      Buffer.from(stepUp.assertion.authenticatorData, "base64url"),
      createHash("sha256").update(Buffer.from(stepUp.assertion.clientDataJSON, "base64url")).digest(),
    ]);
    expect(verify("sha256", signed, publicKey, Buffer.from(stepUp.assertion.signature, "base64url"))).toBe(true);

    // The agent signs and it executes as before.
    const signedTx = await stack.call("POST", "/v1/intents/inv-q2/signature", tenant.apiKey, await signSafeTx(view.body));
    expect(signedTx.body.status).toBe("executed");
  });

  it("refuses an approval without a passkey check, with a malformed one, or one made for another payment", async () => {
    const { tenant, alice } = await team();
    await hold(tenant, "inv-q3");
    await hold(tenant, "inv-q4", usdc(17_000));
    const none = await alice.post("/dashboard/approvals/inv-q3/approve");
    expect(none.status).toBe(403);
    expect(none.text).toContain("needs a fresh passkey confirmation");
    expect((await alice.post("/dashboard/approvals/inv-q3/approve", { assertion: "{oops" })).status).toBe(400);

    // Confirm the 17,000 payment, then submit that confirmation for the 18,000 one.
    const options = await alice.stepUpOptions("/dashboard/approvals/inv-q4/approve");
    const assertion = JSON.stringify(alice.authenticator.get(options));
    const swapped = await alice.post("/dashboard/approvals/inv-q3/approve", { assertion }, "application/json");
    expect(swapped.status).toBe(403);
    expect(swapped.json().error?.code).toBe("STEP_UP_MISMATCH");
    // The confirmation was spent by the failed attempt: it can't be replayed for its own payment either.
    const replay = await alice.post("/dashboard/approvals/inv-q4/approve", { assertion }, "application/json");
    expect(replay.json().error?.code).toBe("CHALLENGE_INVALID");
    expect((await stack.call("GET", "/v1/intents/inv-q3", tenant.apiKey)).body.status).toBe("held");
    expect((await stack.call("GET", "/v1/intents/inv-q4", tenant.apiKey)).body.status).toBe("held");
  });

  it("one person's passkey can't confirm another person's session, and a login assertion isn't a step-up", async () => {
    const { tenant, alice, bob } = await team();
    await hold(tenant, "inv-q5");
    const options = await alice.stepUpOptions("/dashboard/approvals/inv-q5/approve");
    const bobs = bob.authenticator.get({ ...options, allowCredentials: [] }, { credential: bob.authenticator.credentials[0] as StoredCredential });
    const reply = await alice.post("/dashboard/approvals/inv-q5/approve", { assertion: JSON.stringify(bobs) }, "application/json");
    expect(reply.status).toBe(401);
    expect(reply.json().error?.code).toBe("PASSKEY_INVALID");

    // Bob's session can't redeem a challenge issued to Alice.
    const forAlice = await alice.stepUpOptions("/dashboard/approvals/inv-q5/approve");
    const stolen = await bob.post("/dashboard/approvals/inv-q5/approve", { assertion: JSON.stringify(alice.authenticator.get(forAlice)) }, "application/json");
    expect(stolen.json().error?.code).toBe("STEP_UP_MISMATCH");

    const login = (await new Browser(stack).postJson("/dashboard/login/options")).json();
    const loginAssertion = alice.authenticator.get(login as never);
    const reuse = await alice.post("/dashboard/approvals/inv-q5/approve", { assertion: JSON.stringify(loginAssertion) }, "application/json");
    expect(reuse.json().error?.code).toBe("CHALLENGE_INVALID");
    expect((await stack.call("GET", "/v1/intents/inv-q5", tenant.apiKey)).body.status).toBe("held");
  });

  it("viewers can't approve or reject, even by posting directly", async () => {
    const { tenant, vera } = await team();
    await hold(tenant, "inv-q6");
    const approve = await vera.post("/dashboard/approvals/inv-q6/approve", { _stage: "options" }, "application/json");
    expect(approve.status).toBe(403);
    expect(approve.json().error?.code).toBe("FORBIDDEN");
    expect((await vera.post("/dashboard/approvals/inv-q6/reject")).status).toBe(403);
    expect((await stack.call("GET", "/v1/intents/inv-q6", tenant.apiKey)).body.status).toBe("held");
  });

  it("an approver rejects a hold; it leaves the queue for good", async () => {
    const { tenant, bob } = await team();
    await hold(tenant, "inv-q7");
    const reply = await bob.post("/dashboard/approvals/inv-q7/reject");
    expect(reply.location).toBe("/dashboard/approvals?ok=rejected");
    const view = await stack.call("GET", "/v1/intents/inv-q7", tenant.apiKey);
    expect(view.body).toMatchObject({ status: "rejected", decision: { outcome: "reject", reasons: [{ code: "REJECTED_BY_APPROVER" }] } });
    expect((await bob.get("/dashboard/approvals")).text).not.toContain("inv-q7");
    expect((await bob.post("/dashboard/approvals/inv-q7/reject")).status).toBe(409);
    expect((await bob.stepUp("/dashboard/approvals/inv-q7/approve")).status).toBe(409);
    expect((await bob.post("/dashboard/approvals/nope/reject")).status).toBe(404);
    expect((await bob.post("/dashboard/approvals/bad%20id/reject")).status).toBe(404);
    const kinds = (await readAudit(stack.pool, tenant.tenantId, "inv-q7")).map((e) => e.kind);
    expect(kinds).toEqual(["decision", "human_rejection"]);
  });

  it("approval re-checks with fresh data: sanctioned since → rejected; screening down → still held", async () => {
    const { tenant, alice } = await team();
    await hold(tenant, "inv-q8");
    stack.sanctioned.add(actors.contoso);
    try {
      const reply = await alice.stepUp("/dashboard/approvals/inv-q8/approve");
      expect(reply.location).toBe("/dashboard/approvals?ok=approval_rejected");
    } finally {
      stack.sanctioned.delete(actors.contoso);
    }
    await hold(tenant, "inv-q9");
    stack.screeningState.down = true;
    try {
      const reply = await alice.stepUp("/dashboard/approvals/inv-q9/approve");
      expect(reply.location).toBe("/dashboard/approvals?ok=approval_held");
    } finally {
      stack.screeningState.down = false;
    }
    expect((await stack.call("GET", "/v1/intents/inv-q9", tenant.apiKey)).body.status).toBe("held");
  });
});

describe("hold expiry (D22)", () => {
  it("the sweeper rejects holds nobody answered within the policy's hold lifetime", async () => {
    const { tenant, alice } = await team();
    await hold(tenant, "inv-e1");
    stack.clock.now += 12 * 60 * 60_000;
    await hold(tenant, "inv-e2");
    stack.clock.now += 12 * 60 * 60_000 + 1;
    expect((await stack.sweeper.runOnce()).holdsExpired).toBeGreaterThanOrEqual(1);
    const expired = await stack.call("GET", "/v1/intents/inv-e1", tenant.apiKey);
    expect(expired.body).toMatchObject({ status: "rejected", decision: { reasons: [{ code: "HOLD_EXPIRED" }], policyVersion: 1 } });
    expect((await stack.call("GET", "/v1/intents/inv-e2", tenant.apiKey)).body.status).toBe("held");
    const entry = (await readAudit(stack.pool, tenant.tenantId, "inv-e1")).at(-1);
    expect(entry?.kind).toBe("hold_expired");
    expect(JSON.parse(entry?.body ?? "{}")).toMatchObject({ holdTtlMs: 24 * 60 * 60_000, policyVersion: 1 });
    await alice.login();
    const page = await alice.get("/dashboard/approvals");
    expect(page.text).toContain("inv-e2");
    expect(page.text).not.toContain("inv-e1");
  });

  it("a hold whose agent has no policy expires right away (fail closed)", async () => {
    const { tenant } = await team();
    await stack.pool.query(
      `insert into agents (tenant_id, agent_id, chain_id, safe, agent_address, created_ms)
       values ($1, 'agent-nopolicy', 84532, '0x00000000000000000000000000000000000000aa', $2, 0)`,
      [tenant.tenantId, actors.agent.address.toLowerCase()],
    );
    await stack.pool.query(
      `insert into intents (tenant_id, intent_id, agent_id, intent_hash, signed_intent, decision_fields, token, to_address, amount,
                            submitted_ms, status, last_decision, updated_ms)
       values ($1, 'inv-np', 'agent-nopolicy', 'h', '{}', '{}', 't', 'x', 1, $2, 'held', '{"outcome":"hold","reasons":[],"fingerprint":null,"policyVersion":null}', $2)`,
      [tenant.tenantId, stack.clock.now],
    );
    stack.clock.now += 1;
    await stack.service.expireHolds();
    const row = await stack.pool.query<{ status: string }>("select status from intents where tenant_id = $1 and intent_id = 'inv-np'", [tenant.tenantId]);
    expect(row.rows[0]?.status).toBe("rejected");
  });

  it("skips a hold someone acted on while the sweeper was running", async () => {
    const { tenant, bob } = await team();
    await hold(tenant, "inv-e3");
    stack.clock.now += 25 * 60 * 60_000;
    await bob.login();
    // Simulate the race: the sweeper listed it, then Bob rejected it before the sweeper locked it.
    const restore = afterQuery(stack, "select * from intents where status = 'held'", () => bob.post("/dashboard/approvals/inv-e3/reject"));
    await stack.service.expireHolds();
    restore();
    const view = await stack.call("GET", "/v1/intents/inv-e3", tenant.apiKey);
    expect(view.body.decision?.reasons[0]?.code).toBe("REJECTED_BY_APPROVER");
  });
});
