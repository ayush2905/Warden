import type { TypedDataDefinition } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { readAudit, verifyAuditChain } from "../../src/audit.js";
import { MAX_ONBOARDINGS_PER_DAY, ONBOARDING_TTL_MS, type OnboardingRow } from "../../src/console/onboarding.js";
import type { Session } from "../../src/console/identity.js";
import { agentsPage } from "../../src/console/views.js";
import { clearMailbox, firstAdmin, invite, policyForm, type Browser } from "../support/console.js";
import { actors, createStack, signIntent, testKey, usdc, type Stack } from "../support/stack.js";

let stack: Stack;
let n = 0;
beforeAll(async () => {
  stack = await createStack();
});
afterAll(async () => {
  await stack.close();
});

const agentKey = privateKeyToAccount(testKey("new-agent"));
const backupKey = privateKeyToAccount(testKey("new-backup"));
const lower = (a: string) => a.toLowerCase();

async function tenant() {
  n += 1;
  const tenantId = `tenant-ob-${String(n)}`;
  await stack.admin.createTenant(tenantId, `${tenantId} Inc.`);
  await stack.admin.setSecurityContact(tenantId, `sec@${tenantId}.test`);
  const apiKey = await stack.admin.createApiKey(tenantId, "agent");
  const alice = await firstAdmin(stack, tenantId, `alice@${tenantId}.test`);
  return { tenantId, apiKey, alice };
}

const formFor = (o: Record<string, string> = {}) => ({ agentId: "agent-new", agentAddress: agentKey.address, backupAddress: ` ${backupKey.address} `, ...o });
const propose = (b: Browser, o: Record<string, string> = {}) => b.stepUp("/dashboard/agents/propose", formFor(o));

async function latest(tenantId: string): Promise<OnboardingRow> {
  return (await stack.onboarding.list(tenantId))[0] as OnboardingRow;
}

/** Reads the message from the page, as a person would, and signs it. */
async function signFromPage(b: Browser, row: OnboardingRow, role: "agent" | "backup") {
  const page = await b.get("/dashboard/agents");
  const text = new RegExp(`<textarea id="message-${role}-${row.onboarding_id}" readonly>([^<]*)</textarea>`).exec(page.text)?.[1];
  const message = JSON.parse((text ?? "").replaceAll("&quot;", '"').replaceAll("&#39;", "'").replaceAll("&amp;", "&")) as TypedDataDefinition;
  return (role === "agent" ? agentKey : backupKey).signTypedData(message);
}
const submit = (b: Browser, row: OnboardingRow, role: string, signature: string) => b.post(`/dashboard/agents/${row.onboarding_id}/proof`, { role, signature });

async function proveBoth(b: Browser, tenantId: string) {
  const row = await latest(tenantId);
  await submit(b, row, "agent", await signFromPage(b, row, "agent"));
  await submit(b, row, "backup", await signFromPage(b, row, "backup"));
  return row;
}

describe("onboarding an agent", () => {
  it("proposal, both proofs, deployment, activation; then a policy, then payments", async () => {
    const { tenantId, apiKey, alice } = await tenant();
    expect((await alice.get("/dashboard/agents")).text).toContain("No agents yet.");
    await clearMailbox(stack);
    expect((await propose(alice)).location).toBe("/dashboard/agents?ok=agent_proposed");
    const row = await latest(tenantId);
    expect(row).toMatchObject({ status: "awaiting_proofs", agent_address: lower(agentKey.address), backup_address: lower(backupKey.address), engine_address: lower(actors.engine.address) });
    expect(stack.chain.deployments).toHaveLength(0);

    // The agent proves its key over the API.
    const view = await stack.call("GET", `/v1/onboardings/${row.onboarding_id}`, apiKey);
    expect(view.body).toMatchObject({ status: "awaiting_proofs", safe: row.safe, proven: { agent: false, backup: false } });
    const signature = await agentKey.signTypedData(view.body["agentProof"] as TypedDataDefinition);
    const proven = await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, apiKey, { signature });
    expect(proven).toMatchObject({ status: 200, body: { status: "awaiting_proofs", proven: { agent: true, backup: false } } });
    expect((await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, apiKey, { signature })).body.error?.code).toBe("ALREADY_PROVEN");
    expect((await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, apiKey, { sig: 1 })).body.error?.code).toBe("INVALID_REQUEST");
    expect((await alice.get("/dashboard/agents")).text).toContain('class="badge signed"');

    // Nothing is deployed on one signature.
    await stack.sweeper.runOnce();
    expect(stack.chain.deployments).toHaveLength(0);

    // The backup owner signs what the page shows.
    const done = await submit(alice, row, "backup", `${await signFromPage(alice, row, "backup")}\n`);
    expect(done.location).toBe("/dashboard/agents?ok=deploying");
    expect((await alice.get("/dashboard/agents")).text).toContain("We are deploying the Safe.");
    await stack.sweeper.runOnce();
    expect(stack.chain.deployments).toHaveLength(1);
    expect(stack.chain.deployments[0]?.deployment).toMatchObject({ owners: [lower(agentKey.address), lower(actors.engine.address), lower(backupKey.address)], threshold: 2 });
    expect(await latest(tenantId)).toMatchObject({ status: "active", last_error: null });

    const page = await alice.get("/dashboard/agents");
    expect(page.text).toContain(`https://sepolia.basescan.org/address/${row.safe}`);
    expect(page.text).toContain("Past setups");
    await stack.sweeper.runOnce();
    const mail = stack.emails.filter((m) => m.to === `sec@${tenantId}.test`).map((m) => m.subject);
    expect(mail).toEqual(["New agent proposed: agent-new", "Agent agent-new is set up"]);

    // No policy yet: every payment is refused. The first policy waits 24h (D21).
    const t = { tenantId, agentId: "agent-new", safe: row.safe, apiKey };
    const pay = async (id: string) => stack.call("POST", "/v1/intents", apiKey, await signIntent(stack, t, { intentId: id, to: actors.northwind, amount: usdc(5), signer: agentKey }));
    expect((await pay("p1")).body.status).toBe("rejected");
    expect((await alice.stepUp("/dashboard/policies/agent-new/propose", policyForm({ whitelist: actors.northwind }))).location).toBe("/dashboard/policies?ok=pending");
    stack.clock.now += 24 * 60 * 60_000;
    await stack.sweeper.runOnce();
    expect((await pay("p2")).body.status).toBe("awaiting_signature");

    const audit = await readAudit(stack.pool, tenantId);
    expect(audit.map((e) => e.kind)).toEqual(expect.arrayContaining(["agent_proposed", "agent_key_proven", "agent_registered"]));
    expect(JSON.parse(audit.find((e) => e.kind === "agent_proposed")?.body ?? "{}")).toMatchObject({ stepUp: { action: { type: "propose_agent", agentId: "agent-new" } } });
    expect(await verifyAuditChain(stack.pool, tenantId, stack.engine)).toMatchObject({ ok: true });
  });

  it("refuses bad input, shared keys, contracts, sanctioned owners and outages before the passkey prompt", async () => {
    const { alice } = await tenant();
    const code = async (o: Record<string, string>) => (await alice.post("/dashboard/agents/propose", { ...formFor(o), _stage: "options" }, "application/json")).json().error?.code;
    expect(await code({ agentId: "bad id" })).toBe("INVALID_AGENT");
    expect(await code({ backupAddress: "0x123" })).toBe("INVALID_AGENT");
    expect(await code({ backupAddress: agentKey.address })).toBe("KEYS_NOT_DISTINCT");
    expect(await code({ backupAddress: actors.engine.address })).toBe("KEYS_NOT_DISTINCT");
    stack.chain.contracts.add(lower(backupKey.address));
    expect(await code({})).toBe("CONTRACT_WALLET");
    stack.chain.contracts.clear();
    stack.sanctioned.add(lower(backupKey.address));
    expect(await code({})).toBe("SANCTIONED_OWNER");
    stack.sanctioned.clear();
    stack.screeningState.down = true;
    expect(await code({})).toBe("SCREENING_UNAVAILABLE");
    stack.screeningState.down = false;
    expect(await code({})).toBeUndefined();
  });

  it("one open setup per agent id, no reuse of ids or crossed key roles, and a daily limit", async () => {
    const { tenantId, alice } = await tenant();
    await propose(alice);
    expect((await propose(alice)).json().error?.code).toBe("ONBOARDING_OPEN");
    await proveBoth(alice, tenantId);
    await stack.sweeper.runOnce();
    expect((await propose(alice)).json().error?.code).toBe("AGENT_EXISTS");
    // The first agent's backup key as another agent's key, and the other way round.
    const third = privateKeyToAccount(testKey("third")).address;
    expect((await propose(alice, { agentId: "a2", agentAddress: backupKey.address, backupAddress: third })).json().error?.code).toBe("KEY_ROLE_CONFLICT");
    expect((await propose(alice, { agentId: "a2", agentAddress: third, backupAddress: agentKey.address })).json().error?.code).toBe("KEY_ROLE_CONFLICT");
    // One backup key for several agents is fine.
    expect((await propose(alice, { agentId: "a2", agentAddress: third })).status).toBe(303);

    await stack.pool.query(
      `insert into agent_onboardings select tenant_id, 'x' || g, 'x' || g, chain_id, agent_address, backup_address, engine_address, salt_nonce, safe, 'cancelled', proposed_by, created_ms, expires_ms
       from agent_onboardings, generate_series(1, $2::int) g where tenant_id = $1 and agent_id = 'a2'`,
      [tenantId, MAX_ONBOARDINGS_PER_DAY - 2],
    );
    expect((await propose(alice, { agentId: "a3" })).json().error?.code).toBe("ONBOARDING_LIMIT");
  });

  it("unsigned setups expire; signing or cancelling afterwards is refused", async () => {
    await stack.pool.query("delete from agent_onboardings where status = 'awaiting_proofs'"); // left by earlier tests
    const { tenantId, alice } = await tenant();
    await propose(alice);
    const row = await latest(tenantId);
    const signature = await signFromPage(alice, row, "agent");
    stack.clock.now += ONBOARDING_TTL_MS;
    await alice.login();
    expect((await submit(alice, row, "agent", signature)).status).toBe(409);
    expect(await stack.onboarding.runDue()).toMatchObject({ expired: 1 });
    expect(await latest(tenantId)).toMatchObject({ status: "expired" });
    expect((await alice.post(`/dashboard/agents/${row.onboarding_id}/cancel`)).status).toBe(409);
    expect((await alice.post("/dashboard/agents/ob_none/cancel")).status).toBe(404);
    expect((await submit(alice, row, "owner", signature)).text).toContain("Role must be agent or backup.");
    expect((await alice.get("/dashboard/agents")).text).toContain("the keys didn&#39;t sign in time");
  });

  it("approvers can cancel, viewers see everything and change nothing", async () => {
    const { tenantId, alice } = await tenant();
    await propose(alice);
    const row = await latest(tenantId);
    const vic = await invite(stack, alice, { email: `v@${tenantId}.test`, name: "Vic", roles: ["viewer"] });
    const page = await vic.get("/dashboard/agents");
    expect(page.text).toContain(row.safe);
    expect(page.text).not.toContain("Submit backup signature");
    expect(page.text).not.toContain("Cancel setup");
    expect((await vic.post(`/dashboard/agents/${row.onboarding_id}/cancel`)).status).toBe(403);
    expect((await submit(vic, row, "agent", "0x")).status).toBe(403);
    expect((await propose(vic)).status).toBe(403);
    const pat = await invite(stack, alice, { email: `p@${tenantId}.test`, name: "Pat", roles: ["approver"] });
    expect((await pat.get("/dashboard/agents")).text).toContain("Cancel setup");
    expect((await pat.post(`/dashboard/agents/${row.onboarding_id}/cancel`)).location).toBe("/dashboard/agents?ok=agent_cancelled");
    expect(await latest(tenantId)).toMatchObject({ status: "cancelled", last_error: "cancelled by Pat" });
  });
});

describe("deployment failures", () => {
  async function ready() {
    const t = await tenant();
    await propose(t.alice);
    const row = await proveBoth(t.alice, t.tenantId);
    return { ...t, row };
  }

  it.each(["fails", "response_lost", "receipt_lost"] as const)("%s: retried later, and there is only ever one Safe", async (mode) => {
    const { tenantId, alice, row } = await ready();
    const before = stack.chain.deployments.length;
    stack.chain.nextDeploy = mode;
    expect(await stack.onboarding.runDue()).toMatchObject({ attempted: 1, retrying: 1 });
    const failed = await latest(tenantId);
    expect(failed).toMatchObject({ status: "deploying", last_error: mode === "fails" ? "GasPriceTooHighError" : "ChainError" });
    expect((await alice.get("/dashboard/agents")).text).toContain("Last attempt failed");
    expect(stack.logs.at(-1)).toMatch(/^\[onboarding\] ob_\S+ attempt 1 failed: /);
    // Not before the backoff ends.
    expect(await stack.onboarding.runDue()).toMatchObject({ attempted: 0 });
    stack.clock.now += 30_000;
    expect(await stack.onboarding.runDue()).toMatchObject({ attempted: 1, retrying: 0 });
    expect(await latest(tenantId)).toMatchObject({ status: "active", safe: row.safe });
    expect(stack.chain.deployments).toHaveLength(before + 1);
  });

  it("screening goes down: waits; an owner is sanctioned meanwhile: fails for good", async () => {
    const { tenantId, row } = await ready();
    stack.screeningState.down = true;
    await stack.onboarding.runDue();
    expect(await latest(tenantId)).toMatchObject({ status: "deploying", last_error: "SCREENING_UNAVAILABLE" });
    stack.screeningState.down = false;
    stack.sanctioned.add(row.backup_address);
    stack.clock.now += 30_000;
    await stack.onboarding.runDue();
    stack.sanctioned.clear();
    expect(await latest(tenantId)).toMatchObject({ status: "failed", last_error: "an owner key is on a sanctions list" });
    expect(stack.chain.setups.has(row.safe)).toBe(false);
  });

  it("the agent id was registered meanwhile: fails instead of replacing it", async () => {
    const { tenantId, row } = await ready();
    const other = "0x00000000000000000000000000000000000000d1";
    stack.chain.setups.set(other, { owners: [actors.agent.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n });
    await stack.admin.registerAgent({ tenantId, agentId: row.agent_id, safe: other, agentAddress: actors.agent.address });
    await stack.onboarding.runDue();
    expect(await latest(tenantId)).toMatchObject({ status: "failed", last_error: "the agent id or Safe is already registered" });
  });

  it("cancelled during the deployment: never activated", async () => {
    const { tenantId, alice, row } = await ready();
    const real = stack.chain.confirmDeployment.bind(stack.chain);
    const spy = vi.spyOn(stack.chain, "confirmDeployment").mockImplementation(async () => {
      await alice.post(`/dashboard/agents/${row.onboarding_id}/cancel`);
      await real();
    });
    await stack.onboarding.runDue();
    spy.mockRestore();
    expect(await latest(tenantId)).toMatchObject({ status: "cancelled" });
    expect(await stack.onboarding.agents(tenantId)).toEqual([]);
  });

  it("expiry skips a setup cancelled a moment ago, and odd errors are stored without details", async () => {
    const t = await tenant();
    await propose(t.alice);
    const row = await latest(t.tenantId);
    stack.clock.now += ONBOARDING_TTL_MS;
    const session = { tenantId: t.tenantId, memberId: "m", name: "Al", roles: ["admin"] } as unknown as Session;
    const { afterQuery } = await import("../support/console.js");
    afterQuery(stack, "select * from agent_onboardings where status", () => stack.onboarding.cancel(session, row.onboarding_id));
    expect(await stack.onboarding.runDue()).toMatchObject({ expired: 0 });

    const next = await ready();
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- a library that rejects with a string
    const spy = vi.spyOn(stack.chain, "readSafeSetup").mockImplementation(() => Promise.reject("https://rpc.example/secret-key"));
    await stack.onboarding.runDue();
    spy.mockRestore();
    expect(await latest(next.tenantId)).toMatchObject({ last_error: "UnknownError" });
    expect(stack.logs.join()).not.toContain("secret-key");
  });
});

describe("agents page", () => {
  it("shows plain text without an explorer, and a transaction once there is one", async () => {
    const session = { tenantName: "T", name: "A", roles: ["viewer"] } as unknown as Session;
    const row = { onboarding_id: "ob_1", agent_id: "a", status: "deploying", safe: "0xsafe", deploy_tx_hash: "0xhash", last_error: null } as unknown as OnboardingRow;
    const agent = { agent_id: "old", safe: "0xold", agent_address: "0xa", backup_address: null, created_ms: "0" };
    const text = (await agentsPage(session, [agent], [row, { ...row, status: "active", resolved_ms: "0" }], null, null)).toString();
    expect(text).toContain('Transaction <span class="mono">0xhash</span>.');
    expect(text).toContain('backup <span class="mono">—</span>');
  });

  it("the transactions page names the sanctions list, or warns that it is missing", async () => {
    const { alice } = await tenant();
    expect((await alice.get("/dashboard/transactions")).text).toContain("Sanctions screening is unavailable");
    await stack.sanctions.refresh();
    expect((await alice.get("/dashboard/transactions")).text).toContain("OFAC SDN list published 2026-12-18 (60 EVM addresses");
  });
});
