/**
 * Red team: attacks on agent onboarding (L4). Each test is an attacker's attempt to get a
 * Safe whose keys the client doesn't control, or to reuse someone's signature. Each must fail.
 */
import { keyProofTypedData, type KeyRole, type OnboardingTerms } from "@agent-compliance/evm";
import { hashMessage } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { OnboardingRow } from "../../src/console/onboarding.js";
import { firstAdmin, type Browser } from "../support/console.js";
import { actors, createStack, testKey, type Stack } from "../support/stack.js";

let stack: Stack;
let alice: Browser;
let eve: Browser;
let keyA: string;
let keyB: string;
let row: OnboardingRow;
let n = 0;
const agent = privateKeyToAccount(testKey("rt-agent"));
const backup = privateKeyToAccount(testKey("rt-backup"));
const thief = privateKeyToAccount(testKey("rt-thief"));

const termsOf = (r: OnboardingRow): OnboardingTerms => ({
  chainId: r.chain_id,
  safe: r.safe,
  onboardingId: r.onboarding_id,
  tenantId: r.tenant_id,
  agentId: r.agent_id,
  agentAddress: r.agent_address,
  backupAddress: r.backup_address,
  engineAddress: r.engine_address,
  expiresAtMs: BigInt(r.expires_ms),
});
const sign = (r: OnboardingRow, role: KeyRole, signer = role === "agent" ? agent : backup, change: Partial<OnboardingTerms> = {}) =>
  signer.signTypedData(keyProofTypedData({ ...termsOf(r), ...change }, role));
const submit = (b: Browser, r: OnboardingRow, role: KeyRole, signature: string) =>
  b.post(`/dashboard/agents/${r.onboarding_id}/proof`, { role, signature }, "application/json");

async function propose(b: Browser, tenantId: string, backupAddress: string = backup.address): Promise<OnboardingRow> {
  n += 1;
  const reply = await b.stepUp("/dashboard/agents/propose", { agentId: `agent-${String(n)}`, agentAddress: agent.address, backupAddress });
  expect(reply.status).toBe(303);
  return (await stack.onboarding.list(tenantId)).find((r) => r.agent_id === `agent-${String(n)}`) as OnboardingRow;
}

beforeAll(async () => {
  stack = await createStack();
  for (const t of ["tenant-a", "tenant-b"]) await stack.admin.createTenant(t, t);
  keyA = await stack.admin.createApiKey("tenant-a", "k");
  keyB = await stack.admin.createApiKey("tenant-b", "k");
  alice = await firstAdmin(stack, "tenant-a", "alice@a.test");
  eve = await firstAdmin(stack, "tenant-b", "eve@b.test", "Eve");
});
beforeEach(async () => {
  row = await propose(alice, "tenant-a");
});
afterAll(async () => {
  await stack.close();
});

const status = async () => (await stack.onboarding.get("tenant-a", row.onboarding_id)).status;

describe("forged and swapped proofs", () => {
  it("only the named backup key can prove the backup key", async () => {
    for (const signature of [
      await sign(row, "backup", thief),
      await sign(row, "backup", agent),
      await sign(row, "agent", backup), // the right key on the other role's message
      await backup.signMessage({ message: "I control this key" }),
      await backup.sign({ hash: hashMessage(row.onboarding_id) }),
      "0x",
      "",
      `0x${"1b".repeat(65)}`,
    ]) {
      const reply = await submit(alice, row, "backup", signature);
      expect(reply.json().error?.code).toBe("INVALID_PROOF");
    }
    expect(await status()).toBe("awaiting_proofs");
  });

  it("a proof for other terms doesn't count: chain, Safe, tenant, agent, co-signer or expiry", async () => {
    const other = actors.stranger.address;
    for (const change of [{ chainId: 8453 }, { safe: other }, { tenantId: "tenant-b" }, { agentId: "agent-x" }, { engineAddress: other }, { agentAddress: other }, { expiresAtMs: 1n }]) {
      expect((await submit(alice, row, "backup", await sign(row, "backup", backup, change))).status, JSON.stringify(Object.keys(change))).toBe(400);
    }
  });

  it("a proof can't be replayed into another setup, even of the same agent and keys", async () => {
    const signature = await sign(row, "backup");
    expect((await submit(alice, row, "backup", signature)).status).toBe(303);
    await alice.post(`/dashboard/agents/${row.onboarding_id}/cancel`);
    const again = await propose(alice, "tenant-a");
    expect(again.safe).not.toBe(row.safe);
    expect((await submit(alice, again, "backup", signature)).json().error?.code).toBe("INVALID_PROOF");
    // Nor back into the cancelled one.
    expect((await submit(alice, row, "agent", await sign(row, "agent"))).json().error?.code).toBe("ONBOARDING_CLOSED");
  });

  it("an attacker's backup key works only where the attacker's key is what everyone was told", async () => {
    // Swapping the address in the database after signing breaks the signed terms.
    await submit(alice, row, "agent", await sign(row, "agent"));
    await stack.pool.query("update agent_onboardings set backup_address = $2 where onboarding_id = $1", [row.onboarding_id, thief.address.toLowerCase()]);
    const swapped = { ...row, backup_address: thief.address.toLowerCase() as `0x${string}` };
    await submit(alice, swapped, "backup", await sign(swapped, "backup", thief));
    // Both proofs verified separately, but the Safe address commits to the original owners.
    await stack.onboarding.runDue();
    expect(stack.chain.setups.has(row.safe)).toBe(false);
    expect((await stack.onboarding.agents("tenant-a")).map((a) => a.agent_id)).not.toContain(row.agent_id);
    await alice.post(`/dashboard/agents/${row.onboarding_id}/cancel`);
  });
});

describe("who may act", () => {
  it("another tenant can't see, prove or cancel our setup", async () => {
    expect((await eve.get("/dashboard/agents")).text).not.toContain(row.onboarding_id);
    expect((await submit(eve, row, "agent", await sign(row, "agent"))).status).toBe(404);
    expect((await eve.post(`/dashboard/agents/${row.onboarding_id}/cancel`)).status).toBe(404);
    expect((await stack.call("GET", `/v1/onboardings/${row.onboarding_id}`, keyB)).status).toBe(404);
    expect((await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, keyB, { signature: await sign(row, "agent") })).status).toBe(404);
    expect(await status()).toBe("awaiting_proofs");
  });

  it("the agent's API key can't propose agents or prove the backup key", async () => {
    expect((await stack.call("POST", "/v1/onboardings", keyA, {})).status).toBe(404);
    const reply = await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, keyA, { signature: await sign(row, "backup") });
    expect(reply.body.error?.code).toBe("INVALID_PROOF");
    expect((await stack.call("POST", `/v1/onboardings/${row.onboarding_id}/proof`, keyA, { role: "backup", signature: "0x" })).body.error?.code).toBe("INVALID_REQUEST");
  });

  it("a passkey confirmation for one backup address can't propose another", async () => {
    const fields = { agentId: "agent-swap", agentAddress: agent.address, backupAddress: backup.address };
    const options = await alice.stepUpOptions("/dashboard/agents/propose", fields);
    const assertion = JSON.stringify(alice.authenticator.get(options));
    const reply = await alice.post("/dashboard/agents/propose", { ...fields, backupAddress: thief.address, assertion }, "application/json");
    expect(reply.json().error?.code).toBe("STEP_UP_MISMATCH");
  });
});

describe("a Safe that isn't what was signed", () => {
  const extra = privateKeyToAccount(testKey("rt-extra")).address;
  const cases: [string, Stack["chain"]["tamperDeployment"], RegExp][] = [
    ["a fourth owner", { owners: [agent.address, actors.engine.address, backup.address, extra] }, /exactly 3 owners/],
    ["a different backup owner", { owners: [agent.address, actors.engine.address, extra] }, /backup key must be an owner/],
    ["threshold 1", { threshold: 1n }, /threshold must be 2/],
    ["a module", { modules: [extra] }, /no modules/],
    ["earlier transactions", { nonce: 1n }, /already been used/],
  ];
  it.each(cases)("with %s is never activated", async (_, tamper, message) => {
    await submit(alice, row, "agent", await sign(row, "agent"));
    await submit(alice, row, "backup", await sign(row, "backup"));
    stack.chain.tamperDeployment = tamper;
    await stack.onboarding.runDue();
    stack.chain.tamperDeployment = {};
    const after = (await stack.onboarding.list("tenant-a")).find((r) => r.onboarding_id === row.onboarding_id);
    expect(after?.status).toBe("failed");
    expect(after?.last_error).toMatch(message);
    expect((await stack.onboarding.agents("tenant-a")).map((a) => a.agent_id)).not.toContain(row.agent_id);
  });
});
