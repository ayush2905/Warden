import { describe, expect, it } from "vitest";
import type { Session } from "../../src/console/identity.js";
import type { PolicyChangeRow } from "../../src/console/policy-changes.js";
import { policiesPage, transactionPage, transactionsPage } from "../../src/console/views.js";
import type { SanctionsStatus } from "../../src/sanctions-list.js";
import type { IntentView } from "../../src/service.js";

/** Pure rendering checks for states that are rare in real data. */
const session: Session = { tenantId: "t", tenantName: "T", memberId: "m1", name: "Ann", email: "a@x.test", roles: ["viewer"], credentialId: "c" };

const intent: IntentView = {
  intentId: "inv-1",
  agentId: "agent-1",
  status: "broadcasting",
  token: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
  to: "0x00000000000000000000000000000000000000a1",
  amount: "1000000",
  submittedAt: 0,
  decision: { outcome: "reject", reasons: [], fingerprint: null, policyVersion: null },
  approval: null,
  signing: null,
  broadcast: { ethTxHash: `0x${"ab".repeat(32)}`, lastError: null, retryUntil: 1 },
  execution: null,
};

const noList: SanctionsStatus = { published: null, records: null, addresses: null, sha256: null, checkedAt: null, lastError: null, fresh: false };

const render = async (html: unknown) => (await (html as Promise<{ toString(): string }>)).toString();

describe("views", () => {
  it("a decision with no policy (an agent without one) shows no version", async () => {
    expect(await render(transactionsPage(session, [intent], noList))).not.toContain("policy v");
    const detail = await render(transactionPage(session, intent, [], null));
    expect(detail).not.toContain("under policy");
    expect(detail).not.toContain("last error");
  });

  it("policies: empty whitelist, unknown members and unresolved fields", async () => {
    const change: PolicyChangeRow = {
      tenant_id: "t",
      change_id: "pc_1",
      agent_id: "agent-1",
      base_version: null,
      proposed: "{}",
      direction: "loosen",
      status: "cancelled",
      proposed_by: "mem_gone",
      proposed_ms: "0",
      activates_ms: null,
      resolved_by: null,
      resolved_ms: null,
      resolution: null,
      applied_version: null,
    };
    const page = await render(
      policiesPage(
        session,
        [
          {
            agent: { agent_id: "agent-1", safe: "0xs", agent_address: "0xa", chain_id: 84532 },
            active: { version: 3, raw: { perTxCap: "1", rolling24hCap: "1", approvalThreshold: "1", holdTtlMs: 3_600_000 }, parsed: {} as never },
            pending: null,
            history: [change],
          },
        ],
        new Map(),
        null,
      ),
    );
    expect(page).toContain("empty: every payment is refused");
    expect(page).toContain("mem_gone");
    expect(page).toContain("— · —");
    expect(page).not.toContain("→ v");
  });

  it("the propose form copes with an active policy missing a whitelist", async () => {
    const admin = { ...session, roles: ["admin" as const] };
    const page = await render(
      policiesPage(
        admin,
        [{ agent: { agent_id: "a", safe: "0xs", agent_address: "0xa", chain_id: 1 }, active: { version: 1, raw: { perTxCap: "0", rolling24hCap: "0", approvalThreshold: "0", holdTtlMs: 3_600_000 }, parsed: {} as never }, pending: null, history: [] }],
        new Map(),
        null,
      ),
    );
    expect(page).toContain('name="whitelist"></textarea>');
  });
});
