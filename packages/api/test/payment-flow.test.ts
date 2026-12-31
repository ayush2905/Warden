/**
 * The agent-facing API end to end, on real Postgres with a fake chain:
 * submit → decide → sign → co-sign → broadcast, holds, lapses, cancels and
 * uncertain broadcasts (O24).
 */
import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { verifyAuditChain } from "../src/audit.js";
import { BROADCAST_RETRY_WINDOW_MS, SIGN_WINDOW_MS } from "../src/service.js";
import { acmePolicy, actors, createStack, signIntent, signSafeTx, usdc, type Stack, type Tenant } from "./support/stack.js";

let stack: Stack;
let acme: Tenant;
let n = 0;
const id = () => `inv-${String(++n)}`;

beforeEach(async () => {
  stack = await createStack();
  acme = await stack.onboard();
});
afterAll(async () => {
  await stack.close();
});

async function submit(to: string, amount: bigint, intentId = id()) {
  const intent = await signIntent(stack, acme, { intentId, to: to as `0x${string}`, amount });
  return stack.call("POST", "/v1/intents", acme.apiKey, intent);
}

describe("auto-approved payment", () => {
  it("is decided, signed by the agent, co-signed, broadcast and confirmed", async () => {
    const submitted = await submit(actors.northwind, usdc(4_200));
    expect(submitted.status).toBe(201);
    expect(submitted.body.status).toBe("awaiting_signature");
    expect(submitted.body.decision?.outcome).toBe("approve");
    expect(submitted.body.signing?.safeTx.nonce).toBe("0");
    expect(submitted.body.signing?.signBy).toBe(stack.clock.now + SIGN_WINDOW_MS);

    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.status).toBe(200);
    expect(signed.body.status).toBe("executed");
    expect(signed.body.execution?.transactionHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(stack.chain.sent).toHaveLength(1);

    const read = await stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey);
    expect(read.body).toEqual(signed.body);
  });

  it("records every step in a hash chain whose decisions replay", async () => {
    const submitted = await submit(actors.northwind, usdc(100));
    await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    const verification = await verifyAuditChain(stack.pool, acme.tenantId, stack.engine);
    expect(verification).toMatchObject({ ok: true, decisionsReplayed: 1, decisionsSkipped: 0 });
    const kinds = (await stack.pool.query<{ kind: string }>("select kind from audit_log where tenant_id = $1 order by seq", [acme.tenantId])).rows.map((r) => r.kind);
    expect(kinds).toEqual(["tenant_created", "api_key_created", "agent_registered", "policy_changed", "decision", "prepared", "cosigned", "executed"]);
  });
});

describe("decisions that stop before signing", () => {
  it("rejects an unknown destination and a sanctioned one, with nothing to sign", async () => {
    const unknown = await submit(actors.unknown, usdc(900));
    expect(unknown.body).toMatchObject({ status: "rejected", signing: null });
    expect(unknown.body.decision?.reasons.map((r) => r.code)).toContain("DESTINATION_NOT_WHITELISTED");

    stack.sanctioned.add(actors.northwind);
    const sanctioned = await submit(actors.northwind, usdc(500));
    expect(sanctioned.body.decision?.reasons.map((r) => r.code)).toContain("SANCTIONED");
    const refused = await stack.call("POST", `/v1/intents/${String(sanctioned.body.intentId)}/signature`, acme.apiKey, { agentSignature: `0x${"11".repeat(65)}` });
    expect(refused).toMatchObject({ status: 409, body: { error: { code: "INTENT_NOT_AWAITING_SIGNATURE" } } });
  });

  it("rejects when the agent has no policy (fail closed)", async () => {
    await stack.admin.createTenant("tenant-bare", "Bare");
    const key = await stack.admin.createApiKey("tenant-bare", "k");
    const safe = "0x00000000000000000000000000000000000000b1";
    stack.chain.setups.set(safe, { owners: [actors.agent.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n });
    await stack.admin.registerAgent({ tenantId: "tenant-bare", agentId: "a1", safe, agentAddress: actors.agent.address });
    const bare = { tenantId: "tenant-bare", agentId: "a1", safe: safe as `0x${string}`, apiKey: key };
    const result = await stack.call("POST", "/v1/intents", key, await signIntent(stack, bare, { intentId: "x1", to: actors.northwind, amount: 1n }));
    expect(result.body).toMatchObject({ status: "rejected", decision: { outcome: "reject", reasons: [{ code: "INVALID_POLICY" }] } });
  });
});

describe("held payment", () => {
  it("waits for a human, then re-decides and executes", async () => {
    const held = await submit(actors.contoso, usdc(18_000));
    expect(held.body).toMatchObject({ status: "held", signing: null, decision: { reasons: [{ code: "APPROVAL_REQUIRED" }] } });

    stack.clock.now += 2 * 60 * 60_000;
    const approved = await stack.service.approveHold(acme.tenantId, String(held.body.intentId), "user-alice");
    expect(approved).toMatchObject({ status: "awaiting_signature", approval: { approverId: "user-alice", approvedAt: stack.clock.now } });

    const signed = await stack.call("POST", `/v1/intents/${approved.intentId}/signature`, acme.apiKey, await signSafeTx(approved));
    expect(signed.body.status).toBe("executed");
    expect((await verifyAuditChain(stack.pool, acme.tenantId, stack.engine)).ok).toBe(true);
  });

  it("keeps the human approval when a lapsed approved hold is prepared again", async () => {
    const held = await submit(actors.contoso, usdc(18_000));
    await stack.service.approveHold(acme.tenantId, String(held.body.intentId), "user-alice");
    stack.clock.now += SIGN_WINDOW_MS + 1;
    const again = await stack.call("POST", `/v1/intents/${String(held.body.intentId)}/prepare`, acme.apiKey);
    expect(again.body).toMatchObject({ status: "awaiting_signature", approval: { approverId: "user-alice" } });
    expect(again.body.decision?.outcome).toBe("approve");
  });

  it("is rejected at approval if the destination became sanctioned meanwhile (D25)", async () => {
    const held = await submit(actors.contoso, usdc(18_000));
    stack.sanctioned.add(actors.contoso);
    const approved = await stack.service.approveHold(acme.tenantId, String(held.body.intentId), "user-alice");
    expect(approved.status).toBe("rejected");
    expect(approved.decision.reasons.map((r) => r.code)).toContain("SANCTIONED");
  });

  it("is rejected at approval after the hold lifetime (D22)", async () => {
    const held = await submit(actors.contoso, usdc(18_000));
    stack.clock.now += 25 * 60 * 60_000;
    const approved = await stack.service.approveHold(acme.tenantId, String(held.body.intentId), "user-alice");
    expect(approved.decision.reasons.map((r) => r.code)).toContain("HOLD_EXPIRED");
  });

  it("can only approve held intents, with a well-formed approver", async () => {
    const auto = await submit(actors.northwind, usdc(10));
    await expect(stack.service.approveHold(acme.tenantId, String(auto.body.intentId), "user-alice")).rejects.toMatchObject({ code: "INTENT_NOT_HELD" });
    await expect(stack.service.approveHold(acme.tenantId, String(auto.body.intentId), "bad id")).rejects.toMatchObject({ code: "INVALID_APPROVER" });
  });
});

describe("signing window (D31, D47)", () => {
  it("lapses after 5 minutes; the agent can prepare again and pay", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    const late = await signSafeTx(submitted.body);
    stack.clock.now += SIGN_WINDOW_MS + 1;

    const read = await stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey);
    expect(read.body).toMatchObject({ status: "lapsed", signing: null });
    const refused = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, late);
    expect(refused).toMatchObject({ status: 422, body: { error: { code: "APPROVAL_EXPIRED" } } });

    const again = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/prepare`, acme.apiKey);
    expect(again.body.status).toBe("awaiting_signature");
    // Same payment, same nonce: the same Safe tx, re-approved because the first approval lapsed unused (D48).
    expect(again.body.signing?.safeTxHash).toBe(submitted.body.signing?.safeTxHash);
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(again.body));
    expect(signed.body.status).toBe("executed");
  });

  it("refuses to prepare an intent that isn't lapsed or superseded", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    const result = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/prepare`, acme.apiKey);
    expect(result).toMatchObject({ status: 409, body: { error: { code: "INTENT_NOT_PREPARABLE" } } });
  });

  it("lets the agent cancel before signing, which frees the rolling cap", async () => {
    await stack.admin.setPolicy({ tenantId: acme.tenantId, agentId: acme.agentId, policy: acmePolicy({ rolling24hCap: usdc(20_000).toString() }), actor: "user-admin" });
    const big = await submit(actors.northwind, usdc(10_000));
    await submit(actors.contoso, usdc(9_000));
    const overCap = await submit(actors.contoso, usdc(8_000));
    expect(overCap.body.decision?.reasons.map((r) => r.code)).toContain("ROLLING_24H_CAP_EXCEEDED");

    const cancelled = await stack.call("POST", `/v1/intents/${String(big.body.intentId)}/cancel`, acme.apiKey);
    expect(cancelled.body.status).toBe("cancelled");
    const refused = await stack.call("POST", `/v1/intents/${String(big.body.intentId)}/signature`, acme.apiKey, await signSafeTx(big.body));
    expect(refused.body.error?.code).toBe("INTENT_NOT_AWAITING_SIGNATURE");
    // The signer would refuse too: the approval itself was revoked.
    const direct = await stack.signer.coSign({ chainId: 84532, safe: acme.safe, safeTx: big.body.signing?.safeTx, ...(await signSafeTx(big.body)) });
    expect(direct).toMatchObject({ ok: false, code: "APPROVAL_EXPIRED" });

    const committedNow = await submit(actors.contoso, usdc(8_000));
    expect(committedNow.body.status).toBe("awaiting_signature");
  });

  it("refuses a second identical payment at the same nonce until the first is done, without using up its intent id", async () => {
    const first = await submit(actors.northwind, usdc(500), "same-1");
    const twin = await submit(actors.northwind, usdc(500), "same-2");
    expect(twin).toMatchObject({ status: 409, body: { error: { code: "SAFE_TX_IN_FLIGHT" } } });
    await stack.call("POST", `/v1/intents/${String(first.body.intentId)}/signature`, acme.apiKey, await signSafeTx(first.body));
    const retried = await submit(actors.northwind, usdc(500), "same-2");
    expect(retried.body).toMatchObject({ status: "awaiting_signature", signing: { safeTx: { nonce: "1" } } });
  });

  it("can't cancel once the co-signer has signed", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    const result = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/cancel`, acme.apiKey);
    expect(result).toMatchObject({ status: 409, body: { error: { code: "INTENT_NOT_CANCELLABLE" } } });
  });

  it("can cancel held intents", async () => {
    const held = await submit(actors.contoso, usdc(20_000));
    const result = await stack.call("POST", `/v1/intents/${String(held.body.intentId)}/cancel`, acme.apiKey);
    expect(result.body.status).toBe("cancelled");
  });
});

describe("gas price ceiling", () => {
  it("refuses before co-signing, so the approval stays usable", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.feesTooHigh = true;
    const refused = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(refused).toMatchObject({ status: 503, body: { error: { code: "GAS_PRICE_TOO_HIGH" } } });
    stack.chain.feesTooHigh = false;
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.body.status).toBe("executed");
  });
});

describe("uncertain broadcasts (O24, docs/adr/0006)", () => {
  async function cosignedButNotSent() {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.failNextSend = true;
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.status).toBe(200);
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { ethTxHash: null, lastError: "HttpRequestError" } });
    return String(submitted.body.intentId);
  }

  it("a failed send is retried by the agent and executes once", async () => {
    const intentId = await cosignedButNotSent();
    const pending = await stack.call("GET", `/v1/intents/${intentId}`, acme.apiKey);
    expect(pending.body.status).toBe("broadcasting");
    const retried = await stack.call("POST", `/v1/intents/${intentId}/broadcast`, acme.apiKey);
    expect(retried.body.status).toBe("executed");
    const again = await stack.call("POST", `/v1/intents/${intentId}/broadcast`, acme.apiKey);
    expect(again.body.status).toBe("executed");
    expect(stack.chain.sent).toHaveLength(1);
  });

  it("a lost receipt is reconciled from our own transaction", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.loseNextReceipt = true;
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { lastError: "WaitForTransactionReceiptTimeoutError" } });
    expect(signed.body.broadcast?.ethTxHash).toMatch(/^0x/);
    const read = await stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey);
    expect(read.body.status).toBe("executed");
  });

  async function sentButResponseLost() {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.loseNextSendResponse = true;
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { ethTxHash: null } });
    return String(submitted.body.intentId);
  }

  it("a send whose response was lost is found in the chain's logs", async () => {
    const intentId = await sentButResponseLost();
    const read = await stack.call("GET", `/v1/intents/${intentId}`, acme.apiKey);
    expect(read.body).toMatchObject({ status: "executed", execution: { transactionHash: stack.chain.sent[0]?.hash } });
  });

  it("a partial log search never supersedes: it continues where it stopped until it finds the payment", async () => {
    // Our payment executed, but beyond what one search covers. Calling it superseded would let it be paid twice.
    const submitted = await submit(actors.northwind, usdc(300));
    const intentId = String(submitted.body.intentId);
    const block = stack.chain.blockNumber.bind(stack.chain);
    stack.chain.blockNumber = async () => (await block()) - 250n;
    stack.chain.loseNextSendResponse = true;
    await stack.call("POST", `/v1/intents/${intentId}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    stack.chain.searchBudget = 100n;
    for (let i = 0; i < 2; i += 1) {
      expect((await stack.call("GET", `/v1/intents/${intentId}`, acme.apiKey)).body.status).toBe("broadcasting");
      expect((await stack.call("POST", `/v1/intents/${intentId}/prepare`, acme.apiKey)).body.error?.code).toBe("INTENT_NOT_PREPARABLE");
    }
    expect((await stack.call("GET", `/v1/intents/${intentId}`, acme.apiKey)).body.status).toBe("executed");
    expect(stack.chain.sent).toHaveLength(1);
  });

  it("a stalled transaction stays broadcasting until it confirms", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.stallNextConfirm = true;
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.body.status).toBe("broadcasting");
    expect((await stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey)).body.status).toBe("broadcasting");
  });

  it("is superseded when another tx uses the nonce; then it can be prepared at the next nonce", async () => {
    const intentId = await cosignedButNotSent();
    stack.chain.executeOther(acme.safe);
    const read = await stack.call("GET", `/v1/intents/${intentId}`, acme.apiKey);
    expect(read.body.status).toBe("superseded");

    const again = await stack.call("POST", `/v1/intents/${intentId}/prepare`, acme.apiKey);
    expect(again.body.signing?.safeTx.nonce).toBe("1");
    const signed = await stack.call("POST", `/v1/intents/${intentId}/signature`, acme.apiKey, await signSafeTx(again.body));
    expect(signed.body.status).toBe("executed");
  });

  it("stops re-sending after the retry window, and never prepares a second copy", async () => {
    const intentId = await cosignedButNotSent();
    stack.clock.now += BROADCAST_RETRY_WINDOW_MS + 1;
    const retried = await stack.call("POST", `/v1/intents/${intentId}/broadcast`, acme.apiKey);
    expect(retried).toMatchObject({ status: 409, body: { error: { code: "BROADCAST_WINDOW_CLOSED" } } });
    // A signed copy may still be out there: preparing a new tx at a later nonce could pay twice.
    const prepare = await stack.call("POST", `/v1/intents/${intentId}/prepare`, acme.apiKey);
    expect(prepare.body.error?.code).toBe("INTENT_NOT_PREPARABLE");
  });

  it("checks fees before re-sending", async () => {
    const intentId = await cosignedButNotSent();
    stack.chain.feesTooHigh = true;
    const retried = await stack.call("POST", `/v1/intents/${intentId}/broadcast`, acme.apiKey);
    expect(retried.body.error?.code).toBe("GAS_PRICE_TOO_HIGH");
  });

  it("concurrent reconciles record the execution once", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.loseNextReceipt = true;
    await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    // Barrier: hold every lookup until all 5 reconciles are past their status check.
    const find = stack.chain.readExecution.bind(stack.chain);
    let arrived = 0;
    let release: () => void = () => undefined;
    const allArrived = new Promise<void>((resolve) => (release = resolve));
    stack.chain.readExecution = async (...args) => {
      if (++arrived === 5) release();
      await allArrived;
      return find(...args);
    };
    const reads = await Promise.all(Array.from({ length: 5 }, () => stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey)));
    expect(reads.every((r) => r.body.status === "executed")).toBe(true);
    const executed = await stack.pool.query("select 1 from audit_log where kind = 'executed' and intent_id = $1", [submitted.body.intentId]);
    expect(executed.rowCount).toBe(1);
  });

  it("a retry that finds the tx already mined doesn't send it again", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.loseNextReceipt = true;
    await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    const retried = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/broadcast`, acme.apiKey);
    expect(retried.body.status).toBe("executed");
    expect(stack.chain.sent).toHaveLength(1);
  });

  it("records a non-Error send failure without details", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    // Deliberately not an Error: some libraries reject with plain objects that carry URLs.
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
    stack.chain.send = () => Promise.reject(new Map([["url", "https://rpc.example/secret-key"]]));
    const signed = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(signed.body).toMatchObject({ status: "broadcasting", broadcast: { lastError: "UnknownError" } });
    const audit = await stack.pool.query<{ body: string }>("select body from audit_log where kind = 'broadcast_failed'");
    expect(audit.rows[0]?.body).not.toContain("secret-key");
  });

  it("broadcast on a non-broadcasting intent just returns it", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    const result = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/broadcast`, acme.apiKey);
    expect(result.body.status).toBe("awaiting_signature");
  });
});

describe("request handling", () => {
  it("validates input and hides internals", async () => {
    expect((await stack.call("GET", "/healthz", null)).body).toEqual({ ok: true });
    expect((await stack.call("GET", "/v1/nope", acme.apiKey)).status).toBe(404);
    expect((await stack.call("POST", "/v1/intents", acme.apiKey, "{not json")).body.error?.code).toBe("INVALID_JSON");
    for (const body of [{ intent: {} }, 42, { intent: "x" }, { intent: null }, null]) {
      expect((await stack.call("POST", "/v1/intents", acme.apiKey, JSON.stringify(body))).body.error?.code).toBe("INTENT_MALFORMED");
    }
    expect((await stack.call("POST", "/v1/intents", acme.apiKey, "x".repeat(20_000))).status).toBe(413);
    expect((await stack.call("GET", "/v1/intents/bad%20id", acme.apiKey)).body.error?.code).toBe("INVALID_INTENT_ID");
    expect((await stack.call("GET", "/v1/intents/missing", acme.apiKey)).status).toBe(404);
    expect((await stack.call("POST", "/v1/intents/missing/signature", acme.apiKey, "nope")).body.error?.code).toBe("INVALID_JSON");
    expect((await stack.call("POST", "/v1/intents/missing/signature", acme.apiKey, { agentSignature: "0x12" })).body.error?.code).toBe("INVALID_REQUEST");
  });

  it("a database failure mid-decision leaves nothing behind: the intent id stays usable", async () => {
    await stack.pool.query("alter table approvals rename to approvals_gone");
    const intent = await signIntent(stack, acme, { intentId: "db-1", to: actors.northwind, amount: usdc(10) });
    expect((await stack.call("POST", "/v1/intents", acme.apiKey, intent)).status).toBe(500);
    await stack.pool.query("alter table approvals_gone rename to approvals");
    expect((await stack.call("GET", "/v1/intents/db-1", acme.apiKey)).status).toBe(404);
    expect((await stack.call("POST", "/v1/intents", acme.apiKey, intent)).body.status).toBe("awaiting_signature");
    expect((await verifyAuditChain(stack.pool, acme.tenantId, stack.engine)).ok).toBe(true);
  });

  it("an RPC failure at the fee check is an internal error, and nothing is signed", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    stack.chain.assertFeesAcceptable = () => Promise.reject(new Error("rpc down"));
    const result = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/signature`, acme.apiKey, await signSafeTx(submitted.body));
    expect(result.status).toBe(500);
    expect((await stack.call("GET", `/v1/intents/${String(submitted.body.intentId)}`, acme.apiKey)).body.status).toBe("awaiting_signature");
  });

  it("refuses to cancel when the signer consumed the approval a moment ago", async () => {
    const submitted = await submit(actors.northwind, usdc(300));
    await stack.ledger.consume({ chainId: 84532, safe: acme.safe, safeTxHash: submitted.body.signing?.safeTxHash as `0x${string}` });
    const result = await stack.call("POST", `/v1/intents/${String(submitted.body.intentId)}/cancel`, acme.apiKey);
    expect(result).toMatchObject({ status: 409, body: { error: { code: "ALREADY_SIGNED" } } });
  });

  it("refuses an intent naming an agent this tenant doesn't have", async () => {
    const intent = await signIntent(stack, acme, { intentId: "ghost", to: actors.northwind, amount: 1n, agentId: "agent-ghost" });
    expect(await stack.call("POST", "/v1/intents", acme.apiKey, intent)).toMatchObject({ status: 404, body: { error: { code: "AGENT_NOT_FOUND" } } });
  });

  it("logs unexpected errors to stderr by default", async () => {
    const { createHttpApp } = await import("../src/http.js");
    const app = createHttpApp({ pool: stack.pool, onboarding: stack.onboarding, service: { ...stack.service, getIntent: () => Promise.reject(new Error("boom")) } });
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const response = await app.request("/v1/intents/x", { headers: { authorization: `Bearer ${acme.apiKey}` } });
    expect(response.status).toBe(500);
    expect(spy).toHaveBeenCalledWith("[api] GET /v1/intents/x failed: Error: boom");
    spy.mockRestore();
  });

  it("returns 500 without details on unexpected errors, and logs only the error class", async () => {
    await stack.pool.query("alter table intents rename to intents_gone");
    const result = await stack.call("GET", "/v1/intents/inv-1", acme.apiKey);
    expect(result).toEqual({ status: 500, body: { error: { code: "INTERNAL", message: "Internal error." } } });
    expect(stack.logs.at(-1)).toMatch(/^\[api\] GET \/v1\/intents\/inv-1 failed: error: /);
    await stack.pool.query("alter table intents_gone rename to intents");
  });
});
