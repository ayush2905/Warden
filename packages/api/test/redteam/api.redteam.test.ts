/**
 * Red team: attacks on the L2 API. Every attack must fail, and must not move funds,
 * consume another tenant's data, or leave the system in a state that pays twice.
 */
import { MAX_UINT256 } from "@agent-compliance/core";
import { buildTransferTx, safeTxHash } from "@agent-compliance/evm";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { verifyAuditChain } from "../../src/audit.js";
import { acmePolicy, actors, CHAIN_ID, createStack, signIntent, signSafeTx, usdc, USDC, type Stack, type Tenant } from "../support/stack.js";

let stack: Stack;
let acme: Tenant;
let rival: Tenant;

beforeEach(async () => {
  stack = await createStack();
  acme = await stack.onboard("tenant-acme", "agent-treasury-1");
  rival = await stack.onboard("tenant-rival", "agent-treasury-1");
});
afterAll(async () => {
  await stack.close();
});

const post = (path: string, key: string | null, body?: unknown) => stack.call("POST", path, key, body);
const intentFor = (t: Tenant, intentId: string, to: `0x${string}` = actors.northwind, amount = usdc(100)) => signIntent(stack, t, { intentId, to, amount });
const code = (r: { body: { error?: { code: string } } }) => r.body.error?.code;

describe("authentication", () => {
  it.each([
    ["no header", null],
    ["a malformed key", "not-a-key"],
    ["an unknown well-formed key", `ak_${"A".repeat(43)}`],
  ])("refuses %s", async (_label, key) => {
    const result = await post("/v1/intents", key, await intentFor(acme, "x"));
    expect(result).toMatchObject({ status: 401, body: { error: { code: "UNAUTHORIZED" } } });
  });

  it("refuses a revoked key, and a key sent with the wrong scheme", async () => {
    expect((await stack.call("GET", "/v1/intents/x", `${acme.apiKey} extra`)).status).toBe(401);
    await stack.admin.revokeApiKey(acme.apiKey);
    expect((await post("/v1/intents", acme.apiKey, await intentFor(acme, "x"))).status).toBe(401);
  });
});

describe("tenant isolation", () => {
  it("a rival's key can't submit an intent signed for Acme's agent", async () => {
    // Rival has an agent with the same id, but the signed intent names Acme's tenant and Safe.
    const result = await post("/v1/intents", rival.apiKey, await intentFor(acme, "steal-1"));
    expect([403]).toContain(result.status);
    expect(code(result)).toBe("INTENT_WRONG_AGENT");
  });

  it("a rival can't read, sign, cancel, prepare or broadcast Acme's intents", async () => {
    const submitted = await post("/v1/intents", acme.apiKey, await intentFor(acme, "inv-1"));
    for (const [method, path, body] of [
      ["GET", "/v1/intents/inv-1", undefined],
      ["POST", "/v1/intents/inv-1/signature", await signSafeTx(submitted.body)],
      ["POST", "/v1/intents/inv-1/cancel", undefined],
      ["POST", "/v1/intents/inv-1/prepare", undefined],
      ["POST", "/v1/intents/inv-1/broadcast", undefined],
    ] as const) {
      expect(await stack.call(method, path, rival.apiKey, body)).toMatchObject({ status: 404, body: { error: { code: "INTENT_NOT_FOUND" } } });
    }
    expect((await stack.call("GET", "/v1/intents/inv-1", acme.apiKey)).body.status).toBe("awaiting_signature");
  });

  it("intent ids are per tenant: the rival using the same id doesn't block Acme", async () => {
    await post("/v1/intents", rival.apiKey, await intentFor(rival, "shared-id"));
    expect((await post("/v1/intents", acme.apiKey, await intentFor(acme, "shared-id"))).status).toBe(201);
  });

  it("an agent can't spend from another agent's Safe in the same tenant", async () => {
    const other = { ...acme, agentId: "agent-2", safe: "0x00000000000000000000000000000000000000d2" as const };
    stack.chain.setups.set(other.safe, { owners: [actors.stranger.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n });
    await stack.admin.registerAgent({ tenantId: acme.tenantId, agentId: "agent-2", safe: other.safe, agentAddress: actors.stranger.address });
    // Acme's agent-1 key signs an intent naming agent-2.
    const result = await post("/v1/intents", acme.apiKey, await signIntent(stack, other, { intentId: "cross", to: actors.northwind, amount: 1n }));
    expect(code(result)).toBe("INTENT_SIGNATURE_INVALID");
  });
});

describe("forged and replayed intents", () => {
  it("refuses an intent signed by a stranger", async () => {
    const result = await post("/v1/intents", acme.apiKey, await signIntent(stack, acme, { intentId: "f1", to: actors.northwind, amount: 1n, signer: actors.stranger }));
    expect(result).toMatchObject({ status: 403, body: { error: { code: "INTENT_SIGNATURE_INVALID" } } });
  });

  it("refuses an intent whose amount or recipient was changed after signing", async () => {
    const signed = await intentFor(acme, "f2");
    expect(code(await post("/v1/intents", acme.apiKey, { ...signed, intent: { ...signed.intent, amount: usdc(40_000).toString() } }))).toBe("INTENT_SIGNATURE_INVALID");
    expect(code(await post("/v1/intents", acme.apiKey, { ...signed, intent: { ...signed.intent, to: actors.unknown } }))).toBe("INTENT_SIGNATURE_INVALID");
  });

  it("refuses an intent signed for another Safe", async () => {
    const result = await post("/v1/intents", acme.apiKey, await signIntent(stack, acme, { intentId: "f3", to: actors.northwind, amount: 1n, safe: rival.safe }));
    expect(code(result)).toBe("INTENT_WRONG_WALLET");
  });

  it("decides a signed intent only once, whatever happened the first time (D46)", async () => {
    const rejected = await intentFor(acme, "r1", actors.unknown);
    expect((await post("/v1/intents", acme.apiKey, rejected)).body.status).toBe("rejected");
    expect(code(await post("/v1/intents", acme.apiKey, rejected))).toBe("INTENT_REPLAYED");

    const approved = await intentFor(acme, "r2");
    const first = await post("/v1/intents", acme.apiKey, approved);
    await post("/v1/intents/r2/signature", acme.apiKey, await signSafeTx(first.body));
    expect(code(await post("/v1/intents", acme.apiKey, approved))).toBe("INTENT_REPLAYED");
  });

  it("decides exactly one of 10 concurrent submissions of the same intent", async () => {
    const signed = await intentFor(acme, "race-1");
    const results = await Promise.all(Array.from({ length: 10 }, () => post("/v1/intents", acme.apiKey, signed)));
    expect(results.filter((r) => r.status === 201)).toHaveLength(1);
    expect(results.filter((r) => code(r) === "INTENT_REPLAYED")).toHaveLength(9);
  });

  it("rejects expired intents, over-long validity, unsupported tokens and absurd amounts", async () => {
    const expired = await signIntent(stack, acme, { intentId: "e1", to: actors.northwind, amount: 1n, validForMs: -1 });
    expect((await post("/v1/intents", acme.apiKey, expired)).body.decision?.reasons.map((r) => r.code)).toContain("INTENT_EXPIRED");
    const long = await signIntent(stack, acme, { intentId: "e2", to: actors.northwind, amount: 1n, validForMs: 60 * 60_000 });
    expect((await post("/v1/intents", acme.apiKey, long)).body.decision?.reasons.map((r) => r.code)).toContain("INTENT_TTL_TOO_LONG");
    const huge = await signIntent(stack, acme, { intentId: "e3", to: actors.northwind, amount: MAX_UINT256 });
    expect((await post("/v1/intents", acme.apiKey, huge)).body.decision?.reasons.map((r) => r.code)).toContain("PER_TX_CAP_EXCEEDED");
  });

  it("refuses an intent id with SQL in it", async () => {
    const signed = await intentFor(acme, "p1");
    const result = await post("/v1/intents", acme.apiKey, { ...signed, intent: { ...signed.intent, intentId: "x'; drop table intents; --" } });
    expect(result).toMatchObject({ status: 400, body: { error: { code: "INTENT_MALFORMED" } } });
  });

  it("refuses a raw JSON body with a __proto__ key", async () => {
    const raw = JSON.stringify(await intentFor(acme, "p2")).replace('"intent":{', '"intent":{"__proto__":{"admin":true},');
    expect(raw).toContain('"__proto__"');
    const result = await post("/v1/intents", acme.apiKey, raw);
    expect(result).toMatchObject({ status: 400, body: { error: { code: "INTENT_MALFORMED" } } });
    expect(({} as Record<string, unknown>)["admin"]).toBeUndefined();
  });

  it("refuses path ids that aren't plain ids", async () => {
    expect(code(await stack.call("GET", `/v1/intents/${encodeURIComponent("x' or '1'='1")}`, acme.apiKey))).toBe("INVALID_INTENT_ID");
  });
});

describe("signature step", () => {
  async function approved(intentId: string) {
    return (await post("/v1/intents", acme.apiKey, await intentFor(acme, intentId))).body;
  }

  it("a hacked agent's signature over a drain doesn't co-sign, and the real approval survives", async () => {
    const view = await approved("d1");
    const drain = buildTransferTx({ token: USDC, to: actors.stranger.address, amount: usdc(100_000), nonce: 0n });
    const drainSignature = await actors.agent.sign({ hash: safeTxHash(drain, { chainId: CHAIN_ID, safe: acme.safe }) });
    const refused = await post("/v1/intents/d1/signature", acme.apiKey, { agentSignature: drainSignature });
    expect(refused).toMatchObject({ status: 422, body: { error: { code: "AGENT_SIGNATURE_INVALID" } } });
    expect(stack.chain.sent).toHaveLength(0);
    expect((await post("/v1/intents/d1/signature", acme.apiKey, await signSafeTx(view))).body.status).toBe("executed");
  });

  it("refuses a signature from a key that isn't the agent's", async () => {
    const view = await approved("d2");
    expect(code(await post("/v1/intents/d2/signature", acme.apiKey, await signSafeTx(view, actors.stranger)))).toBe("AGENT_SIGNATURE_INVALID");
  });

  it("refuses two signatures at once: we never accept a fully signed transaction (D33)", async () => {
    const view = await approved("d3");
    const one = (await signSafeTx(view)).agentSignature;
    const two = await actors.backup.sign({ hash: view.signing?.safeTxHash as `0x${string}` });
    expect(code(await post("/v1/intents/d3/signature", acme.apiKey, { agentSignature: `${one}${two.slice(2)}` }))).toBe("INVALID_REQUEST");
    expect(code(await post("/v1/intents/d3/signature", acme.apiKey, { agentSignature: one, extra: two }))).toBe("INVALID_REQUEST");
  });

  it("co-signs and broadcasts exactly once under 10 concurrent signature submissions", async () => {
    const view = await approved("d4");
    const body = await signSafeTx(view);
    const results = await Promise.all(Array.from({ length: 10 }, () => post("/v1/intents/d4/signature", acme.apiKey, body)));
    expect(results.filter((r) => r.body.status === "executed")).toHaveLength(1);
    expect(stack.chain.sent).toHaveLength(1);
    for (const r of results.filter((x) => x.body.status !== "executed")) {
      expect(["APPROVAL_ALREADY_USED", "INTENT_NOT_AWAITING_SIGNATURE"]).toContain(code(r));
    }
  });

  it("cancel racing a signature: either the payment executes or it is cancelled, never both", async () => {
    const view = await approved("d5");
    const [signed, cancelled] = await Promise.all([post("/v1/intents/d5/signature", acme.apiKey, await signSafeTx(view)), post("/v1/intents/d5/cancel", acme.apiKey)]);
    const executed = signed.body.status === "executed";
    const wasCancelled = cancelled.body.status === "cancelled";
    expect(executed !== wasCancelled).toBe(true);
    expect(stack.chain.sent).toHaveLength(executed ? 1 : 0);
  });
});

describe("limits under concurrency", () => {
  it("never lets concurrent submissions exceed the rolling 24h cap (D18)", async () => {
    // 10 × 15k held payments against a 100k cap: pending holds count, so exactly 6 fit.
    const results = await Promise.all(
      Array.from({ length: 10 }, async (_, i) => post("/v1/intents", acme.apiKey, await intentFor(acme, `cap-${String(i)}`, actors.contoso, usdc(15_000) + BigInt(i)))),
    );
    const held = results.filter((r) => r.body.status === "held");
    expect(held).toHaveLength(6);
    expect(results.filter((r) => r.body.decision?.reasons.some((x) => x.code === "ROLLING_24H_CAP_EXCEEDED"))).toHaveLength(4);
    expect((await verifyAuditChain(stack.pool, acme.tenantId, stack.engine)).ok).toBe(true);
  });
});

describe("human approval", () => {
  it("the agent can't approve its own held payment (D20)", async () => {
    await post("/v1/intents", acme.apiKey, await intentFor(acme, "h1", actors.contoso, usdc(20_000)));
    const result = await stack.service.approveHold(acme.tenantId, "h1", acme.agentId);
    expect(result.status).toBe("held");
    expect(result.decision.reasons.map((r) => r.code)).toContain("APPROVAL_SELF_APPROVAL");
  });

  it("an approval doesn't override a stricter policy published meanwhile", async () => {
    await post("/v1/intents", acme.apiKey, await intentFor(acme, "h2", actors.contoso, usdc(20_000)));
    await stack.admin.setPolicy({ tenantId: acme.tenantId, agentId: acme.agentId, policy: acmePolicy({ perTxCap: usdc(15_000).toString() }), actor: "user-admin" });
    const result = await stack.service.approveHold(acme.tenantId, "h2", "user-alice");
    expect(result.status).toBe("rejected");
    expect(result.decision.policyVersion).toBe(2);
  });
});
