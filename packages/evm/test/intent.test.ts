import { describe, expect, it } from "vitest";
import { InMemoryIntentRegistry, intentDecisionFields, verifyIntent } from "../src/index.js";
import { CHAIN_ID, OTHER_SAFE, SAFE, SUPPLIER, USDC, rawIntent, registration, signIntent, stranger } from "./fixtures.js";

describe("verifyIntent", () => {
  it("accepts an intent signed by the agent for its own Safe", async () => {
    const result = await verifyIntent(await signIntent(rawIntent()), registration);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.intent.amount).toBe(4_200_000_000n);
    expect(result.value.intent.to).toBe(SUPPLIER);
    expect(result.value.intentHash).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("accepts lowercase addresses", async () => {
    const intent = rawIntent({ token: USDC.toLowerCase() });
    expect((await verifyIntent(await signIntent(intent), registration)).ok).toBe(true);
  });

  it("rejects an intent signed by someone else", async () => {
    const result = await verifyIntent(await signIntent(rawIntent(), { signer: stranger }), registration);
    expect(result).toMatchObject({ ok: false, code: "INTENT_SIGNATURE_INVALID" });
  });

  it("rejects an intent changed after signing", async () => {
    const signed = await signIntent(rawIntent());
    const tampered = { ...signed, intent: { ...signed.intent, amount: "999999999999" } };
    expect(await verifyIntent(tampered, registration)).toMatchObject({ ok: false, code: "INTENT_SIGNATURE_INVALID" });
  });

  it("rejects a signature that cannot be recovered", async () => {
    const signed = await signIntent(rawIntent());
    const garbage = { ...signed, signature: `0x${"00".repeat(64)}1b` };
    expect(await verifyIntent(garbage, registration)).toMatchObject({ ok: false, code: "INTENT_SIGNATURE_INVALID" });
  });

  it("rejects an intent for another tenant or agent", async () => {
    const otherTenant = await signIntent(rawIntent({ tenantId: "tenant-other" }));
    expect(await verifyIntent(otherTenant, registration)).toMatchObject({ ok: false, code: "INTENT_WRONG_AGENT" });
    const otherAgent = await signIntent(rawIntent({ agentId: "agent-other" }));
    expect(await verifyIntent(otherAgent, registration)).toMatchObject({ ok: false, code: "INTENT_WRONG_AGENT" });
  });

  it("rejects an intent for another Safe or chain", async () => {
    const otherSafe = await signIntent(rawIntent(), { safe: OTHER_SAFE });
    expect(await verifyIntent(otherSafe, registration)).toMatchObject({ ok: false, code: "INTENT_WRONG_WALLET" });
    const otherChain = await signIntent(rawIntent(), { chainId: 8453 });
    expect(await verifyIntent(otherChain, registration)).toMatchObject({ ok: false, code: "INTENT_WRONG_WALLET" });
  });

  it("rejects a signature for another Safe even if the request claims ours", async () => {
    // Signed over the OTHER_SAFE domain, then relabeled as ours: the recovered signer won't match.
    const signed = await signIntent(rawIntent(), { safe: OTHER_SAFE });
    expect(await verifyIntent({ ...signed, safe: SAFE }, registration)).toMatchObject({
      ok: false,
      code: "INTENT_SIGNATURE_INVALID",
    });
  });

  it.each([
    ["a bad checksum", { token: USDC.replace("036C", "036c") }],
    ["a non-numeric amount", { amount: "4200 USDC" }],
    ["a negative amount", { amount: "-1" }],
    ["a uint64 overflow on validUntilMs", { validUntilMs: (1n << 64n).toString() }],
    ["a bad id", { intentId: "inv 1001" }],
  ])("rejects %s as malformed", async (_label, overrides) => {
    const signed = await signIntent(rawIntent());
    const result = await verifyIntent({ ...signed, intent: { ...signed.intent, ...overrides } }, registration);
    expect(result).toMatchObject({ ok: false, code: "INTENT_MALFORMED" });
  });

  it.each([
    ["unknown fields", (s: Record<string, unknown>) => ({ ...s, skipChecks: true })],
    ["two signatures glued together", (s: Record<string, unknown>) => ({ ...s, signature: `${String(s["signature"])}${String(s["signature"]).slice(2)}` })],
    ["a non-object", () => "please pay"],
  ])("rejects %s", async (_label, mutate) => {
    const signed = (await signIntent(rawIntent())) as unknown as Record<string, unknown>;
    expect(await verifyIntent(mutate(signed), registration)).toMatchObject({ ok: false, code: "INTENT_MALFORMED" });
  });
});

describe("intentDecisionFields", () => {
  it("maps a verified intent onto core-engine input fields", async () => {
    const result = await verifyIntent(await signIntent(rawIntent()), registration);
    if (!result.ok) throw new Error("expected ok");
    expect(intentDecisionFields(result.value)).toEqual({
      tenantId: "tenant-acme",
      agentId: "agent-treasury-1",
      intentId: "inv-1001",
      initiatorId: "agent-treasury-1",
      intentExpiresAt: 1_800_000_300_000,
      proposal: {
        kind: "erc20_transfer",
        chainId: CHAIN_ID,
        token: USDC.toLowerCase(),
        to: SUPPLIER,
        amount: "4200000000",
      },
    });
  });

  it("clamps an absurd expiry so the engine rejects it as too long, not as malformed", async () => {
    const result = await verifyIntent(await signIntent(rawIntent({ validUntilMs: ((1n << 64n) - 1n).toString() })), registration);
    if (!result.ok) throw new Error("expected ok");
    expect(intentDecisionFields(result.value).intentExpiresAt).toBe(Number.MAX_SAFE_INTEGER);
  });
});

describe("InMemoryIntentRegistry (D46: single-use intent ids)", () => {
  it("accepts an id once, then refuses it", async () => {
    const registry = new InMemoryIntentRegistry();
    expect(await registry.claim("tenant-acme", "inv-1001")).toBe(true);
    expect(await registry.claim("tenant-acme", "inv-1001")).toBe(false);
  });

  it("scopes ids per tenant, with no ambiguity from separators", async () => {
    const registry = new InMemoryIntentRegistry();
    expect(await registry.claim("tenant-a", "x")).toBe(true);
    expect(await registry.claim("tenant-b", "x")).toBe(true);
    expect(await registry.claim("a:b", "c")).toBe(true);
    expect(await registry.claim("a", "b:c")).toBe(true);
  });
});
