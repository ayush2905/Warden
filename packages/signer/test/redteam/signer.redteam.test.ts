/**
 * Red-team: ways to trick the co-signer into producing a signature (D12, D29, D31, D33).
 * Each must be refused.
 */
import { encodeFunctionData, type Address } from "viem";
import { safeAbi } from "@agent-compliance/evm";
import { describe, expect, it } from "vitest";
import {
  OTHER_SAFE,
  SAFE,
  SIGN_WINDOW_MS,
  T0,
  agent,
  approvalFor,
  engineKey,
  requestFor,
  setup,
  stranger,
  transfer,
  wire,
} from "../fixtures.js";

const ATTACKER: Address = "0x000000000000000000000000000000000000dead";

describe("attacker has no approval", () => {
  it("asks for a signature with no approve record at all", async () => {
    const { signer } = setup();
    expect(await signer.coSign(await requestFor(transfer()))).toMatchObject({ ok: false, code: "NOT_APPROVED" });
  });

  it("reuses an approval for a different nonce", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer({ nonce: 7n })), T0);
    expect(await signer.coSign(await requestFor(transfer({ nonce: 8n })))).toMatchObject({ ok: false, code: "NOT_APPROVED" });
  });

  it("changes the amount of an approved transaction", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    expect(await signer.coSign(await requestFor(transfer({ amount: 9_999_999_999n })))).toMatchObject({
      ok: false,
      code: "NOT_APPROVED",
    });
  });

  it("redirects an approved transaction to another recipient", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    expect(await signer.coSign(await requestFor(transfer({ to: ATTACKER })))).toMatchObject({ ok: false, code: "NOT_APPROVED" });
  });

  it("replays an approval against another Safe with the same owners", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    expect(await signer.coSign(await requestFor(transfer(), { safe: OTHER_SAFE }))).toMatchObject({
      ok: false,
      code: "NOT_APPROVED",
    });
  });

  it("replays an approval on another chain", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const result = await signer.coSign(await requestFor(transfer(), { chainId: 8453 }));
    expect(result.ok).toBe(false);
  });
});

describe("attacker abuses a real approval", () => {
  it("uses it after the signing window closed", async () => {
    const { ledger, signer } = setup({ now: T0 + SIGN_WINDOW_MS + 1 });
    ledger.record(approvalFor(transfer()), T0);
    expect(await signer.coSign(await requestFor(transfer()))).toMatchObject({ ok: false, code: "APPROVAL_EXPIRED" });
  });

  it("uses it twice", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    expect((await signer.coSign(await requestFor(transfer()))).ok).toBe(true);
    expect(await signer.coSign(await requestFor(transfer()))).toMatchObject({ ok: false, code: "APPROVAL_ALREADY_USED" });
  });

  it("exploits an API bug that recorded the hash of a different transaction", async () => {
    // The record says "4,200 USDC to the supplier", but its hash belongs to a 9,999 USDC tx.
    const { ledger, signer } = setup();
    const swapped = transfer({ amount: 9_999_000_000n });
    ledger.record(approvalFor(transfer(), { safeTxHash: approvalFor(swapped).safeTxHash }), T0);
    expect(await signer.coSign(await requestFor(swapped))).toMatchObject({ ok: false, code: "APPROVAL_MISMATCH" });
  });
});

describe("attacker doesn't have the agent's key", () => {
  it("signs the request with their own key", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    expect(await signer.coSign(await requestFor(transfer(), { by: stranger }))).toMatchObject({
      ok: false,
      code: "AGENT_SIGNATURE_INVALID",
    });
  });

  it("reuses an agent signature taken from a different transaction", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const otherHash = approvalFor(transfer({ nonce: 99n })).safeTxHash;
    expect(await signer.coSign(await requestFor(transfer(), { signedHash: otherHash }))).toMatchObject({
      ok: false,
      code: "AGENT_SIGNATURE_INVALID",
    });
  });

  it("sends a signature with invalid r and s values", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const request = { ...(await requestFor(transfer())), agentSignature: `0x${"00".repeat(64)}1b` };
    expect(await signer.coSign(request)).toMatchObject({ ok: false, code: "AGENT_SIGNATURE_INVALID" });
  });

  it.each([
    ["a contract signature (v = 0)", "00"],
    ["a pre-approved hash (v = 1)", "01"],
    ["an eth_sign signature (v = 31)", "1f"],
  ])("disguises the signature type as %s", async (_label, v) => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const valid = await requestFor(transfer());
    const request = { ...valid, agentSignature: `${valid.agentSignature.slice(0, -2)}${v}` };
    expect(await signer.coSign(request)).toMatchObject({ ok: false, code: "AGENT_SIGNATURE_INVALID" });
  });
});

describe("attacker sends something other than an approved transfer", () => {
  const refusals: [string, Record<string, unknown>, string][] = [
    ["delegatecall", { operation: 1 }, "DELEGATECALL_FORBIDDEN"],
    ["native ETH", { value: "1" }, "NATIVE_VALUE_FORBIDDEN"],
    ["a gas refund to the attacker", { gasPrice: "1", refundReceiver: ATTACKER }, "GAS_REFUND_FORBIDDEN"],
    [
      "a call to the Safe adding an owner",
      { to: SAFE, data: encodeFunctionData({ abi: safeAbi, functionName: "addOwnerWithThreshold", args: [ATTACKER, 1n] }) },
      "TARGET_NOT_ALLOWED",
    ],
    ["an approve instead of a transfer", { data: "0x095ea7b3" }, "CALLDATA_NOT_TRANSFER"],
  ];

  it.each(refusals)("%s", async (_label, patch, code) => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const request = await requestFor(transfer());
    expect(await signer.coSign({ ...request, safeTx: { ...request.safeTx, ...patch } })).toMatchObject({ ok: false, code });
  });
});

describe("attacker sends a malformed or pre-signed request", () => {
  it("a fully signed transaction (agent + forged engine signature glued together) (D33)", async () => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const request = await requestFor(transfer());
    const forged = await agent.sign({ hash: approvalFor(transfer()).safeTxHash });
    const glued = { ...request, agentSignature: `${request.agentSignature}${forged.slice(2)}` };
    expect(await signer.coSign(glued)).toMatchObject({ ok: false, code: "INVALID_REQUEST" });
  });

  it.each([
    ["an unknown operation type", (r: Record<string, unknown>) => ({ ...r, safeTx: { ...(r["safeTx"] as object), operation: 2 } })],
    ["an extra 'hash' field to trust", (r: Record<string, unknown>) => ({ ...r, safeTxHash: `0x${"ab".repeat(32)}` })],
    ["a numeric amount field", (r: Record<string, unknown>) => ({ ...r, safeTx: { ...(r["safeTx"] as object), nonce: 7 } })],
    ["odd-length calldata", (r: Record<string, unknown>) => ({ ...r, safeTx: { ...(r["safeTx"] as object), data: "0xabc" } })],
    ["an invalid Safe address", (r: Record<string, unknown>) => ({ ...r, safe: "0x1234" })],
    ["a value above uint256", (r: Record<string, unknown>) => ({ ...r, safeTx: { ...(r["safeTx"] as object), value: (1n << 256n).toString() } })],
    ["not an object", () => "sign please"],
  ])("%s", async (_label, mutate) => {
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const request = (await requestFor(transfer())) as unknown as Record<string, unknown>;
    expect(await signer.coSign(mutate(request))).toMatchObject({ ok: false, code: "INVALID_REQUEST" });
  });

  it("never signs with a key the attacker chose", async () => {
    // The engine key is fixed at construction; nothing in a request can change it.
    const { ledger, signer } = setup();
    ledger.record(approvalFor(transfer()), T0);
    const request = { ...(await requestFor(transfer())), keyProvider: engineKey, signer: stranger.address };
    expect(await signer.coSign(request)).toMatchObject({ ok: false, code: "INVALID_REQUEST" });
    expect(wire(transfer())).not.toHaveProperty("keyProvider");
  });
});
