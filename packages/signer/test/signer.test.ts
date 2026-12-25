import { recoverAddress, slice, type Hex } from "viem";
import { describe, expect, it } from "vitest";
import { InMemoryApprovalLedger, createSigner, type KeyProvider } from "../src/index.js";
import { CHAIN_ID, SAFE, SIGN_WINDOW_MS, T0, USDC, agent, approvalFor, engineKey, requestFor, setup, transfer } from "./fixtures.js";
import { usdcAsset } from "@agent-compliance/evm";

describe("coSign: the approved path", () => {
  it("co-signs an approved, agent-signed transfer and packs both signatures", async () => {
    const { ledger, signer } = setup();
    const tx = transfer();
    const approval = approvalFor(tx);
    ledger.record(approval, T0);

    const result = await signer.coSign(await requestFor(tx));
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.safeTxHash).toBe(approval.safeTxHash);
    // Same transaction; the signer normalizes addresses to lowercase (the hash is unaffected).
    expect(result.safeTx).toEqual({ ...tx, to: tx.to.toLowerCase() });
    // Two 65-byte signatures, one from each key, over the recomputed hash.
    const sigs: Hex[] = [slice(result.signatures, 0, 65), slice(result.signatures, 65, 130)];
    const signers = await Promise.all(sigs.map((signature) => recoverAddress({ hash: result.safeTxHash, signature })));
    expect(new Set(signers.map((s) => s.toLowerCase()))).toEqual(
      new Set([agent.address.toLowerCase(), engineKey.address.toLowerCase()]),
    );
    expect(ledger.isConsumed(approval)).toBe(true);
  });

  it("exposes the engine's signing address", () => {
    expect(setup().signer.address).toBe(engineKey.address);
  });

  it("still signs at the very last millisecond of the window", async () => {
    const { ledger, signer } = setup({ now: T0 + SIGN_WINDOW_MS });
    const tx = transfer();
    ledger.record(approvalFor(tx), T0);
    expect((await signer.coSign(await requestFor(tx))).ok).toBe(true);
  });

  it("accepts an approval record with mixed-case addresses", async () => {
    const { ledger, signer } = setup();
    const tx = transfer();
    ledger.record(approvalFor(tx, { token: USDC, to: "0x00000000000000000000000000000000000000AA" }), T0);
    expect((await signer.coSign(await requestFor(tx))).ok).toBe(true);
  });
});

describe("coSign never throws", () => {
  it("turns a failing key provider into a refusal", async () => {
    const broken: KeyProvider = {
      address: engineKey.address,
      signDigest: () => Promise.reject(new Error("KMS unavailable")),
    };
    const ledger = new InMemoryApprovalLedger();
    const signer = createSigner({ keyProvider: broken, ledger, assets: [usdcAsset(CHAIN_ID)], now: () => T0 });
    const tx = transfer();
    ledger.record(approvalFor(tx), T0);
    expect(await signer.coSign(await requestFor(tx))).toMatchObject({ ok: false, code: "SIGNER_ERROR" });
  });
});

describe("InMemoryApprovalLedger", () => {
  it("refuses a second approval while the first is still active", () => {
    const ledger = new InMemoryApprovalLedger();
    const approval = approvalFor(transfer());
    ledger.record(approval, T0);
    expect(() => {
      ledger.record(approval, T0 + SIGN_WINDOW_MS);
    }).toThrow(/active or used/);
  });

  it("refuses a new approval once the earlier one was used", async () => {
    const ledger = new InMemoryApprovalLedger();
    const approval = approvalFor(transfer());
    ledger.record(approval, T0);
    expect(await ledger.consume(approval)).toBe(true);
    expect(() => {
      ledger.record(approval, T0 + 10 * SIGN_WINDOW_MS);
    }).toThrow(/active or used/);
  });

  it("replaces an approval that lapsed unused (D47: agent was too slow, then asked again)", async () => {
    const ledger = new InMemoryApprovalLedger();
    const first = approvalFor(transfer());
    ledger.record(first, T0);
    const second = { ...first, signBy: T0 + 3 * SIGN_WINDOW_MS };
    ledger.record(second, T0 + SIGN_WINDOW_MS + 1);
    expect(await ledger.get(first)).toEqual(second);
  });

  it("can't consume an approval that was never recorded", async () => {
    const ledger = new InMemoryApprovalLedger();
    expect(await ledger.consume({ chainId: CHAIN_ID, safe: SAFE, safeTxHash: `0x${"0".repeat(64)}` })).toBe(false);
  });
});
