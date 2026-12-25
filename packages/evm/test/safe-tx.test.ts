import { zeroAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it } from "vitest";
import {
  TRANSFER_SELECTOR,
  buildTransferTx,
  encodeExecTransaction,
  inspectSafeTx,
  packSignatures,
  safeTxHash,
} from "../src/index.js";
import { CHAIN_ID, OTHER_SAFE, SAFE, SUPPLIER, USDC, agent, testKey } from "./fixtures.js";

const tx = buildTransferTx({ token: USDC, to: SUPPLIER, amount: 4_200_000_000n, nonce: 7n });

describe("buildTransferTx", () => {
  it("builds a plain transfer call with no value and no gas refund", () => {
    expect(tx).toMatchObject({
      to: USDC,
      value: 0n,
      operation: 0,
      safeTxGas: 0n,
      baseGas: 0n,
      gasPrice: 0n,
      gasToken: zeroAddress,
      refundReceiver: zeroAddress,
      nonce: 7n,
    });
    expect(tx.data.startsWith(TRANSFER_SELECTOR)).toBe(true);
  });
});

describe("safeTxHash", () => {
  const hash = safeTxHash(tx, { chainId: CHAIN_ID, safe: SAFE });

  it("is deterministic", () => {
    expect(safeTxHash(tx, { chainId: CHAIN_ID, safe: SAFE })).toBe(hash);
  });

  it("changes with the chain, the Safe and the nonce (no cross-chain, cross-Safe or replay reuse)", () => {
    expect(safeTxHash(tx, { chainId: 8453, safe: SAFE })).not.toBe(hash);
    expect(safeTxHash(tx, { chainId: CHAIN_ID, safe: OTHER_SAFE })).not.toBe(hash);
    expect(safeTxHash({ ...tx, nonce: 8n }, { chainId: CHAIN_ID, safe: SAFE })).not.toBe(hash);
  });
});

describe("inspectSafeTx", () => {
  it("accepts the transfer and returns what it really does", () => {
    expect(inspectSafeTx(tx, [USDC])).toEqual({
      ok: true,
      transfer: { token: USDC.toLowerCase(), to: SUPPLIER, amount: 4_200_000_000n },
    });
  });

  it("matches the allowed token case-insensitively", () => {
    expect(inspectSafeTx(tx, [USDC.toLowerCase() as `0x${string}`]).ok).toBe(true);
  });
});

describe("packSignatures", () => {
  const a = privateKeyToAccount(testKey("owner-a"));
  const b = privateKeyToAccount(testKey("owner-b"));
  const digest = safeTxHash(tx, { chainId: CHAIN_ID, safe: SAFE });

  it("orders signatures by owner address, as Safe requires", async () => {
    const sigA = await a.sign({ hash: digest });
    const sigB = await b.sign({ hash: digest });
    const [first, second] = a.address.toLowerCase() < b.address.toLowerCase() ? [sigA, sigB] : [sigB, sigA];
    const expected = `${first}${second.slice(2)}`;
    expect(packSignatures([{ signer: a.address, signature: sigA }, { signer: b.address, signature: sigB }])).toBe(expected);
    expect(packSignatures([{ signer: b.address, signature: sigB }, { signer: a.address, signature: sigA }])).toBe(expected);
  });

  it("rejects duplicate signers", async () => {
    const sig = await agent.sign({ hash: digest });
    expect(() => packSignatures([{ signer: agent.address, signature: sig }, { signer: agent.address, signature: sig }])).toThrow(/Duplicate/);
  });

  it("rejects signatures that are not exactly 65 bytes", () => {
    expect(() => packSignatures([{ signer: agent.address, signature: "0x1234" }])).toThrow(/65 bytes/);
  });

  it.each([
    ["contract signature (v = 0)", "00"],
    ["pre-approved hash (v = 1)", "01"],
    ["eth_sign (v = 31)", "1f"],
  ])("rejects a %s", (_label, v) => {
    const signature = `0x${"11".repeat(64)}${v}` as const;
    expect(() => packSignatures([{ signer: agent.address, signature }])).toThrow(/plain ECDSA/);
  });
});

describe("encodeExecTransaction", () => {
  it("encodes Safe.execTransaction with the packed signatures", () => {
    const data = encodeExecTransaction(tx, "0x");
    expect(data.slice(0, 10)).toBe("0x6a761202"); // execTransaction selector
  });
});
