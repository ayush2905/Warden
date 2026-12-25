/**
 * Red-team: Safe transactions an attacker might slip into a "please sign this"
 * request. inspectSafeTx must refuse every one. The signer relies on it (D3, D5).
 */
import { concat, encodeFunctionData, maxUint256, pad, type Address, type Hex } from "viem";
import { describe, expect, it } from "vitest";
import { buildTransferTx, erc20Abi, inspectSafeTx, safeAbi, type SafeTx } from "../../src/index.js";
import { SAFE, SUPPLIER, USDC } from "../fixtures.js";

const ATTACKER: Address = "0x000000000000000000000000000000000000dead";
const FAKE_USDC: Address = "0x0000000000000000000000000000000000c0ffee";
// Safe v1.4.1 MultiSendCallOnly on Base Sepolia, as an example of a batching target.
const MULTISEND: Address = "0x9641d764fc13c8B624c04430C7356C1C7C8102e2";

const base = buildTransferTx({ token: USDC, to: SUPPLIER, amount: 1_000_000n, nonce: 0n });
const inspect = (tx: Partial<SafeTx>) => inspectSafeTx({ ...base, ...tx }, [USDC]);
const safeCall = (data: Hex): Partial<SafeTx> => ({ to: SAFE, data });

describe("refuses transactions that can take over or drain the Safe", () => {
  it("delegatecall to anything (runs arbitrary code as the Safe)", () => {
    expect(inspect({ operation: 1 })).toMatchObject({ ok: false, code: "DELEGATECALL_FORBIDDEN" });
  });

  it.each([
    ["add an owner", encodeFunctionData({ abi: safeAbi, functionName: "addOwnerWithThreshold", args: [ATTACKER, 1n] })],
    ["swap our key out", encodeFunctionData({ abi: safeAbi, functionName: "swapOwner", args: [SAFE, SUPPLIER, ATTACKER] })],
    ["remove an owner", encodeFunctionData({ abi: safeAbi, functionName: "removeOwner", args: [SAFE, SUPPLIER, 1n] })],
    ["lower the threshold to 1", encodeFunctionData({ abi: safeAbi, functionName: "changeThreshold", args: [1n] })],
    ["enable a module (bypasses signatures)", encodeFunctionData({ abi: safeAbi, functionName: "enableModule", args: [ATTACKER] })],
    ["set a guard (can brick the Safe)", encodeFunctionData({ abi: safeAbi, functionName: "setGuard", args: [ATTACKER] })],
    ["replace the fallback handler", encodeFunctionData({ abi: safeAbi, functionName: "setFallbackHandler", args: [ATTACKER] })],
  ])("a call to the Safe itself to %s", (_label, data) => {
    expect(inspect(safeCall(data))).toMatchObject({ ok: false, code: "TARGET_NOT_ALLOWED" });
  });

  it("a MultiSend batch hiding other calls", () => {
    expect(inspect({ to: MULTISEND, data: "0x8d80ff0a" })).toMatchObject({ ok: false, code: "TARGET_NOT_ALLOWED" });
  });

  it("a transfer on a fake token contract", () => {
    expect(inspect({ to: FAKE_USDC })).toMatchObject({ ok: false, code: "TARGET_NOT_ALLOWED" });
  });

  it("sending native ETH along with the call", () => {
    expect(inspect({ value: 1n })).toMatchObject({ ok: false, code: "NATIVE_VALUE_FORBIDDEN" });
  });

  it.each([
    ["gasPrice", { gasPrice: 1n }],
    ["baseGas", { baseGas: 1n }],
    ["safeTxGas", { safeTxGas: 1n }],
    ["gasToken", { gasToken: USDC }],
    ["refundReceiver", { refundReceiver: ATTACKER }],
  ])("a gas refund via %s (pays the relayer out of the Safe)", (_label, tx) => {
    expect(inspect(tx)).toMatchObject({ ok: false, code: "GAS_REFUND_FORBIDDEN" });
  });
});

describe("refuses token calls other than a clean transfer", () => {
  it("an unlimited approve to the attacker", () => {
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [ATTACKER, maxUint256] });
    expect(inspect({ data })).toMatchObject({ ok: false, code: "CALLDATA_NOT_TRANSFER" });
  });

  it("transferFrom", () => {
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transferFrom", args: [SAFE, ATTACKER, 1n] });
    expect(inspect({ data })).toMatchObject({ ok: false, code: "CALLDATA_NOT_TRANSFER" });
  });

  it("empty calldata", () => {
    expect(inspect({ data: "0x" })).toMatchObject({ ok: false, code: "CALLDATA_NOT_TRANSFER" });
  });

  it("a transfer with hidden trailing bytes", () => {
    expect(inspect({ data: concat([base.data, "0xdeadbeef"]) })).toMatchObject({ ok: false, code: "CALLDATA_NONCANONICAL" });
  });

  it("a truncated transfer", () => {
    expect(inspect({ data: base.data.slice(0, 40) as Hex })).toMatchObject({ ok: false, code: "CALLDATA_NONCANONICAL" });
  });

  it("a transfer whose address word has dirty high bytes", () => {
    // Some decoders mask the upper 12 bytes; we require the exact canonical encoding.
    const dirtyTo = pad(`0xff${SUPPLIER.slice(2)}`, { size: 32 });
    const amount = pad("0x0f4240", { size: 32 });
    const data = concat(["0xa9059cbb", dirtyTo, amount]);
    expect(inspect({ data })).toMatchObject({ ok: false, code: "CALLDATA_NONCANONICAL" });
  });
});
