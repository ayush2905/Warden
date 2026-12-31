/**
 * The payment flow (D31) wired the way the L2 API will run it:
 *   agent signs intent -> verify + single-use check -> engine decides
 *   -> on approve: build Safe tx at the next nonce, record approval (5 min window)
 *   -> agent signs the Safe tx hash -> signer re-checks and signs last -> broadcast now.
 */
import type { Decision } from "@agent-compliance/core";
import {
  PAYMENT_INTENT_TYPES,
  buildTransferTx,
  executeSafeTransaction,
  intentDecisionFields,
  paymentIntentDomain,
  readSafeNonce,
  safeTxHash,
  verifyIntent,
  type SafeTx,
} from "@agent-compliance/evm";
import type { PrivateKeyAccount } from "viem/accounts";
import type { Address, Hex } from "viem";
import { CHAIN_ID, USDC, acmePolicy, actors, type World } from "./world.js";

export const SIGN_WINDOW_MS = 5 * 60_000;

/** The agent's side: sign a payment intent valid for 5 minutes. */
export async function agentSignsIntent(
  world: World,
  params: { intentId: string; to: Address; amount: bigint; signer?: PrivateKeyAccount; safe?: Address },
) {
  const safe = params.safe ?? world.safe;
  const intent = {
    intentId: params.intentId,
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    token: USDC,
    to: params.to,
    amount: params.amount,
    validUntilMs: BigInt(world.clock.now + 5 * 60_000),
  };
  const signature = await (params.signer ?? actors.agent).signTypedData({
    domain: paymentIntentDomain(CHAIN_ID, safe),
    types: PAYMENT_INTENT_TYPES,
    primaryType: "PaymentIntent",
    message: intent,
  });
  return {
    chainId: CHAIN_ID,
    safe,
    intent: { ...intent, amount: intent.amount.toString(), validUntilMs: intent.validUntilMs.toString() },
    signature,
  };
}

export type Submission =
  | { readonly stage: "intent"; readonly code: string }
  | { readonly stage: "replay" }
  | { readonly stage: "decided"; readonly decision: Decision; readonly input: ReturnType<typeof decisionInput> };

function decisionInput(
  fields: ReturnType<typeof intentDecisionFields>,
  params: { now: number; submittedAt: number; screening: "clear" | "sanctioned" | "unavailable"; approval: null | { approverId: string } },
) {
  return {
    ...fields,
    now: params.now,
    submittedAt: params.submittedAt,
    rolling24hCommitted: "0",
    // For L1 the screening result is supplied by the test. The API screens against the OFAC list.
    screening: { address: fields.proposal.to, status: params.screening, provider: "test-screening", checkedAt: params.now },
    approval:
      params.approval === null
        ? null
        : { intentId: fields.intentId, approverId: params.approval.approverId, approvedAt: params.now },
  };
}

/** API: verify the intent, enforce single use (D46), and ask the engine. */
export async function submitIntent(
  world: World,
  signedIntent: unknown,
  screening: "clear" | "sanctioned" | "unavailable" = "clear",
): Promise<Submission> {
  const verified = await verifyIntent(signedIntent, world.registration);
  if (!verified.ok) return { stage: "intent", code: verified.code };
  if (!(await world.registry.claim(verified.value.intent.tenantId, verified.value.intent.intentId))) {
    return { stage: "replay" };
  }
  const input = decisionInput(intentDecisionFields(verified.value), {
    now: world.clock.now,
    submittedAt: world.clock.now,
    screening,
    approval: null,
  });
  return { stage: "decided", decision: world.engine.decide(input, acmePolicy()), input };
}

/** API, later: a human approves a held intent. The engine re-decides with fresh data (D25). */
export function approveHeld(world: World, held: Extract<Submission, { stage: "decided" }>, approverId: string): Decision {
  const input = decisionInput(held.input, {
    now: world.clock.now,
    submittedAt: held.input.submittedAt,
    screening: "clear",
    approval: { approverId },
  });
  return world.engine.decide(input, acmePolicy());
}

/** API: build the Safe tx at the current nonce and record the approval (D12, D31). */
export async function prepare(world: World, decision: Decision, input: { proposal: { to: string; amount: string } }) {
  if (decision.outcome !== "approve") throw new Error(`Cannot prepare a ${decision.outcome} decision`);
  const to = input.proposal.to as Address;
  const amount = BigInt(input.proposal.amount);
  const safeTx = buildTransferTx({ token: USDC, to, amount, nonce: await readSafeNonce(world.publicClient, world.safe) });
  const hash = safeTxHash(safeTx, { chainId: CHAIN_ID, safe: world.safe });
  world.ledger.record({
    chainId: CHAIN_ID,
    safe: world.safe,
    safeTxHash: hash,
    token: USDC,
    to,
    amount,
    agentSigner: actors.agent.address,
    decisionFingerprint: decision.fingerprint ?? "",
    signBy: world.clock.now + SIGN_WINDOW_MS,
  }, world.clock.now);
  return { safeTx, safeTxHash: hash };
}

/** The agent's side again: sign the exact Safe tx hash (D47: it may also decline). */
export async function agentSignsSafeTx(safeTx: SafeTx, hash: Hex, safe: Address, signer: PrivateKeyAccount = actors.agent) {
  return {
    chainId: CHAIN_ID,
    safe,
    safeTx: {
      to: safeTx.to,
      value: safeTx.value.toString(),
      data: safeTx.data,
      operation: safeTx.operation,
      safeTxGas: safeTx.safeTxGas.toString(),
      baseGas: safeTx.baseGas.toString(),
      gasPrice: safeTx.gasPrice.toString(),
      gasToken: safeTx.gasToken,
      refundReceiver: safeTx.refundReceiver,
      nonce: safeTx.nonce.toString(),
    },
    agentSignature: await signer.sign({ hash }),
  };
}

/** Signer co-signs last; the result is broadcast immediately from the gas wallet (D29). */
export async function coSignAndBroadcast(world: World, request: unknown) {
  const result = await world.signer.coSign(request);
  if (!result.ok) return result;
  const receipt = await executeSafeTransaction({
    publicClient: world.publicClient,
    walletClient: world.gasWallet,
    safe: world.safe,
    safeTx: result.safeTx,
    signatures: result.signatures,
    expectedSafeTxHash: result.safeTxHash,
  });
  return { ...result, receipt };
}
