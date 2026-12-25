import type { Address, Hex } from "viem";

/**
 * An "approve" record (D12): written by the API after the engine approved a payment
 * and the Safe transaction was built. The signer signs nothing without one.
 */
export interface ApprovalRecord {
  readonly chainId: number;
  readonly safe: Address;
  readonly safeTxHash: Hex;
  /** What the engine approved. The signer re-checks the transaction against these. */
  readonly token: Address;
  readonly to: Address;
  readonly amount: bigint;
  /** The agent key whose signature must accompany the request. */
  readonly agentSigner: Address;
  /** Links back to the engine decision for the evidence trail. */
  readonly decisionFingerprint: string;
  /** The agent must sign before this time (D31: ~5 minutes), in Unix ms. */
  readonly signBy: number;
}

export interface ApprovalKey {
  readonly chainId: number;
  readonly safe: Address;
  readonly safeTxHash: Hex;
}

export interface ApprovalLedger {
  get(key: ApprovalKey): Promise<ApprovalRecord | null>;
  /**
   * Atomically marks the approval as used. Returns false if it was already used,
   * so each approval produces at most one signature.
   */
  consume(key: ApprovalKey): Promise<boolean>;
}

export function approvalKey(key: ApprovalKey): string {
  return `${String(key.chainId)}:${key.safe.toLowerCase()}:${key.safeTxHash.toLowerCase()}`;
}

/** In-memory ledger for L1 tests. Postgres in L2. */
export class InMemoryApprovalLedger implements ApprovalLedger {
  private readonly records = new Map<string, ApprovalRecord>();
  private readonly consumed = new Set<string>();

  /**
   * Records an approval. The same Safe transaction (same nonce, recipient and amount)
   * can be approved again only if the earlier approval lapsed unused: e.g. the agent
   * didn't sign in time (D47) and then asked for the same payment again.
   */
  record(approval: ApprovalRecord, now: number): void {
    const key = approvalKey(approval);
    const existing = this.records.get(key);
    if (existing !== undefined && (this.consumed.has(key) || now <= existing.signBy)) {
      throw new Error("An active or used approval already exists for this Safe transaction.");
    }
    this.records.set(key, approval);
  }

  get(key: ApprovalKey): Promise<ApprovalRecord | null> {
    return Promise.resolve(this.records.get(approvalKey(key)) ?? null);
  }

  consume(key: ApprovalKey): Promise<boolean> {
    const id = approvalKey(key);
    if (!this.records.has(id) || this.consumed.has(id)) return Promise.resolve(false);
    this.consumed.add(id);
    return Promise.resolve(true);
  }

  isConsumed(key: ApprovalKey): boolean {
    return this.consumed.has(approvalKey(key));
  }
}
