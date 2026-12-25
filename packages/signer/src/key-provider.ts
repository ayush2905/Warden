import { privateKeyToAccount } from "viem/accounts";
import type { Address, Hex } from "viem";

/**
 * Where the engine's signing key lives. Signs raw 32-byte digests only.
 * L1: a local key from a secret (testnet only, D26). Before real money: AWS KMS (D13).
 */
export interface KeyProvider {
  readonly address: Address;
  /** Returns a 65-byte ECDSA signature (r, s, v with v = 27 or 28) over the digest. */
  signDigest(digest: Hex): Promise<Hex>;
}

/** A key held in process memory. For tests and testnet only. */
export function localKeyProvider(privateKey: Hex): KeyProvider {
  const account = privateKeyToAccount(privateKey);
  return {
    address: account.address,
    signDigest: (digest) => account.sign({ hash: digest }),
  };
}
