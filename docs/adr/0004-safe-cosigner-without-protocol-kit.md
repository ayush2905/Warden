# ADR 0004: Safe co-signing on viem, without Safe's Protocol Kit

**Status:** Accepted, 2026-11-24

## Context
D13 listed Safe's Protocol Kit. The signer is the component an attacker most wants to
trick, so D35 requires it to have minimal dependencies. We need only four Safe operations:
compute the EIP-712 transaction hash, pack owner signatures, encode `execTransaction`, and
deploy a Safe through the proxy factory.

## Decision
- Implement these on `viem` alone (`packages/evm`), with contract addresses from Safe's
  official `@safe-global/safe-deployments` registry, a data-only package.
- Prove correctness against the real contract: an integration test asserts our hash equals
  `Safe.getTransactionHash()` on a Base Sepolia fork, and real transfers execute.
- Accept exactly one transaction shape (D5): a CALL to an allowlisted token's `transfer`,
  with zero value, zero gas-refund parameters and canonical calldata.
- The signer verifies the agent's signature and signs **last**. Its output goes straight to the
  broadcaster in the same process (D29). When the signer moves to its own service (before
  mainnet), broadcasting moves with it, so a signed transaction never leaves the signer
  except inside the broadcast.

## Consequences
- The signer's dependency tree is `viem`, `zod` and our `evm` package.
- We own the correctness of the Safe hashing code. The on-chain parity test is the guard.
- Supporting a new Safe version means re-running the parity test against it.
