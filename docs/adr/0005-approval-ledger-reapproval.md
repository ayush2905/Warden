# ADR 0005: Re-approving the same Safe transaction after a lapse

**Status:** Accepted, 2026-11-24

## Context
A Safe transaction hash depends on (token, recipient, amount, nonce, Safe, chain). Approvals
are keyed by that hash. If an approval lapses because the agent didn't sign in time (D47),
the nonce stays unused. The agent may then ask for the same payment again. That produces
the same hash, and a ledger that refused all duplicates would block this payment forever.
Integration tests surfaced this.

## Decision
`ApprovalLedger.record(approval, now)`:
- refuses if an approval for the same hash is still **active** (`now ≤ signBy`): one
  in-flight approval per transaction;
- refuses if an approval for the same hash was **used** (the signer consumed it): a
  transaction is never signed twice;
- otherwise **replaces a lapsed, unused approval**.

## Consequences
- The Postgres ledger in L2 must enforce the same rule atomically (one row per hash, with
  conditional replace).
- **Resolved in L2:** if the signer consumes an approval and the broadcast then fails, see
  docs/adr/0006.
