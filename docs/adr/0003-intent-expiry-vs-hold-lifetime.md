# ADR 0003: Intent expiry is checked at submission; hold lifetime at decision time

**Status:** Accepted, 2026-11-23

## Context
Two plan decisions conflicted:
- D32: agent intents carry a short expiry (minutes) so a stolen intent is soon useless.
- D22 + D25: a held transaction may wait up to 24h for a human, and approval re-runs
  the full decision.

If intent expiry were checked against decision time, every held transaction would fail
as "expired" when approved.

## Decision
The input carries `submittedAt` in addition to `now`:
- **Intent validity** is judged at submission: `submittedAt < intentExpiresAt`, and the
  validity window (`intentExpiresAt - submittedAt`) must not exceed the engine's
  `maxIntentTtlMs` (15 min in the demo config).
- **Hold lifetime** is judged at decision time: `now - submittedAt ≤ policy.holdTtlMs`
  (24h by default, max 7 days, configurable per policy as D22 requires). After that the
  decision is `HOLD_EXPIRED`.
- `submittedAt > now` is rejected.
- A human approval must be dated within `[submittedAt, now]`.

## Consequences
- A held intent stays approvable for the hold lifetime, never longer.
- Approval re-evaluation (D25) still uses fresh screening and fresh 24h totals. A stale
  screening result at approval time holds again (`SCREENING_STALE`) until the API re-screens.
- The API (L2) must record `submittedAt` when it first receives the intent and keep it unchanged.
