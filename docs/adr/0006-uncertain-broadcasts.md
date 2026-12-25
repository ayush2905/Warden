# ADR 0006: Uncertain broadcasts (resolves O24)

**Status:** Accepted, 2026-12-05

## Context
After the signer co-signs, the API sends the Safe transaction from the gas wallet. The
send can fail in ways that leave us unsure of the result:
- the RPC call fails before the transaction leaves us;
- the transaction is sent, but we never see the receipt (timeout, RPC outage);
- the transaction reverts (e.g. the Safe's USDC balance dropped meanwhile).

The signer has already consumed the approval (D12, D48), so the same Safe transaction can't
be signed again. D29 said no signed transaction sits in our system, but to retry we need
the signatures.

Two facts make this tractable:
1. A Safe transaction can execute at most once: it is bound to one Safe nonce.
2. Once the Safe's nonce moves past it, it can never execute.

## Decision
1. **Write ahead.** After co-signing, store the agent's signature and the packed
   signatures, mark the intent `broadcasting`, then send. D29 is amended: a fully signed
   transaction exists only between co-signing and confirmation.
2. **Re-sending is safe.** Re-sending the same Safe transaction can't pay twice (fact 1).
   The agent may call `POST /v1/intents/:id/broadcast` for 15 minutes after co-signing.
   After that we stop re-sending, so an old approval can't execute much later than decided.
3. **Reconcile against the chain**, on every read of a `broadcasting` intent and before
   every re-send. Read the Safe nonce **first**, then search the Safe's `ExecutionSuccess`
   logs for our hash:
   - found → `executed`;
   - not found and the nonce has moved past ours → `superseded`. It can never execute
     (fact 2), so the agent may prepare it again: a fresh decision at the next nonce;
   - otherwise it is still pending.
   The order matters. If we read the logs first, the tx could execute in between and we'd
   wrongly mark it superseded.
4. **Never prepare a second copy** while a signed one might still execute. `prepare` is
   allowed only for `lapsed` (never co-signed) and `superseded` intents. A pending
   `broadcasting` intent ends when the Safe's nonce moves: either it executes, or any
   other transaction at that nonce supersedes it. The client can force that with the agent
   and backup keys, without us.
5. **Only the error class is stored**, never error text: RPC errors can contain provider
   URLs and API keys.

## Consequences
- A pending broadcast still counts toward the rolling 24h cap: it might still execute.
- If the database write after co-signing fails, those signatures are lost. The payment
  can't execute (only we held our signature), but the exact same Safe transaction can't be
  approved again either (D48). A different payment at that nonce works normally. This is
  rare and safe, so we accept it.
- Covered by tests: unit tests with a fake chain (`packages/api/test/payment-flow.test.ts`),
  and on a real fork (`packages/integration/test/api-flow.test.ts`). The fork tests cover a
  dropped send, a lost receipt, and supersession by the client's own recovery transaction.
