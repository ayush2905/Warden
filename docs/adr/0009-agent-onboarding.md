# ADR 0009: Onboarding with proof of both keys (details D2, D17, D43)

**Status:** Accepted, 2026-12-31

## Context
A Safe is only as safe as its owners. If the backup address is mistyped, the client has no
recovery. If it is an attacker's, the attacker needs just one more key. And sending a
deployment twice, after a lost response, must not leave two Safes with funds sent to the wrong one.

## Decision
1. **An admin proposes** the agent id, agent address and backup address, with a passkey check
   bound to those values. Everyone in the tenant is told. The three keys must differ, both
   addresses must be ordinary wallets (EIP-7702 delegation is fine), and neither may be sanctioned.
2. **The Safe's address is fixed at once.** It is a CREATE2 address, so it commits to the
   owners, the threshold and a random salt.
3. **Both keys sign** an EIP-712 message with the tenant, agent, all three keys, the chain, the
   Safe's address, an expiry (72 h), their role and a random onboarding id. A signature is
   useless for any other setup, tenant, chain or role. The agent signs over its API; the backup
   owner uses a browser wallet or pastes a signature. The agent API can't submit a backup proof.
4. **Our gas wallet deploys** after both proofs. Each attempt first looks at the address, so a
   retry finds an earlier success. A second Safe can't exist: there is one address.
5. **Verify, then activate.** We read the Safe back: exactly these three owners, threshold 2,
   no modules, no transaction yet. Otherwise the setup fails for good.
6. **It still can't pay.** The first policy waits 24 hours or needs a second admin (D21).

Network errors are retried with backoff, up to hourly. Setups can be cancelled until active.
We pay for deployments, so a tenant gets at most 20 setups a day.

## Consequences
- `agent:register` left the operator CLI: no agent is added without proof of both keys.
- Contract wallets (another Safe, passkey accounts) can't be an agent or backup key yet. They
  need ERC-1271 checks and can change their own owners later.
- A proof shows that the key signed once. It can't show the backup key is stored safely.
- Replacing a lost agent or backup key means onboarding a new agent. Key rotation comes later.
