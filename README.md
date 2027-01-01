# Agent Compliance Co-Signer

A compliance layer for AI agents that move stablecoins on behalf of institutions.
An agent asks to pay; the engine approves, holds for a human, or rejects, and our key
co-signs the Safe transaction only after approval. Without our signature, funds can't move.

See [PLAN.md](PLAN.md) for the full requirements (decisions D1–D65) and build layers.

## Status

| Layer | Scope | State |
|---|---|---|
| **L0** | Pure decision engine | **Done**: 180 tests, 100% coverage |
| **L1** | Signed intents, Safe transactions, isolated co-signer, broadcaster | **Done**: unit tests (100% coverage) + 23 on-chain tests on a Base Sepolia fork |
| **L2** | HTTP API, Postgres, tenants, hash-chained audit log, broadcast recovery | **Done**: 91 tests on real Postgres (100% coverage) + 10 end-to-end tests over HTTP on Postgres and the fork |
| **L3** | Dashboard, approvals with passkeys, policy time delay, email | **Done**: 185 API tests (100% coverage) + 41 end-to-end tests on a Base Sepolia fork, 7 in a real browser with passkeys. Run live on Base Sepolia on 2026-12-07: [auto-approved](https://sepolia.basescan.org/tx/0x94d0bd8ccf7aa75194b48ceabc38ff4302fe7696dd36370e134ce2489ae80f24) and [passkey-approved](https://sepolia.basescan.org/tx/0x59cdfe1d9aca8c822fdb6ad06eb0cccfa3746e5194afb0059c11993bbeb57556) payments |
| **L4** | OFAC screening, agent onboarding with key proofs, Safe deployment | **Done**: 235 API tests and 82 evm tests (100% coverage) + 47 end-to-end tests, 6 of them onboarding in a real browser. Run live on Base Sepolia on 2026-12-31: [Safe deployed](https://sepolia.basescan.org/tx/0x0fa425cc72d2affde4d326d8833e8340e64ea988794a68e3246507f40754aa99) |
| L5–L7 | Evidence pack, demo agent, shadow mode | Planned |

## Prerequisites

- **Node.js 24 or newer**: check with `node --version`.
- **pnpm via corepack**: one-time setup, ships with Node:

```bash
corepack enable pnpm
```

This is required: the root scripts (`verify`, `test`, `build`...) call `pnpm` internally, so `pnpm` must be on your PATH.
If `corepack enable` fails with a permissions error, either run it with `sudo`, or install the pinned version globally with `npm install -g pnpm@10.34.9`.

- **Internet access** for the on-chain tests: they fork Base Sepolia from its public RPC.
  Foundry's `anvil` is installed automatically as a project dependency. You don't need to install Foundry.
- **Chromium for the browser tests** (one-time, ~100 MB, into Playwright's cache; no system install):

```bash
pnpm --filter @agent-compliance/integration exec playwright-core install chromium-headless-shell
```

- **No Docker or Postgres install needed.** Tests and demos start a real Postgres 18 from npm
  (`embedded-postgres`) on localhost and delete it afterwards.

## Setup

```bash
pnpm install
```

## Commands

Run from the repository root.

| Command | What it does | Network |
|---|---|---|
| `pnpm test:unit` | Unit, property and red-team tests for core, evm and signer | No |
| `pnpm test:api` | L2 API tests on a real Postgres, with a fake chain | No |
| `pnpm test:integration` | End-to-end tests on a local Base Sepolia fork: L1, L2 over HTTP + Postgres, and L3 and L4 in headless Chromium with passkeys | Yes |
| `pnpm test` | Both of the above | Yes |
| `pnpm test:redteam` | Only the attack catalogs, in every package | Yes |
| `pnpm test:coverage` | Unit and API tests; fails below 100% coverage | No |
| `pnpm typecheck` / `pnpm lint` | Strict TypeScript / ESLint, including determinism rules for the core | No |
| `pnpm build` | Compile core, evm, signer and api to `dist/` | No |
| `pnpm demo` | L0: the engine's decisions for 8 payment scenarios | No |
| `pnpm demo:chain` | L1: the same story on a Base Sepolia fork, with real Safe transactions | Yes |
| `pnpm demo:api` | L2: the story again, but the agent talks HTTP to the API, backed by Postgres | Yes |
| `pnpm demo:dashboard` | L3: the dashboard on a fork, for you to use with your own passkey | Yes |
| `pnpm demo:testnet` | L3 on the real Base Sepolia testnet, with your own funded gas wallet | Yes |
| `pnpm demo:onboarding` | L4 on Base Sepolia: the real OFAC list, key proofs and a Safe deployment. Costs a little gas, moves no USDC | Yes |
| `pnpm live` + `pnpm agent …` | **Hands-on on Base Sepolia:** you make the agent pay, approve in your browser and watch every step. See [docs/live-testing.md](docs/live-testing.md) | Yes |
| `pnpm verify` | Everything, in order. **Run before every commit.** (~2 min) | Yes |

If the public RPC is slow or rate-limits you, point the fork at your own provider:

```bash
FORK_RPC_URL=https://your-base-sepolia-rpc pnpm test:integration
```

Each run prints the block it forks from. To repeat a run at exactly that block, pass it back
(the public RPC keeps a block's state for a few weeks only; an archive provider keeps all of it):

```bash
FORK_BLOCK=78900000 pnpm test:integration
```

## The L2 API

The agent authenticates with an API key (`Authorization: Bearer ak_…`), which identifies the tenant only (D32).
What it may pay is decided from its **signed intent**, never from the key.

| Endpoint | What it does |
|---|---|
| `POST /v1/intents` | Submit a signed intent. Returns the decision. If approved, also returns the Safe tx to sign (valid 5 min). |
| `GET /v1/intents/:id` | Current state. Also checks the chain if a broadcast is in flight. |
| `POST /v1/intents/:id/signature` | `{ agentSignature }` over the Safe tx hash. We re-check, co-sign last, broadcast, confirm. |
| `POST /v1/intents/:id/cancel` | Withdraw before we co-sign (D47). Frees the rolling cap. |
| `POST /v1/intents/:id/prepare` | Fresh decision and Safe tx for a `lapsed` or `superseded` intent. |
| `POST /v1/intents/:id/broadcast` | Re-send an unconfirmed transaction, for 15 min after co-signing. |
| `GET /v1/onboardings/:id` | An agent setup: its state, and the message the agent key must sign. |
| `POST /v1/onboardings/:id/proof` | `{ signature }` by the agent key. The backup key signs in the dashboard. |
| `GET /healthz` | Liveness. |

Intent states: `held` → (human approves) → `awaiting_signature` → `broadcasting` → `executed`.
Side exits: `rejected`, `lapsed` (not signed in time), `cancelled`, `superseded` (another tx used the Safe nonce).

**Before signing, a careful agent rebuilds the Safe tx from the response, recomputes its hash and checks
it's exactly the transfer it asked for.** `packages/integration/test/support/api.ts` (`agentChecksAndSigns`) shows how.

Operator actions are not on the agent API. They run from a CLI
(`pnpm --filter @agent-compliance/api cli <command>`, after `pnpm build`):
`migrate`, `tenant:create`, `tenant:security-contact`, `member:first-admin`, `apikey:create`, `sanctions:refresh`, `sanctions:status`, `audit:verify`.
`member:first-admin` prints a single-use invitation link (72h) for the tenant's first admin. Everything after that
(agents, policies, approvals, more members) happens in the dashboard.
`sanctions:refresh` downloads the OFAC list now; add `--accept-smaller` to accept a list that lost over 20% of its addresses.

To run the server against your own Postgres and RPC (testnet only), set these variables, then run `pnpm build` and `pnpm --filter @agent-compliance/api start`:

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | Postgres connection string |
| `RPC_URL` | Base Sepolia RPC |
| `ENGINE_PRIVATE_KEY` | Our co-signer key. **Testnet only.** KMS before real money (D13). |
| `GAS_WALLET_PRIVATE_KEY` | Pays gas; must differ from the engine key |
| `MAX_FEE_PER_GAS_GWEI` | Fee ceiling, default `5`. Above it we refuse to sign. |
| `SANCTIONED_ADDRESSES` | Optional, comma-separated: addresses you block in addition to the OFAC list |
| `PORT` | Default `8787`. Listens on 127.0.0.1 only. |
| `DASHBOARD_ORIGIN` | Where people open the dashboard, default `http://localhost:<PORT>`. Passkeys are bound to its host name. `https` required except on localhost. |
| `RESEND_API_KEY`, `EMAIL_FROM` | Send email through Resend. Set both or neither; without them emails print to the console. |

The server also runs the sweeper every 5 s: it expires unanswered holds, activates policy changes when their 24h delay ends,
delivers email, deploys Safes for agents whose keys are proven, and refreshes the OFAC list every 6 h.
On a new installation payments are held until the first list has been downloaded, a few seconds after the start.

## The L3 dashboard

At `/dashboard`. Pages: approval queue, transactions (with the audit trail for each), agents, policies, members,
notifications, and the audit log (verified on every visit).

- **Sign-in with passkeys only** (Touch ID, Windows Hello, a phone, a security key). Members join from an invitation.
- **Every sensitive action asks for the passkey again**, bound to that exact action: approving a payment,
  adding an agent, proposing or activating a policy change, inviting or removing a member. The signed proof goes into the audit log.
- **Roles**: admin (agents, policies, members), approver (approve or reject holds), viewer (read only). Enforced on the server.
- **Policy changes**: tightening applies at once. Loosening waits 24h, everyone is emailed, and any admin or approver can
  cancel it. A second admin (not the proposer, and a member for at least 24h) can activate it early.
- **Email** for held payments, invitations and policy changes, also listed in the dashboard.

## Adding an agent (L4)

1. An admin opens **Agents** and enters an id, the agent key's address and the client's backup address, confirmed with a passkey.
2. Both keys sign a message naming exactly this setup, within 72 hours. The agent uses the API. The backup owner clicks
   **Sign with browser wallet**, or signs the shown message elsewhere, for example with Foundry, and pastes the signature:

```bash
cast wallet sign --ledger --data --from-file message.json
```

3. Our gas wallet deploys a 2-of-3 Safe (agent, us, backup) at the address both keys signed. We read it back before the agent
   becomes active. **Send funds only after it shows in the agents table.**
4. An admin sets the first policy. It waits 24 hours, or a second admin activates it.

Only ordinary wallets can be owners for now, not contract wallets. See docs/adr/0009.

## Sanctions screening (L4)

Every payee, and both keys of a new agent, are checked against our copy of the
[OFAC SDN list](https://sanctionslist.ofac.treas.gov). A match rejects, even for a whitelisted address. If the copy is
over 24 hours old, payments are held. Each decision records the exact list it used. It finds addresses OFAC lists, not
addresses linked to them, and covers no other country's list. See docs/adr/0008.

## Try the dashboard yourself

```bash
pnpm demo:dashboard
```

It starts everything on a fork, makes a few payments (one held for you), and prints a one-time link.
Open it **using `localhost`**, create a passkey, and approve the held payment: the simulated agent signs and the
payment executes on the fork. The printout has `curl` commands to make the agent pay more and to skip the 24h waits.
Emails, including invitations for colleagues, print in the terminal. Ctrl+C stops everything.

The passkey is registered for `localhost`. Delete it afterwards in your password manager or OS settings
(macOS: System Settings → Passwords).

## Run it on the real Base Sepolia testnet

You need a wallet with a little Base Sepolia ETH for gas (0.0005 ETH is plenty) and, later, 2 USDC from
[Circle's faucet](https://faucet.circle.com). Use a **testnet-only** wallet.

```bash
TESTNET_GAS_PRIVATE_KEY=0x… pnpm demo:testnet
```

1. It makes testnet-only keys for the Safe's three owners and two payees, saves them in
   `packages/integration/.testnet/state.json` (mode 0600, git-ignored), and deploys a 2-of-3 Safe with your gas wallet.
   Your gas key is read from the environment and never written anywhere.
2. It prints the Safe address and waits up to 15 minutes for USDC. Send it 2 USDC or more from the faucet
   (choose Base Sepolia). If you're slower, rerun the command; it reuses the same Safe.
3. It runs the flow against the testnet: an auto-approved 0.50 USDC payment, a 1.50 USDC payment held and approved in
   a headless browser with a passkey, and a rejected payment to an unknown address. It prints Basescan links and
   verifies the audit chain.

Optional: `TESTNET_RPC_URL` (your own provider), `TESTNET_MAX_FEE_GWEI` (default 1),
`TESTNET_USDC_WAIT_MIN` (default 15). The state file holds the Safe's owner keys: keep it to reuse the Safe or
recover its USDC with the agent and backup keys.

To try onboarding on the testnet (about a minute, gas only, no USDC):

```bash
TESTNET_GAS_PRIVATE_KEY=0x… pnpm demo:onboarding
```

It saves the new Safe's testnet-only owner keys in `packages/integration/.testnet/`.

## See L2 working yourself

```bash
KEEP_RUNNING=1 pnpm demo:api
```

It runs the whole story over HTTP and prints every request, response, transaction hash and audit-log entry.
Then it verifies the audit chain and re-runs every decision. With `KEEP_RUNNING=1` it stays up and prints
`curl` commands (with the demo's API key) for reading intents. The chain is inspectable as in the section below;
set `ANVIL_URL` to use your own Anvil. Ctrl+C stops everything and discards all state.

## Verify it yourself

`pnpm demo:chain` starts its own Anvil and stops it at the end, so its transaction hashes
can't be looked up afterwards. To inspect everything, run Anvil yourself and point the
demo at it. Everything happens on a **local copy** of Base Sepolia, not the public
network, so these transactions won't appear on Basescan.

**Terminal 1:** start a local Base Sepolia fork and leave it running:

```bash
cd packages/integration && ./node_modules/.bin/anvil --fork-url https://sepolia.base.org --port 8545
```

**Terminal 2:** run the demo against it, from the repository root:

```bash
ANVIL_URL=http://127.0.0.1:8545 pnpm demo:chain
```

The demo prints full transaction hashes and addresses. Each run deploys a new Safe, so
yours will differ. Then ask the chain directly, bypassing our code entirely:

```bash
curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getTransactionReceipt","params":["<TX_HASH>"]}' http://127.0.0.1:8545
```

Look for `"status":"0x1"` (success). The log whose `address` is the USDC contract
(`0x036cbd…`) is the token Transfer: `topics[1]` is the sender (the Safe), `topics[2]` the
recipient, and `data` the amount in base units.

USDC balance of any address (`70a08231` is `balanceOf`; paste the address after the zeros, without `0x`):

```bash
curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"0x036CbD53842c5426634e7929541eC2318f3dCF7e","data":"0x70a08231000000000000000000000000<ADDRESS_WITHOUT_0x>"},"latest"]}' http://127.0.0.1:8545
```

Convert the hex result to USDC:

```bash
python3 -c "print(int('<RESULT_HEX>', 16) / 1e6)"
```

Safe threshold (`e75235b8` is `getThreshold`); expect `2`:

```bash
curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{"to":"<SAFE_ADDRESS>","data":"0xe75235b8"},"latest"]}' http://127.0.0.1:8545
```

Stop Anvil with Ctrl+C when you're done. Its state is discarded.

## Layout

```
agent-compliance/
├── PLAN.md                 requirements and decisions
├── docs/adr/               architecture decision records
└── packages/
    ├── core/               L0: pure decision engine (no I/O)
    ├── evm/                L1: USDC addresses, signed intents, Safe tx build/hash/inspect,
    │                           Safe deployment, broadcaster
    ├── signer/             L1: isolated co-signer (+ in-memory ledger for L1 tests)
    ├── api/                L2: HTTP API, Postgres (intents, approval ledger, audit chain),
    │                           tenants and API keys, operator CLI, broadcast recovery
    │                       L3: src/console/ (dashboard pages, passkeys, policy changes),
    │                           notifications.ts (email outbox), jobs.ts (sweeper)
    │                       L4: sanctions-list.ts (OFAC), src/console/onboarding.ts
    └── integration/        End-to-end tests and demos on an Anvil fork of Base Sepolia
        ├── test/support/   the L1 flow, and the L2 harness (Postgres + API over HTTP)
        └── demo/           pnpm demo:chain, demo:api, demo:dashboard, demo:testnet, demo:onboarding
```

## How a payment flows (D31)

```
1. Agent signs an INTENT (EIP-712, bound to its Safe + chain): "pay 4,200 USDC to Northwind"
2. API verifies the signature, enforces single-use intent ids, asks the core engine
      approve ─► 3     hold ─► human approves later ─► engine re-decides ─► 3     reject ─► stop
3. API builds the Safe tx at the next nonce and records an APPROVAL (valid ~5 min)
4. Agent signs the Safe tx hash, or declines (D47)
5. Signer re-checks everything and signs LAST
6. Broadcaster submits immediately from the gas wallet and confirms ExecutionSuccess
```

Each agent has a **2-of-3 Safe**: agent key + our engine key (normal path), and the
client's backup key (recovery if we're down). We never hold the agent or backup key.

### What the signer checks before signing (D12)

1. The transaction is exactly a token `transfer` of an allowed asset. Refused: delegatecall,
   calls to the Safe itself (owner, threshold, module and guard changes), MultiSend, `approve`,
   `transferFrom`, native ETH, gas refunds, and extra or non-canonical calldata bytes.
2. It recomputes the Safe transaction hash itself. It never trusts a hash from the request.
3. An approval exists for exactly that hash, chain and Safe, inside its signing window and unused.
4. The decoded transfer matches what the engine approved.
5. The agent's signature over that hash is plain ECDSA from the registered agent key.
6. Only one signature is accepted in the request: a fully signed transaction is refused (D33).

## Testing approach

- **Unit tests** pin every boundary. **Property tests** (fast-check) check safety laws over
  thousands of generated scenarios against an independent oracle.
- **Red-team suites** in every package: 58 decision attacks, 22 transaction-shape attacks,
  29 co-signer attacks, 10 on-chain attacks and 48 API, dashboard and onboarding attacks (167 total). Each must fail. Run them with `pnpm test:redteam`.
  The API suite includes cross-tenant access, forged and replayed intents, races (10 concurrent
  submissions against the rolling cap, 10 concurrent signatures, cancel racing a signature) and tampering.
  The dashboard suite covers cross-tenant access, cross-tenant and replayed passkey challenges, tampered signatures,
  a stolen session cookie trying to approve, session fixation, guessed invitations, and attempts to skip the 24h delay
  with a fresh or self-appointed second admin. The onboarding suite covers forged, swapped, replayed and cross-tenant key
  proofs, and deployed Safes that differ from what was signed. Cross-site form posts, roles and member removal are tested in `test/console/`.
- **Browser tests** (`integration/test/dashboard.e2e.test.ts`, `onboarding.e2e.test.ts`) drive headless Chromium with a virtual passkey
  authenticator through real WebAuthn ceremonies, against the API on the fork. They caught a bug the in-process tests
  couldn't: with `Referrer-Policy: no-referrer`, Chromium sends `Origin: null` on form posts (D59).
- **On-chain tests** run on an Anvil fork of Base Sepolia, at a recent block (rounded down
  to 100,000, so nearby runs share it). Public RPCs prune old state, so a fixed block stops working after a few weeks.
  They use **real Circle USDC and real Safe v1.4.1 contracts**. They prove, among other things:
  - our Safe tx hash equals the Safe contract's own `getTransactionHash()`;
  - **a hacked agent with only its own key cannot move funds** (scenario 6);
  - executed signatures can't be replayed, and don't work on another Safe with the same owners;
  - the client's backup key plus the agent can recover funds without us.
- **Coverage gate**: 100% for core, evm, signer and api. Code that talks to a node or starts a process
  (`evm/src/chain.ts`, `api/src/ports.ts`, `bootstrap.ts`, `server.ts`, `cli.ts`) is covered by the integration
  suite and the demo instead.
- **L2 tests use a real Postgres**, so row locks, constraints and the append-only trigger are tested for real.
  API tests use a fake chain for speed; the same flows run on the real fork in `integration/test/api-flow.test.ts`,
  including a dropped send, a lost response, a lost receipt and a tx superseded by the client's own recovery.
  The API there talks through a proxy that caps `eth_getLogs` ranges, as public RPCs do.

## Security notes

- **Real addresses come only from official sources.** USDC from Circle's documentation, Safe
  contracts from Safe's `@safe-global/safe-deployments` registry. Both are verified on the
  fork in `test/fork.test.ts`.
- **Test keys are deterministic and test-only.** They're derived from labels and never hold
  real funds; on-chain tests run against a local fork.
- **Supply chain.** Exact version pins, a 14-day minimum package age, and install scripts stay
  blocked. Anvil's postinstall (a fallback downloader) was reviewed and is not needed. See
  `pnpm-workspace.yaml`.
- **Signer isolation.** The signer package depends only on `viem`, `zod` and our own `evm`
  package, and never receives a key or a hash it hasn't derived itself.
- **API keys** are 256-bit random and stored only as SHA-256 hashes. All queries are scoped to the key's tenant.
- **Audit log** is append-only, enforced by a Postgres trigger, and hash-chained per tenant. Verification
  re-runs every decision. A superuser can still disable the trigger, but any edit then breaks the chain or the replay.
- **Errors** never return internals. Stored broadcast errors keep the error class only, since RPC errors can contain provider keys.
- **Dashboard**: passkeys only; `__Host-` session cookie (HttpOnly, Secure, SameSite=Strict), stored as a SHA-256;
  30 min idle and 12h absolute timeout. Every non-GET request must come from the dashboard's own origin. Strict CSP
  (no inline script or style), no framing, `Cache-Control: no-store`, 64 KiB body limit. Invitation links never appear
  in logs or the dashboard, and are cleared from the email outbox once sent. See docs/adr/0007.
- **Not yet production-grade:** the engine key is a local key and runs in the API process (KMS and a
  separate signer process come before real money, D13). The gas wallet's send queue is per process (one API instance
  only). The sign-in endpoints have no rate limit yet. Agents learn about approved holds by polling (webhook in L6).

## Troubleshooting

- `pnpm: command not found`: run `corepack enable pnpm` (see Prerequisites).
- `ERR_PNPM_OUTDATED_LOCKFILE`: a `package.json` changed without updating the lockfile. Run `pnpm install` once.
- `pruned history unavailable`: `FORK_BLOCK` is too old for the RPC. Unset it, or use an archive provider.
- Integration tests time out: the public RPC is slow. Retry, or set `FORK_RPC_URL` to your own provider.
- Postgres fails to start in tests: another process may hold the port, or the temp dir isn't writable.
  To use your own server instead, set `TEST_DATABASE_URL=postgres://user:pass@host:5432/any` (the user needs CREATEDB).
- Browser tests fail with "Executable doesn't exist": install Chromium (see Prerequisites).
- The passkey prompt fails on the dashboard: open it at `localhost`, not `127.0.0.1`. Passkeys need a host name.
- A property test fails: the output prints a `seed` and `path`. Pass `{ seed, path }` to `fc.assert` to replay it.
