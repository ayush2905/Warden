# Agent Compliance Co-Signer: v1 Plan

Custody-agnostic compliance layer for high-value AI-agent crypto transactions.
Status: requirements grilling complete (2026-11-23). L0–L4 built (see Build layers). Next: L5.

## Positioning

- **Customer:** regulated stablecoin payment companies and PSPs using agents for payouts, treasury and settlement.
- **Buyer:** Head of Compliance / MLRO. **Integrator:** engineering.
- **Not our product:** wallet guardrails (Coinbase, Fireblocks, Turnkey give these away). Caps and whitelists are table stakes.
- **Our specialty:** compliance across custodians: agent-aware pre-sign decisions, Travel Rule originator resolution, regulator-ready evidence.
- **Builder:** solo, TypeScript. Only general domain concepts from past work; no employer IP.

## Decisions

### Scope
| # | Decision |
|---|---|
| D15 | v1 = testnet demo for design-partner calls + read-only shadow mode on mainnet data. Mainnet pilot is v1.1 with one partner and small caps. |
| D30 | Two modes share one core. **Mode 1 "signer":** our Safe, we hold one key. **Mode 2 "judge":** a custodian (e.g. Fireblocks) asks us approve/reject; we hold no key. Mode 1 ships first. Mode 2 comes with a design partner. MPC custodians plug in as Mode 2. |
| D6 | Chains: Base Sepolia for testing; Ethereum + Base for production. USDC addresses come from Circle's official docs only. |
| D5 | Allowlist, never blocklist. v1 allows USDC `transfer` only. |

### Wallet and signing (Mode 1)
| # | Decision |
|---|---|
| D1 | Enforcement: our engine holds one key in a Safe. The agent can't move funds without our signature. Non-custodial. |
| D2 | Safe is 2-of-3: agent + engine (normal path), client backup key (recovery). |
| D17 | One Safe per agent, deployed by our onboarding. We never generate or hold the agent key or the backup key. |
| D43 | Onboarding: admin registers agent name, agent address, backup address. The client proves control of both addresses by signing a message. Our gas wallet deploys the Safe. The client funds it; we never touch funds. **Detailed 2026-12-31:** see D63–D65 and docs/adr/0009. |
| D63 | Both future owners sign an EIP-712 key proof bound to tenant, agent, all three keys, chain, Safe address, role, expiry (72 h) and a random onboarding id. No Safe is deployed without both. Ordinary wallets only in v1 (EIP-7702 delegation allowed). See docs/adr/0009. |
| D64 | The Safe's CREATE2 address is fixed before anyone signs, and every deployment attempt first looks there, so a lost response can't create a second Safe. An agent becomes active only after owners, threshold, modules and nonce are read back from the chain. |
| D65 | Agents are added only in the dashboard: admin + passkey, everyone told, at most 20 setups per tenant per day. `agent:register` is gone from the CLI. |
| D26 | The client owns and secures the agent key. Published minimum bar: never in the LLM's context. Demo: `.env` on testnet. |
| D16 | Intent flow: agent sends `{to, amount, token, chain}`; we decide first; only on approve do we build the tx with the next nonce. Held txs never use a nonce. |
| D31 | The agent signs the Safe tx only after our decision. Approve → we build tx → agent signs → we re-check, sign last, broadcast. Held → human approves → webhook to agent → same. Agent signing window ~5 min, else the approval lapses. |
| D29 | Held txs are never signed by anyone. We sign last and broadcast immediately; no signed tx sits in our system. We run a gas-only wallet. **Amended 2026-12-05:** a fully signed tx is stored only from co-signing until it executes or is superseded, so an uncertain broadcast can be retried (D49). Gas: D53. |
| D32 | Requests are authorized by an agent-signed intent (EIP-712: action, amount, recipient, ID, expiry). The API key only identifies the tenant. Intent signatures are stored as evidence. |
| D33 | We never accept a fully signed transaction from anyone. |
| D46 | Intent IDs are single-use. A resubmitted intent ID is rejected, even within its validity window, so the same signed intent can't pay twice. (Enforced in L1/L2, where intents are stored.) |
| D47 | After approval, the agent's code checks the payment still makes sense (e.g. invoice not cancelled) before signing the Safe tx. If it declines or misses the ~5 min window, the approval lapses. This signature is the agent's fresh confirmation, so no second intent is needed (re-sign-on-approval considered and rejected 2026-11-24). |
| D12 | Signer is isolated: it signs only a tx hash that has an "approve" record. |
| D49 | Uncertain broadcasts (resolves O24): we record the co-signed tx before sending; re-sending the same Safe tx is idempotent (Safe nonce). Reconcile checks our own tx's receipt, then reads the Safe nonce, then the logs: executed → done; nonce moved on without it → superseded, and the agent may prepare again at the next nonce. We re-send for 15 min after co-signing, then stop. An intent whose signed tx might still execute is never prepared again. **Amended 2026-12-31:** the log search runs in small ranges and remembers its progress, because public RPCs cap log queries (Base Sepolia: 200 blocks, about 40 s); an incomplete search never means superseded. See docs/adr/0006. |
| D50 | Nonces: each approval is built at the Safe's current on-chain nonce (optimistic). Concurrent approvals at one nonce are safe: only one can execute; the others become superseded and are prepared again. An identical payment already approved at that nonce gets `409 SAFE_TX_IN_FLIGHT` without using up its intent ID. |
| D52 | Registering an agent checks its Safe on-chain: exactly 3 owners, including the agent key and our engine key; threshold 2; no modules (a module can move funds without signatures). |
| D55 | The agent sends only its signature. The API builds the co-sign request from the Safe tx it stored. Agents should rebuild the Safe tx, recompute its hash and check the transfer before signing (D47). The agent may cancel any time before we co-sign. |

### Decisions engine
| # | Decision |
|---|---|
| D3 | We evaluate the decoded transaction, never the agent's description of it. |
| D4 | Fail closed. Errors, timeouts and unknown input never lead to a signature. |
| D7 | Deterministic: `decide(input, policyVersion)`. The engine fetches nothing; external data is frozen into the input and stored. |
| D18 | Rules: per-tx cap (reject), rolling 24h cap (reject), approval threshold (hold), destination whitelist (reject if not listed). Pending holds count toward the 24h total. |
| D19 | Screen every destination on every tx, including whitelisted ones. Sanctioned = reject even if whitelisted. Provider down = hold. |
| D27 | Screening: bring-your-own vendor key per client. ~~Demo default: TRM free Sanctions API + cached OFAC list.~~ **Amended 2026-12-31:** the default is our own copy of the official OFAC list (D62). TRM is deferred; it plugs in as another source. |
| D62 | OFAC list: downloaded every 6 h, validated, stored by file hash, screened locally. Any listed `0x` address counts, whatever its currency label. A broken, older or much smaller list is refused. Over 24 h without a check = unavailable = hold; a match always rejects. The decision records the list version. With several sources, any match rejects and clear needs all of them. See docs/adr/0008. |
| D22 | Unanswered holds expire after 24h (configurable per policy), logged as "expired" rejects. |
| D25 | Approving a hold re-runs the full decision with fresh data. Human approval clears only the threshold rule, never a reject rule. |
| D45 | Intent expiry is checked at submission (`submittedAt`, max TTL 15 min); hold lifetime is checked at decision time (`now - submittedAt ≤ policy.holdTtlMs`). Resolves the D32 vs D22/D25 conflict found while building L0. See docs/adr/0003. |

### Governance and audit
| # | Decision |
|---|---|
| D20 | Roles: Admin, Approver, Viewer. Fixed in v1. One person may be Admin + Approver. Nobody approves a tx they initiated. |
| D8 | Policy changes only by logged-in humans with 2FA. API keys and agents can't change policies. Enforced in the backend. |
| D9 | Policies are versioned. Every decision records its policy version. |
| D21 | Loosening changes need a second admin; a single-admin tenant gets a 24h time delay instead. Tightening applies immediately. |
| D28 | Time delay: pending change, notify all members, any Admin/Approver can cancel, auto-activate at T+24h, second admin can activate early, one pending change per policy, security contact email required for single-member tenants. |
| D34 | Approvals: fresh passkey check each time, no bulk approve, every approval logged (approver, time, device). |
| D10 | Decisions, approvals and policy changes go to an append-only, hash-chained log. Later: publish the latest hash externally. |
| D51 | One audit chain per tenant. A per-tenant row lock serializes every write (chain appends, the rolling-cap check, intent state). A database trigger refuses UPDATE, DELETE and TRUNCATE on the log. Verification re-runs every stored decision through the engine and checks outcome and fingerprint. |
| D11 | Multi-tenant from day one: tenant ID on every row. |
| D36 | Auth: ~~WorkOS AuthKit (free, passkeys + TOTP) plus our own step-up re-check. Fallback: Better Auth.~~ **Amended 2026-12-05:** our own passkeys (WebAuthn via `@simplewebauthn/server`) for sign-in and for every step-up. No passwords, no TOTP, no third party holding the login. Members join only from a single-use invitation. See docs/adr/0007. |
| D44 | Notifications: email only in v1 (free tier, e.g. Resend). Every notification also appears in the dashboard. Slack later. |
| D56 | A step-up passkey check is bound to one action. The challenge is `sha256(canonical action + nonce)`; the server rebuilds the action from the submitted form and refuses a mismatch (other tenant, other member, other payment, other policy). The assertion is stored in the audit log, so anyone can re-verify it against the member's public key. |
| D57 | A new member can't activate a policy change early for 24h after joining. A hijacked invitation can't be turned straight into a second admin who waves through a loosening. |
| D58 | A tightening cancels a pending loosening on the same policy. A policy's first version counts as loosening. A pending change whose base version is no longer current is cancelled, never applied on top of a newer version. |
| D59 | Dashboard forms are protected by checking `Origin` (and `Sec-Fetch-Site`) on every non-GET request, plus SameSite=Strict `__Host-` cookies. `Referrer-Policy: same-origin`, not `no-referrer`: with `no-referrer` Chromium sends `Origin: null` on form posts, which the browser E2E caught. |
| D60 | Email goes through an outbox written in the same transaction as the event. Delivery retries with backoff (8 attempts). The body, which may hold an invitation link, is cleared once delivery ends; the dashboard shows only a safe summary. |
| D61 | Unanswered holds are rejected with `HOLD_EXPIRED` by the sweeper once `now - submitted > holdTtlMs`, so a payment never sits in the queue forever. Approvers can also reject a hold by hand. |

### Evidence (our specialty)
| # | Decision |
|---|---|
| D40 | Every tx gets an exportable evidence pack: signed intent, decision, policy version, screening result, approver, tx hash, hash-chain proof, plus a Travel Rule originator record (agent → deployer → legal principal → VASP, IVMS101-shaped). v1 generates it; sending to counterparties comes later. Principal and VASP details are entered at onboarding. |

### Mode 2 (later)
| # | Decision |
|---|---|
| D39 | Reconciliation: compare the client's on-chain txs with our decision log. Any tx we never saw raises an "unscreened transaction" alert and is recorded as evidence. |

### Engineering
| # | Decision |
|---|---|
| D13 | Stack: TypeScript, viem, ~~Safe Protocol Kit~~, Fastify/Hono + Zod, Postgres, pg-boss, Next.js, Foundry/Anvil, Vitest + fast-check. AWS KMS before real money. **Amended 2026-11-24:** Safe operations are implemented on viem + Safe's official deployments registry instead of Protocol Kit, to keep the signer minimal (see docs/adr/0004). **Amended 2026-12-05:** no pg-boss and no Next.js. Time-based work (hold expiry, policy activation, email, cleanup) runs in an in-process sweeper every 5 s; each step is idempotent under the tenant lock. The dashboard is server-rendered by the same Hono app (`hono/html`, plain forms, one small script, strict CSP). Fewer moving parts and dependencies to audit. |
| D48 | The same Safe transaction can be re-approved only if the earlier approval lapsed unused. An active or used approval blocks re-approval. See docs/adr/0005. |
| D35 | Hexagonal (ports and adapters). One module per rule behind a `Rule` interface (reject > hold > approve). pnpm monorepo: `core`, `adapters/*`, `api`, `signer`, `dashboard`. TS strict, ESLint, Zod at boundaries, ADRs. `signer` isolated with minimal dependencies. |
| D24 | SOLID applied pragmatically: small interfaces, pure functions, no deep class hierarchies. |
| D14 | Build in layers, each with a test gate. A red-team attack suite runs from day one. |
| D53 | Gas: the node's estimate + 20%, and a fee ceiling (default 5 gwei) checked before co-signing, so we never sign what we won't send and a fee spike can't drain the gas wallet. |
| D54 | L2 runtime: Hono + node-postgres with plain SQL (no ORM). Tests and demos use a real Postgres 18 from npm (`embedded-postgres`), no Docker; `TEST_DATABASE_URL` points tests at any Postgres. In L2 the signer runs in the API process behind its interface; it moves out with KMS (D13). Policies and hold approvals come from an operator CLI until the L3 dashboard. **Amended 2026-12-05:** the CLI no longer sets policies or approves holds; people do that in the dashboard with a passkey. The CLI adds `tenant:security-contact` and `member:first-admin` (prints a single-use invitation link, valid 72h). |

### Demo
| # | Decision |
|---|---|
| D41 | Runs locally via Docker Compose, shown over screen share. Hosted only when a design partner wants hands-on access. |
| D37 | Demo agent ("Acme Payments" treasury agent paying invoices): TypeScript, Claude via Anthropic SDK Tool Runner (Claude Opus 5.5, low effort). Tools: `list_invoices`, `check_balance`, `pay_invoice`. Tool code holds the key; the LLM never sees it. Webhook listener for approved holds. Mimic a real client as closely as possible. |
| D38 | Scenarios: (1) auto-paid, (2) held then approved, (3) unknown address rejected, (4) sanctioned rejected, (5) poisoned invoice blocked, (6) "hacked agent" bypassing the LLM still blocked (finale). |
| D42 | Shadow mode stays in v1, built last: watch a few public Base addresses with agent activity (e.g. x402 flows), apply a sample policy, show what we would have approved, held or rejected. Signs nothing. |

## Open questions (wait on later events)

| # | Question | Resolved by |
|---|---|---|
| O3 | Do target clients run Safe or their own custody, and would they accept a wallet we provide? | Discovery calls |
| O13 | Fireblocks hold timing: default retry window is 60 min, our hold is 24h | Mode 2 build (ask Fireblocks support; max 48h) |
| — | Multi-instance API: the gas wallet's send queue is per process; several instances need a shared lock | Before hosting (D41) |
| — | Rate-limit the dashboard's sign-in options endpoint (challenge rows are purged daily, but a flood still writes rows) | Before hosting (D41) |
| — | Tell the agent when a hold is approved (webhook); today agents poll | L6 (D37) |
| — | Rotating a lost or stolen agent or backup key (today: onboard a new agent) | Before real money |
| — | Sanctions lists besides OFAC (EU, UK, UN), and addresses linked to listed ones | Vendor choice with a design partner |
| — | Agent identity formats (AP2, KYAPay, ERC-8004) | v2 |

## Build layers

| Layer | Scope | Gate |
|---|---|---|
| L0 ✅ | Pure decision engine: rules, combiner, types | Unit + property tests; red-team suite starts. **Done 2026-11-23:** 180 tests, 100% coverage. |
| L1 ✅ | Intent verification (EIP-712), Safe tx builder, isolated signer, broadcaster + gas wallet | Anvil fork tests (incl. delegatecall, owner change, replay attacks). **Done 2026-11-24:** 97 unit tests (100% coverage) + 23 on-chain tests; hacked-agent scenario proven on-chain. |
| L2 ✅ | API, append-only hash-chained log, Postgres, tenants | Integration tests on Postgres. **Done 2026-12-05:** 91 API tests on real Postgres (100% coverage, 26 red-team) + 10 end-to-end tests over HTTP on Postgres and a Base Sepolia fork. O24 and gas estimation resolved (D49, D53). |
| L3 ✅ | Dashboard: transactions, approval queue, policies; ~~WorkOS~~ passkey auth + step-up; time delay; email | E2E on Base Sepolia. **Done 2026-12-05 on a Base Sepolia fork:** 183 API tests on Postgres (100% coverage, 36 red-team) + 40 end-to-end tests, 7 of them in headless Chromium with virtual passkeys, payments executing on the fork. **Live testnet run done 2026-12-07:** [0.50 USDC auto-approved](https://sepolia.basescan.org/tx/0x94d0bd8ccf7aa75194b48ceabc38ff4302fe7696dd36370e134ce2489ae80f24) and [1.50 USDC held, then approved with a passkey](https://sepolia.basescan.org/tx/0x59cdfe1d9aca8c822fdb6ad06eb0cccfa3746e5194afb0059c11993bbeb57556), both executed on Base Sepolia. Hold expiry resolved (D61). |
| L4 ✅ | Screening (~~TRM free API +~~ OFAC list), onboarding + Safe deployment | Sanctioned addresses rejected; backup-key proof enforced. **Done 2026-12-31:** 235 API tests (100% coverage, 48 red-team), 82 evm tests, 47 end-to-end tests, 6 of them onboarding in a real browser on a fork. **Live on Base Sepolia the same day:** real OFAC list, a sanctioned backup address and a sanctioned payee refused, both keys proven, [Safe deployed](https://sepolia.basescan.org/tx/0x0fa425cc72d2affde4d326d8833e8340e64ea988794a68e3246507f40754aa99). |
| L5 | Evidence pack + Travel Rule originator record | Export validates against IVMS101 shape |
| L6 | Demo agent + six scenarios | All six scenarios pass end to end |
| L7 | Shadow mode | Decisions on real Base traffic, read-only |
| Later | Mode 2 (Fireblocks), identity checks, Travel Rule exchange, KMS, mainnet pilot | Design partner |

## Research findings (2026-11-21)

**Screening**
- AML/sanctions: TRM, Chainalysis, Elliptic. Security threats: Blockaid, Hypernative.
- TRM Sanctions API: reported as free without a key (1 req/s, 100 req/day). Not confirmed: the docs are behind a contact form (2026-12-31).
- Chainalysis sanctions oracle is deprecated. Don't use it.
- OFAC SDN list: machine-readable XML/CSV with address fields; updates ad hoc, with additions and removals; not exhaustive. Official file (checked 2026-12-31): `https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML`, no key, 30 MB, 127 EVM addresses.

**Auth**
- WorkOS AuthKit: 1M MAU free, passkeys and TOTP free, no built-in step-up. Orgs on free tier unconfirmed.
- Clerk free: no passkeys/MFA. Auth0 free: no MFA. Better Auth: self-hosted, free, passkey + TOTP plugins.

**Fireblocks co-signer callback**
- Receives an unsigned request; answers APPROVE, REJECT or RETRY; holds no key share.
- 30s timeout. Default RETRY: 20 × 3 min (60 min), adjustable by support up to 48h. Must be idempotent. REJECT is final.

**Safe**
- Q2 2026: 63.4M accounts, $27.24B held ($6.48B stablecoins). No public institutional or MPC-vs-multisig split.
- Safe txs never expire; same-nonce tx invalidates. Buggy guards can brick a Safe. Zodiac Roles had a 2026 vulnerability.

**MPC**
- Open-source libraries are C++ (cb-mpc MIT, Fireblocks mpc-lib GPL-3.0); none in TypeScript. BitForge and TSSHOCK leaked full keys. Building MPC solo is out of scope.

**Chain expiry:** Tron 60s default (max 24h). Algorand ≤1,000 rounds (~47 min). EVM none.

Sources: docs.trmlabs.com, go.chainalysis.com, sanctionslist.ofac.treas.gov, workos.com, clerk.com, auth0.com, better-auth.com, developers.fireblocks.com, safefoundation.org, github.com/safe-global/safe-smart-account, docs.safe.global, github.com/coinbase/cb-mpc, github.com/fireblocks/mpc-lib, verichains.io/tsshock, developers.tron.network, dev.algorand.co.
