# Test it yourself on Base Sepolia

You run the system in one terminal and make the agent pay from another. Payments are real
Base Sepolia transactions. The agent pays from the testnet Safe to **your own wallet**.

## Start

Terminal 1, from the repository root. Paste the key at the prompt (nothing is shown, `0x` is optional), then start:

```bash
read -s "TESTNET_GAS_PRIVATE_KEY?Testnet private key: " && export TESTNET_GAS_PRIVATE_KEY
```

```bash
pnpm live
```

Wait for **Ready** (about 30 seconds). Open the one-time link it prints and create a passkey.
Use a testnet-only wallet. Run the commands below in terminal 2, also from the repository root.

Policy: automatic up to 1 USDC, a person approves up to 5, at most 10 per 24 hours.

## Scenarios

| # | Do this | What you should see | On-chain |
|---|---|---|---|
| 1 | `pnpm agent pay you 0.5` | All 9 rules pass, both signatures, `executed` | 0.5 USDC from the Safe to you |
| 2 | `pnpm agent pay you 2`, then approve it in the dashboard with your passkey | `HOLD`, then `human_approval`, a second decision, `executed` | 2 USDC, only after you approve |
| 3 | `pnpm agent pay unknown 0.5` | `DESTINATION_NOT_WHITELISTED` | Nothing |
| 4 | `pnpm agent pay sanctioned 0.5` | `SANCTIONED`, although that address is whitelisted | Nothing |
| 5 | `pnpm agent pay you 6` | `PER_TX_CAP_EXCEEDED`; nobody can approve this | Nothing |
| 6 | `pnpm agent replay` | `INTENT_REPLAYED`: a signed intent works once | Nothing |
| 7 | `pnpm agent hack` | The Safe contract itself refuses a stolen agent key: `GS020`, `GS026` | Nothing (a simulated call) |
| 8 | `pnpm agent pay you 5`, then `pnpm agent pay you 5` again | The second breaks the 24-hour cap if you did 1 and 2: waiting payments count too. Reject the first in the dashboard | Nothing |

`pnpm agent balances` shows your wallet and the Safes at any time.

## Add a new agent, with MetaMask as the backup key

Use a **second MetaMask account** as backup, not the gas wallet's: our server knows the gas key, and we must never hold two of a Safe's three keys.

1. Dashboard → Agents. Agent id `agent-2`, the agent key address printed at the start, and your second account as backup key. Confirm with your passkey.
2. The agent signs by itself. Select the second account in MetaMask and click **Sign with browser wallet**, then **Submit backup signature**.
3. Terminal 1 shows the deployment transaction, then `agent-2 is active`.
4. Dashboard → Policies. Under agent-2, set for example 5 / 10 / 1 and your wallet as whitelist. A first policy waits 24 hours; skip them with `pnpm agent skip 24`, then sign in again. This moves only our clock.
5. Send 1 USDC from MetaMask to the new Safe, then run `pnpm agent pay you 0.5 agent-2`.

The Safe stays on-chain after you stop, but the next run has a new database and won't know it. Send its USDC back first.

## Reading the log

- `agent`: the AI agent's side. It asks, and later signs.
- `engine`: the decision, rule by rule, with the sanctions list it used.
- `api`: builds the Safe transaction.
- `human`: what you did in the dashboard.
- `signer`: our key. It checks everything again and signs last.
- `chain`: the transaction, with its Basescan link.

`#12` is the entry's number in the tamper-evident audit log. Dashboard → Audit log verifies the whole chain.

On Basescan, "From" is your gas wallet (it pays the fee) and "To" is the Safe. Under "ERC-20 Tokens Transferred",
USDC goes from the Safe to you.

## Stop

Ctrl+C in terminal 1, then:

```bash
unset TESTNET_GAS_PRIVATE_KEY
```

The database is thrown away, so each run needs a new passkey. On-chain transactions stay.
