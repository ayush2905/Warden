# ADR 0008: Screen against our own copy of the OFAC list (amends D27)

**Status:** Accepted, 2026-12-31

## Context
D27 planned TRM's free API plus a cached OFAC list. TRM's documentation is behind a contact
form, and its limits without a key (reported as 1 request/s and 100/day) are too low to
depend on. OFAC publishes the full list, with crypto addresses, at no cost and without a key.

The list of 18 December 2026 is 30 MB of XML with 19,635 records and 1,082 crypto address
entries. 127 distinct addresses are EVM addresses, filed under ETH, USDC, USDT, ARB, BSC and others.

## Decision
1. **Download the whole list, screen locally.** The sweeper fetches SDN.XML from Treasury's
   service every 6 hours (15 minutes after a failure). A decision never waits for a third
   party or tells one whom our clients pay.
2. **Ignore the currency label.** Any `0x` address anywhere in the file is blocked: one key
   controls the same address on every EVM chain.
3. **Refuse a doubtful file.** It must be complete, match its own record count, contain no
   unknown address format, and hold at least 1,000 records and 50 EVM addresses. It can't be
   older than the current list. If it lost over 20% of the addresses, an operator must accept
   it (`sanctions:refresh --accept-smaller`): OFAC does delist, but a broken export looks the same.
4. **Stale means hold.** After 24 hours without a successful check, "clear" becomes
   "unavailable" and payments are held (D19). A match still rejects, however old the list.
5. **Evidence.** Each list is stored under the SHA-256 of the exact file. A decision records
   `ofac-sdn:<publish date>:<hash prefix>`, so it can be traced to the list it used.
6. **Several sources.** Any match rejects; "clear" needs every source to say so; a failing
   source counts as unavailable. `SANCTIONED_ADDRESSES` is a second source: the operator's own
   blocked addresses. TRM or a client's vendor plugs in the same way.

## Consequences
- OFAC says its address listings are not exhaustive (FAQ 562). This finds listed addresses
  only, not ones linked to them. That needs a vendor such as TRM or Chainalysis.
- Only OFAC is covered. EU, UK and UN lists are not.
- A new listing takes up to 6 hours to reach us.
- Until the first download succeeds on a new installation, every payment is held.
