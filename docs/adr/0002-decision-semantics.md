# ADR 0002: Decision semantics and failing closed

**Status:** Accepted, 2026-11-23

## Decision
- Each rule returns `pass`, `hold` or `reject`. The engine combines them:
  any reject → **reject**; else any hold → **hold**; else **approve**.
- **Every rule always runs.** The decision lists every failed check, not only the first,
  because the evidence pack (D40) must show the complete picture.
- **Fail closed (D4):**
  - malformed input or policy → reject (`INVALID_INPUT`, `INVALID_POLICY`), never an exception;
  - a rule that throws → reject (`RULE_ERROR`);
  - a rule that returns a malformed result → reject (`RULE_MALFORMED_RESULT`);
  - an engine with zero rules cannot be created, and `combine([])` rejects.
- **Strict input shapes.** Unknown fields are rejected, not ignored, so nobody can
  smuggle in extra calldata or flags.
- **Human approval is narrow (D25).** It clears only the approval-threshold rule. It
  can never turn a reject into anything else, and nobody may approve what they initiated.
- **Allowlist, not blocklist (D5).** The only action is `erc20_transfer` of an asset
  listed in the engine config. New actions or assets are added explicitly.

## Consequences
- An approval means every check passed. The property suite verifies this against an
  independently written oracle.
- Adding a rule is a new file plus one line in `rules/index.ts`. The engine doesn't change.
