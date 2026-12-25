import { fileURLToPath } from "node:url";

const src = (pkg: string) => fileURLToPath(new URL(`../${pkg}/src/index.ts`, import.meta.url));

/** Resolve workspace packages to their TypeScript source, so tests need no build step. */
export const workspaceAliases = {
  "@agent-compliance/core": src("core"),
  "@agent-compliance/evm": src("evm"),
  "@agent-compliance/signer": src("signer"),
  "@agent-compliance/api": src("api"),
};
