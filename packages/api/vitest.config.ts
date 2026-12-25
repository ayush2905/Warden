import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const src = (pkg: string) => fileURLToPath(new URL(`../${pkg}/src/index.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      "@agent-compliance/core": src("core"),
      "@agent-compliance/evm": src("evm"),
      "@agent-compliance/signer": src("signer"),
    },
  },
  test: {
    include: ["test/**/*.test.ts"],
    globalSetup: ["test/support/global-setup.ts"],
    testTimeout: 30_000,
    hookTimeout: 60_000,
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      // Entry points and the viem chain adapter talk to processes and nodes: covered by
      // packages/integration (real Postgres + Anvil fork) and the L2 demo instead.
      exclude: ["src/server.ts", "src/cli.ts", "src/bootstrap.ts", "src/ports.ts", "src/index.ts"],
      reporter: ["text", "html"],
      thresholds: { lines: 100, functions: 100, statements: 100, branches: 100 },
    },
  },
});
