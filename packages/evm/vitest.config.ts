import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@agent-compliance/core": fileURLToPath(new URL("../core/src/index.ts", import.meta.url)),
    },
  },
  test: {
    include: ["test/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      // chain.ts talks to a node; it is covered by packages/integration on an Anvil fork.
      exclude: ["src/chain.ts"],
      reporter: ["text", "html"],
      thresholds: { lines: 100, functions: 100, statements: 100, branches: 100 },
    },
  },
});
