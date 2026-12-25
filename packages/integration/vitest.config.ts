import { defineConfig } from "vitest/config";
import { workspaceAliases } from "./vitest.shared.js";

export default defineConfig({
  resolve: { alias: workspaceAliases },
  test: {
    include: ["test/**/*.test.ts"],
    // Each file starts its own Anvil fork. Run files one at a time to stay gentle on the public RPC.
    fileParallelism: false,
    // Generous: tests that touch new chain state fetch it from the public RPC on first use.
    testTimeout: 180_000,
    hookTimeout: 180_000,
  },
});
