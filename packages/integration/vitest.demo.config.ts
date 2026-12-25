import { defineConfig } from "vitest/config";
import { workspaceAliases } from "./vitest.shared.js";

/** Runs the narrated on-chain demo (not a test suite) with console output shown as-is. */
export default defineConfig({
  resolve: { alias: workspaceAliases },
  test: {
    include: ["demo/**/*.demo.ts"],
    disableConsoleIntercept: true,
    reporters: ["dot"],
    testTimeout: 300_000,
    hookTimeout: 180_000,
  },
});
