import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";

/** Public Base Sepolia RPC. Override with FORK_RPC_URL (e.g. your own provider) if it rate-limits. */
export const FORK_RPC_URL = process.env["FORK_RPC_URL"] ?? "https://sepolia.base.org";

/**
 * The block to fork at. Public RPCs prune old state after a few weeks, so a fixed block
 * stops working: by default we take a recent one, rounded down so that runs within a few
 * hours share it and Anvil's cache. Set FORK_BLOCK to repeat a run at an exact block.
 */
const FORK_BLOCK_STEP = 100_000;
async function forkBlock(): Promise<number> {
  const fixed = process.env["FORK_BLOCK"];
  if (fixed !== undefined) {
    if (!/^[1-9]\d*$/.test(fixed)) throw new Error("FORK_BLOCK must be a block number.");
    return Number(fixed);
  }
  const response = await fetch(FORK_RPC_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
    signal: AbortSignal.timeout(15_000),
  });
  const head = Number(((await response.json()) as { result?: string }).result);
  // The message leaves the URL out: it can hold a provider key.
  if (!Number.isSafeInteger(head) || head <= 0) throw new Error(`The fork RPC gave no block number (HTTP ${String(response.status)}).`);
  // Stay a little behind the head, which some nodes may not have yet.
  return Math.floor((head - 1_000) / FORK_BLOCK_STEP) * FORK_BLOCK_STEP;
}

const ANVIL_BIN = fileURLToPath(new URL("../../node_modules/.bin/anvil", import.meta.url));

export interface Anvil {
  readonly url: string;
  /** The Base Sepolia block this fork starts from. */
  readonly forkBlock: number;
  stop(): Promise<void>;
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => {
        resolve(port);
      });
    });
  });
}

/** Starts Anvil as a local fork of Base Sepolia and waits until it answers. */
export async function startAnvil(): Promise<Anvil> {
  const [port, block] = await Promise.all([freePort(), forkBlock()]);
  console.log(`Forking Base Sepolia at block ${String(block)} (repeat with FORK_BLOCK=${String(block)})`);
  const child = spawn(
    ANVIL_BIN,
    [
      "--fork-url", FORK_RPC_URL,
      "--fork-block-number", String(block),
      "--port", String(port),
      "--host", "127.0.0.1",
      // Public RPCs occasionally stall. Fail fast and retry instead of hanging for 45s (the default).
      "--timeout", "10000",
      "--retries", "10",
      "--fork-retry-backoff", "1000",
      "--silent",
    ],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  let stderr = "";
  child.stderr.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });

  const url = `http://127.0.0.1:${String(port)}`;
  const deadline = Date.now() + 90_000;
  for (;;) {
    if (child.exitCode !== null) throw new Error(`Anvil exited early (code ${String(child.exitCode)}): ${stderr}`);
    try {
      const response = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (response.ok) break;
    } catch {
      // not up yet
    }
    if (Date.now() > deadline) {
      child.kill("SIGKILL");
      throw new Error(`Anvil did not start within 90s. ${stderr}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }

  return {
    url,
    forkBlock: block,
    stop: () =>
      new Promise<void>((resolve) => {
        if (child.exitCode !== null) {
          resolve();
          return;
        }
        child.once("exit", () => {
          resolve();
        });
        child.kill("SIGTERM");
      }),
  };
}
