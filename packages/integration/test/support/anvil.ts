import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { fileURLToPath } from "node:url";

/** Public Base Sepolia RPC. Override with FORK_RPC_URL (e.g. your own provider) if it rate-limits. */
export const FORK_RPC_URL = process.env["FORK_RPC_URL"] ?? "https://sepolia.base.org";
/** Pinned so every run sees the same chain state, and Anvil can cache it. */
export const FORK_BLOCK = Number(process.env["FORK_BLOCK"] ?? 62_699_000);

const ANVIL_BIN = fileURLToPath(new URL("../../node_modules/.bin/anvil", import.meta.url));

export interface Anvil {
  readonly url: string;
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
  const port = await freePort();
  const child = spawn(
    ANVIL_BIN,
    [
      "--fork-url", FORK_RPC_URL,
      "--fork-block-number", String(FORK_BLOCK),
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
