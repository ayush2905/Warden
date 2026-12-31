import { createServer } from "node:http";

/**
 * Base's public RPC refuses eth_getLogs over more than 200 blocks (seen 2026-12-31); Anvil
 * has no limit. We use a stricter one, because Anvil mines blocks slowly on a fork.
 */
export const MAX_LOG_RANGE = 50;

interface RpcCall {
  id?: unknown;
  method?: string;
  params?: { fromBlock?: string; toBlock?: string }[];
}

/** A proxy in front of Anvil with a public RPC's log limit, so tests meet the limits production does. */
export async function startLimitedRpc(target: string): Promise<{ url: string; stop(): Promise<void> }> {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const body = Buffer.concat(chunks).toString();
      const call = JSON.parse(body) as RpcCall;
      const { fromBlock, toBlock } = call.params?.[0] ?? {};
      res.setHeader("content-type", "application/json");
      // An open-ended query ("latest") counts as too wide: the limit applies to it as well.
      if (call.method === "eth_getLogs" && !(Number(toBlock) - Number(fromBlock) < MAX_LOG_RANGE)) {
        res.statusCode = 413;
        res.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, error: { code: -32614, message: "eth_getLogs is limited to a 50 range" } }));
        return;
      }
      const upstream = await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body });
      res.statusCode = upstream.status;
      res.end(await upstream.text());
    })().catch(() => {
      res.statusCode = 502;
      res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (typeof address !== "object" || address === null) throw new Error("proxy has no port");
  return {
    url: `http://127.0.0.1:${String(address.port)}`,
    stop: () =>
      new Promise((resolve) => {
        server.close(() => {
          resolve();
        });
        server.closeAllConnections();
      }),
  };
}
