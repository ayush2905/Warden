/**
 * L2/L3 harness: real Postgres (embedded, from npm) + the real API and dashboard over HTTP,
 * pointed at the Anvil fork from world.ts. The agent talks to it like a client would: HTTP +
 * its key. People use the dashboard at `dashboardUrl`.
 */
import { createServer } from "node:net";
import { bootstrap, migrate, type ChainPort, type EmailMessage, type IntentView } from "@agent-compliance/api";
import { CHAIN, inspectSafeTx, safeTxHash, type SafeTx } from "@agent-compliance/evm";
import { serve } from "@hono/node-server";
import type { Address, Hex } from "viem";
import type { PrivateKeyAccount } from "viem/accounts";
import { createDatabase, startPostgres } from "../../../api/test/support/postgres.js";
import { sdnXml } from "../../../api/test/support/sdn.js";
import { USDC, actors, testKey, usdc, type World } from "./world.js";

/** A whitelisted supplier that is on the (synthetic) OFAC list the harness serves. */
export const sanctionedSupplier = "0x0000000000000000000000000000000000005a11" as Address;

export interface ApiOptions {
  decorateChain?: (chain: ChainPort) => ChainPort;
  /** Print emails as they are sent (the demo); tests read them from `emails`. */
  printEmails?: boolean;
}

export async function freePort(): Promise<number> {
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

export async function startApi(world: World, anvilUrl: string, options: ApiOptions = {}) {
  const postgres = await startPostgres();
  const databaseUrl = await createDatabase(postgres.url, "l2");
  // Passkeys bind to the dashboard's origin, so the port is fixed before wiring.
  const port = await freePort();
  const origin = `http://localhost:${String(port)}`;
  const emails: EmailMessage[] = [];
  const api = bootstrap(
    {
      databaseUrl,
      rpcUrl: anvilUrl,
      chainId: CHAIN.BASE_SEPOLIA,
      enginePrivateKey: testKey("engine"),
      gasWalletPrivateKey: testKey("gas-wallet"),
      maxFeePerGas: 5_000_000_000n,
      sanctioned: [],
      port,
      dashboard: { origin, rpId: "localhost" },
      email: null,
    },
    {
      now: () => world.clock.now,
      pollingIntervalMs: 50,
      settleBlocks: 0n,
      sanctionsSource: () => Promise.resolve(sdnXml({ listed: [{ label: "USDC", address: sanctionedSupplier }] })),
      email: {
        send(message) {
          emails.push(message);
          if (options.printEmails === true) console.log(`\n  ✉  to ${message.to}: ${message.subject}\n${message.text.replace(/^/gm, "     ")}`);
          return Promise.resolve();
        },
      },
      ...(options.decorateChain === undefined ? {} : { decorateChain: options.decorateChain }),
    },
  );
  await migrate(api.pool);
  await api.sanctions.refresh();
  const server = serve({ fetch: api.app.fetch, port, hostname: "127.0.0.1" });
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const baseUrl = `http://127.0.0.1:${String(port)}`;

  return {
    ...api,
    baseUrl,
    /** Open the dashboard here: passkeys need the host name "localhost", not an IP. */
    dashboardUrl: `${origin}/dashboard`,
    emails,
    databaseUrl,
    async stop() {
      await new Promise<void>((resolve) => server.close(() => {
        resolve();
      }));
      await api.close();
      await postgres.stop();
    },
  };
}

export type Api = Awaited<ReturnType<typeof startApi>>;

/** Onboards Acme: tenant, API key, the world's Safe as agent-treasury-1, and its policy. */
export async function onboardAcme(api: Api, world: World) {
  await api.admin.createTenant("tenant-acme", "Acme Payments");
  const apiKey = await api.admin.createApiKey("tenant-acme", "treasury agent");
  await api.admin.registerAgent({ tenantId: "tenant-acme", agentId: "agent-treasury-1", safe: world.safe, agentAddress: actors.agent.address });
  await api.admin.setPolicy({
    tenantId: "tenant-acme",
    agentId: "agent-treasury-1",
    actor: "user-admin",
    policy: {
      policyId: "policy-acme-treasury",
      perTxCap: usdc(50_000).toString(),
      rolling24hCap: usdc(100_000).toString(),
      approvalThreshold: usdc(10_000).toString(),
      holdTtlMs: 24 * 60 * 60_000,
      whitelist: [actors.northwind, actors.contoso, sanctionedSupplier],
    },
  });
  return apiKey;
}

export interface HttpResult {
  readonly status: number;
  readonly body: Partial<IntentView> & { error?: { code: string; message: string } };
}

/** The agent's HTTP client. */
export function agentClient(baseUrl: string, apiKey: string) {
  async function call(method: string, path: string, body?: unknown): Promise<HttpResult> {
    const init: RequestInit = { method, headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" } };
    if (body !== undefined) init.body = JSON.stringify(body);
    const response = await fetch(`${baseUrl}${path}`, init);
    return { status: response.status, body: (await response.json()) as HttpResult["body"] };
  }
  return {
    call,
    submit: (signedIntent: unknown) => call("POST", "/v1/intents", signedIntent),
    get: (intentId: string) => call("GET", `/v1/intents/${intentId}`),
    sign: (intentId: string, agentSignature: Hex) => call("POST", `/v1/intents/${intentId}/signature`, { agentSignature }),
    prepare: (intentId: string) => call("POST", `/v1/intents/${intentId}/prepare`),
    broadcast: (intentId: string) => call("POST", `/v1/intents/${intentId}/broadcast`),
  };
}

/**
 * What a careful agent does before signing (D47): rebuild the Safe tx from the API's
 * JSON, recompute its hash itself, and check it is exactly the transfer it asked for.
 * Never sign a hash you didn't compute.
 */
export async function agentChecksAndSigns(
  view: Partial<IntentView>,
  expected: { to: Address; amount: bigint; safe: Address },
  signer: PrivateKeyAccount = actors.agent,
): Promise<Hex> {
  const signing = view.signing;
  if (signing == null) throw new Error(`Nothing to sign: intent is ${String(view.status)}`);
  const tx: SafeTx = {
    to: signing.safeTx.to,
    value: BigInt(signing.safeTx.value),
    data: signing.safeTx.data,
    operation: signing.safeTx.operation,
    safeTxGas: BigInt(signing.safeTx.safeTxGas),
    baseGas: BigInt(signing.safeTx.baseGas),
    gasPrice: BigInt(signing.safeTx.gasPrice),
    gasToken: signing.safeTx.gasToken,
    refundReceiver: signing.safeTx.refundReceiver,
    nonce: BigInt(signing.safeTx.nonce),
  };
  const hash = safeTxHash(tx, { chainId: CHAIN.BASE_SEPOLIA, safe: expected.safe });
  if (hash !== signing.safeTxHash) throw new Error("API's safeTxHash doesn't match the Safe tx: refusing to sign");
  const inspection = inspectSafeTx(tx, [USDC]);
  if (!inspection.ok || inspection.transfer.to !== expected.to.toLowerCase() || inspection.transfer.amount !== expected.amount) {
    throw new Error("Safe tx is not the payment I asked for: refusing to sign");
  }
  return signer.sign({ hash });
}
