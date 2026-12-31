/**
 * L4 on the real Base Sepolia testnet: onboards a new agent with your own funded gas wallet.
 *
 *   TESTNET_GAS_PRIVATE_KEY=0x… pnpm demo:onboarding
 *
 * Optional: TESTNET_RPC_URL (default https://sepolia.base.org), TESTNET_MAX_FEE_GWEI (default 1).
 *
 * With Postgres, the API and the dashboard running locally, against the testnet and the
 * official OFAC list:
 *   1. downloads and checks the OFAC list;
 *   2. an admin tries a sanctioned backup address from that list: refused;
 *   3. the admin proposes an agent (headless browser, passkey); the agent signs over the API
 *      and the backup owner with a browser wallet;
 *   4. your gas wallet deploys the Safe, and we check it on-chain at the address both keys signed;
 *   5. once it has a policy, a payment to a sanctioned address is refused.
 * It spends only gas: no USDC moves. New testnet-only owner keys are saved to
 * packages/integration/.testnet/ (mode 0600, git-ignored) before the Safe exists. Your gas
 * key is read from the environment only and never written anywhere.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { bootstrap, migrate, verifyAuditChain } from "@agent-compliance/api";
import { CHAIN, readSafeSetup } from "@agent-compliance/evm";
import { serve } from "@hono/node-server";
import { createPublicClient, formatEther, http, isHex, type Address, type TypedDataDefinition } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";
import { expect, it } from "vitest";
import { createDatabase, startPostgres } from "../../api/test/support/postgres.js";
import { agentClient, freePort } from "../test/support/api.js";
import { agentSignsIntent } from "../test/support/flow.js";
import { launchBrowser, person } from "../test/support/people.js";
import { installWallet } from "../test/support/wallet.js";
import type { World } from "../test/support/world.js";

const log = (line = "") => {
  console.log(line);
};
const EXPLORER = "https://sepolia.basescan.org";
const STATE_DIR = fileURLToPath(new URL("../.testnet/", import.meta.url));

it("L4 onboarding on Base Sepolia", { timeout: 10 * 60_000 }, async () => {
  const gasKey = process.env["TESTNET_GAS_PRIVATE_KEY"] ?? "";
  if (!isHex(gasKey) || gasKey.length !== 66) {
    throw new Error("Set TESTNET_GAS_PRIVATE_KEY to the 0x-prefixed private key of a wallet holding Base Sepolia ETH.");
  }
  const rpcUrl = process.env["TESTNET_RPC_URL"] ?? "https://sepolia.base.org";
  const publicClient = createPublicClient({ chain: baseSepolia, transport: http(rpcUrl, { retryCount: 5 }) });
  if ((await publicClient.getChainId()) !== CHAIN.BASE_SEPOLIA) throw new Error("The RPC is not Base Sepolia.");
  const gas = privateKeyToAccount(gasKey).address;
  const before = await publicClient.getBalance({ address: gas });
  log(`\nGas wallet ${gas}: ${formatEther(before)} ETH`);

  const keys = { agentKey: generatePrivateKey(), engineKey: generatePrivateKey(), backupKey: generatePrivateKey() };
  const file = join(STATE_DIR, `onboarding-${String(Date.now())}.json`);
  await mkdir(STATE_DIR, { recursive: true, mode: 0o700 });
  await writeFile(file, `${JSON.stringify(keys, null, 2)}\n`, { mode: 0o600, flag: "wx" });
  log(`New testnet-only owner keys saved to ${file}`);
  const agentKey = privateKeyToAccount(keys.agentKey);
  const backupKey = privateKeyToAccount(keys.backupKey);

  const postgres = await startPostgres();
  const browser = await launchBrowser();
  const closers: (() => Promise<unknown>)[] = [() => postgres.stop(), () => browser.close()];
  try {
    const port = await freePort();
    const origin = `http://localhost:${String(port)}`;
    const api = bootstrap(
      {
        databaseUrl: await createDatabase(postgres.url, "onboarding"),
        rpcUrl,
        chainId: CHAIN.BASE_SEPOLIA,
        enginePrivateKey: keys.engineKey,
        gasWalletPrivateKey: gasKey,
        maxFeePerGas: BigInt(Math.round(Number(process.env["TESTNET_MAX_FEE_GWEI"] ?? "1") * 1e9)),
        sanctioned: [],
        port,
        dashboard: { origin, rpId: "localhost" },
        email: null,
      },
      { pollingIntervalMs: 2_000, email: { send: () => Promise.resolve() } },
    );
    closers.push(() => api.close());
    await migrate(api.pool);
    const server = serve({ fetch: api.app.fetch, port, hostname: "127.0.0.1" });
    await new Promise<void>((resolve) => server.once("listening", resolve));
    closers.push(() => new Promise((resolve) => server.close(resolve)));

    const list = await api.sanctions.refresh();
    log(`\n1. OFAC SDN list published ${list.published}: ${String(list.records)} records, ${String(list.addresses.length)} EVM addresses`);
    const sanctioned = list.addresses[0] as Address;

    const tenantId = "tenant-acme";
    const agentId = "agent-treasury-1";
    await api.admin.createTenant(tenantId, "Testnet Co");
    const client = agentClient(`http://127.0.0.1:${String(port)}`, await api.admin.createApiKey(tenantId, "agent"));
    const { page, problems } = await person(browser);
    await installWallet(page, backupKey);
    await page.goto((await api.identity.createFirstAdmin(tenantId, { email: "admin@testnet.test", name: "Admin" })).inviteUrl);
    await page.click("#register-passkey");
    await page.waitForURL(/\/dashboard\/approvals$/);

    const propose = async (backup: Address) => {
      await page.goto(`${origin}/dashboard/agents`);
      await page.fill("#agent-id", agentId);
      await page.fill("#agent-address", agentKey.address);
      await page.fill("#backup-address", backup);
      await page.click("text=Propose with passkey");
    };
    await propose(sanctioned);
    await page.waitForSelector("#error:not([hidden])");
    log(`2. Sanctioned backup address ${sanctioned.slice(0, 10)}…: ${String(await page.textContent("#error"))}`);
    if (!(await page.textContent("#error"))?.includes("sanctions list")) throw new Error("The sanctioned address was not refused.");

    await propose(backupKey.address);
    await page.waitForURL(/ok=agent_proposed/);
    const setup = (await api.onboarding.list(tenantId))[0];
    if (setup === undefined) throw new Error("No setup was created.");
    const { onboarding_id: id, safe } = setup;
    const view = (await client.call("GET", `/v1/onboardings/${id}`)).body as unknown as { agentProof: TypedDataDefinition };
    await client.call("POST", `/v1/onboardings/${id}/proof`, { signature: await agentKey.signTypedData(view.agentProof) });
    await page.goto(`${origin}/dashboard/agents`);
    await page.click("text=Sign with browser wallet");
    await expect.poll(() => page.inputValue(`#signature-backup-${id}`)).toHaveLength(132);
    await page.click("text=Submit backup signature");
    await page.waitForURL(/ok=deploying/);
    log(`3. Both keys signed for the Safe at ${safe}`);

    const deadline = Date.now() + 5 * 60_000;
    while ((await api.onboarding.get(tenantId, id)).status === "deploying") {
      if (Date.now() > deadline) throw new Error("The Safe was not deployed in time.");
      await api.onboarding.runDue();
      await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
    const done = (await api.onboarding.list(tenantId))[0];
    if (done?.status !== "active") throw new Error(`Setup ended: ${String(done?.status)} ${String(done?.last_error)}`);
    const onChain = await readSafeSetup(publicClient, safe);
    log(`4. Deployed and active: ${EXPLORER}/tx/${String(done.deploy_tx_hash)}`);
    log(`   Safe ${EXPLORER}/address/${safe}`);
    log(`   ${String(onChain.owners.length)} owners, threshold ${String(onChain.threshold)}, ${String(onChain.modules.length)} modules, nonce ${String(onChain.nonce)}`);

    // Seeded directly: in the dashboard a first policy waits 24 hours.
    await api.admin.setPolicy({
      tenantId,
      agentId,
      actor: "operator",
      policy: { policyId: "p", perTxCap: "5000000", rolling24hCap: "10000000", approvalThreshold: "1000000", holdTtlMs: 3_600_000, whitelist: [sanctioned] },
    });
    const signer = { safe, clock: { now: Date.now() } } as unknown as World;
    const refused = await client.submit(await agentSignsIntent(signer, { intentId: "to-sanctioned", to: sanctioned, amount: 1_000_000n, signer: agentKey }));
    log(`5. Payment to that sanctioned address, although whitelisted: ${String(refused.body.status)} (${String(refused.body.decision?.reasons.map((r) => r.code).join(", "))})`);
    if (refused.body.status !== "rejected") throw new Error("Expected a rejection.");

    const verification = await verifyAuditChain(api.pool, tenantId, api.engine);
    if (!verification.ok) throw new Error("The audit chain is broken.");
    const unexpected = problems.filter((p) => !p.includes("status of 403"));
    if (unexpected.length > 0) throw new Error(`Browser errors: ${unexpected.join("; ")}`);
    log(`\nAudit chain verified (${String(verification.entries)} entries). Gas spent: ${formatEther(before - (await publicClient.getBalance({ address: gas })))} ETH\n`);
  } finally {
    for (const close of closers.reverse()) await close();
  }
});
