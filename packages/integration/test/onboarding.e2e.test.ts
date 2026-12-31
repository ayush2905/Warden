/**
 * L4 end to end: an admin adds an agent in a real browser, the agent signs over the API, the
 * backup owner signs with a browser wallet, and our gas wallet deploys a real Safe on a Base
 * Sepolia fork, at the address both keys signed. Then the agent pays from it.
 *
 * The L4 gate: sanctioned addresses rejected; backup-key proof enforced.
 */
import { parseAgentProposal, proofMessage, verifyAuditChain, type ChainPort } from "@agent-compliance/api";
import { readSafeSetup } from "@agent-compliance/evm";
import type { Browser } from "playwright-core";
import type { Address, TypedDataDefinition } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startAnvil, type Anvil } from "./support/anvil.js";
import { agentChecksAndSigns, agentClient, sanctionedSupplier, startApi, type Api } from "./support/api.js";
import { agentSignsIntent } from "./support/flow.js";
import { launchBrowser, person, type Person } from "./support/people.js";
import { installWallet } from "./support/wallet.js";
import { actors, createWorld, testKey, usdc, type World } from "./support/world.js";

const agentKey = privateKeyToAccount(testKey("onboarded-agent"));
const backupKey = privateKeyToAccount(testKey("onboarded-backup"));

let anvil: Anvil;
let world: World;
let api: Api;
let browser: Browser;
let alice: Person;
let agent: ReturnType<typeof agentClient>;
let safe: Address;
const faults = { loseDeployResponse: false };

/** The deployment reaches the chain, but we never learn its hash. */
const faulty = (real: ChainPort): ChainPort => ({
  ...real,
  deploySafe: async (deployment) => {
    const hash = await real.deploySafe(deployment);
    if (!faults.loseDeployResponse) return hash;
    faults.loseDeployResponse = false;
    await real.confirmDeployment(hash);
    throw Object.assign(new Error("lost"), { name: "TimeoutError" });
  },
});

beforeAll(async () => {
  anvil = await startAnvil();
  world = await createWorld(anvil.url);
  api = await startApi(world, anvil.url, { decorateChain: faulty });
  await api.admin.createTenant("tenant-acme", "Acme Payments");
  await api.admin.setSecurityContact("tenant-acme", "security@acme.test");
  agent = agentClient(api.baseUrl, await api.admin.createApiKey("tenant-acme", "treasury agent"));
  browser = await launchBrowser();
  alice = await person(browser);
  await installWallet(alice.page, backupKey);
  const { inviteUrl } = await api.identity.createFirstAdmin("tenant-acme", { email: "alice@acme.test", name: "Alice" });
  await alice.page.goto(inviteUrl);
  await alice.page.click("#register-passkey");
  await alice.page.waitForURL(/\/dashboard\/approvals$/);
});
afterAll(async () => {
  await browser.close();
  await api.stop();
  await anvil.stop();
});

async function fillProposal(backup: string) {
  await alice.page.goto(`${api.dashboardUrl}/agents`);
  await alice.page.fill("#agent-id", "agent-treasury-1");
  await alice.page.fill("#agent-address", agentKey.address);
  await alice.page.fill("#backup-address", backup);
  await alice.page.click("text=Propose with passkey");
}

describe("onboarding an agent in the dashboard", () => {
  it("refuses a contract as backup, and a sanctioned one; accepts a wallet with delegated code (EIP-7702)", async () => {
    await fillProposal(world.safe);
    await expect.poll(() => alice.page.textContent("#error")).toContain("must be ordinary wallets");
    await fillProposal(sanctionedSupplier);
    await expect.poll(() => alice.page.textContent("#error")).toContain("on a sanctions list");
    await world.testClient.setCode({ address: backupKey.address, bytecode: "0xef010063c0c19a282a1b52b07dd5a65b58948a07dae32b" });
    await fillProposal(backupKey.address);
    await alice.page.waitForURL(/ok=agent_proposed/);
  });

  it("the agent signs over the API; the backup owner signs with a browser wallet", async () => {
    const [setup] = await api.onboarding.list("tenant-acme");
    safe = setup?.safe as Address;
    const id = setup?.onboarding_id ?? "";
    const view = (await agent.call("GET", `/v1/onboardings/${id}`)).body as unknown as { agentProof: TypedDataDefinition };
    const signature = await agentKey.signTypedData(view.agentProof);
    expect((await agent.call("POST", `/v1/onboardings/${id}/proof`, { signature })).status).toBe(200);

    // Without the backup proof nothing is deployed.
    await api.sweeper.runOnce();
    await expect(readSafeSetup(world.publicClient, safe)).rejects.toThrow(/No contract/);

    await alice.page.goto(`${api.dashboardUrl}/agents`);
    await alice.page.click("text=Sign with browser wallet");
    await expect.poll(() => alice.page.inputValue(`#signature-backup-${id}`)).toMatch(/^0x[0-9a-f]{130}$/);
    await alice.page.click("text=Submit backup signature");
    await alice.page.waitForURL(/ok=deploying/);
  });

  it("deploys one Safe at the signed address, even when the response is lost", async () => {
    faults.loseDeployResponse = true;
    expect(await api.onboarding.runDue()).toEqual({ expired: 0, attempted: 1, retrying: 1 });
    const gasNonce = await world.publicClient.getTransactionCount({ address: actors.gas.address });
    world.clock.now += 30_000;
    expect(await api.onboarding.runDue()).toEqual({ expired: 0, attempted: 1, retrying: 0 });
    // The retry found the Safe on-chain and sent nothing.
    expect(await world.publicClient.getTransactionCount({ address: actors.gas.address })).toBe(gasNonce);
    const setup = await readSafeSetup(world.publicClient, safe);
    expect(setup).toEqual({ owners: [agentKey.address, actors.engine.address, backupKey.address], threshold: 2n, modules: [], nonce: 0n });
    await alice.page.goto(`${api.dashboardUrl}/agents`);
    expect(await alice.page.textContent("table")).toContain(safe);
  });

  it("deploys in one attempt when nothing goes wrong", async () => {
    const third = privateKeyToAccount(testKey("second-agent"));
    const session = { tenantId: "tenant-acme", memberId: "m", name: "Test", roles: ["admin"] } as never;
    const id = await api.onboarding.propose(session, parseAgentProposal({ agentId: "agent-2", agentAddress: third.address, backupAddress: backupKey.address }), {} as never);
    for (const [role, key] of [["agent", third], ["backup", backupKey]] as const) {
      const row = (await api.onboarding.list("tenant-acme")).find((r) => r.onboarding_id === id);
      if (row === undefined) throw new Error("missing");
      await api.onboarding.submitProof(session, id, role, await key.signTypedData(JSON.parse(proofMessage(row, role)) as TypedDataDefinition));
    }
    expect(await api.onboarding.runDue()).toEqual({ expired: 0, attempted: 1, retrying: 0 });
    expect(await api.onboarding.get("tenant-acme", id)).toMatchObject({ status: "active" });
  });

  it("the first policy waits a day; then the agent pays, and a sanctioned payee is refused", async () => {
    await world.mintUsdc(safe, usdc(1_000));
    await alice.page.goto(`${api.dashboardUrl}/policies`);
    const form = alice.page.locator('form[action$="/agent-treasury-1/propose"]');
    await form.locator('input[name="perTxCap"]').fill("500");
    await form.locator('input[name="rolling24hCap"]').fill("1000");
    await form.locator('input[name="approvalThreshold"]').fill("400");
    await form.locator('textarea[name="whitelist"]').fill(`${actors.northwind}\n${sanctionedSupplier}`);
    await form.locator("button").click();
    await alice.page.waitForURL(/ok=pending/);

    const onboarded = { ...world, safe, registration: { ...world.registration, safe, agentAddress: agentKey.address } };
    const pay = async (intentId: string, to: Address) => agent.submit(await agentSignsIntent(onboarded, { intentId, to, amount: usdc(100), signer: agentKey }));
    expect((await pay("ob-0", actors.northwind)).body.status).toBe("rejected");
    world.clock.now += 24 * 60 * 60_000;
    onboarded.clock = world.clock;
    await api.sweeper.runOnce();

    const paid = await pay("ob-1", actors.northwind);
    expect(paid.body.status).toBe("awaiting_signature");
    const signed = await agent.sign("ob-1", await agentChecksAndSigns(paid.body, { to: actors.northwind, amount: usdc(100), safe }, agentKey));
    expect(signed.body.status).toBe("executed");
    expect(await world.balanceOf(actors.northwind)).toBe(usdc(100));

    const refused = await pay("ob-2", sanctionedSupplier);
    expect(refused.body.status).toBe("rejected");
    expect(JSON.stringify(refused.body.decision?.reasons)).toMatch(/SANCTION/i);
  });

  it("the audit chain holds the whole story, and the pages had no script or CSP errors", async () => {
    expect(await verifyAuditChain(api.pool, "tenant-acme", api.engine)).toMatchObject({ ok: true });
    // The two refused proposals: HTTP 400 and 403.
    expect(alice.problems.filter((p) => !/status of (400|403)/.test(p))).toEqual([]);
  });
});
