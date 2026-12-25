import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { generateApiKey, hashApiKey, tenantForApiKey } from "../src/api-keys.js";
import { loadConfig } from "../src/config.js";
import { staticListScreening } from "../src/screening.js";
import { safeTxFromJson, safeTxToJson } from "../src/serialize.js";
import { acmePolicy, actors, createStack, type Stack } from "./support/stack.js";

let stack: Stack;
beforeAll(async () => {
  stack = await createStack();
});
afterAll(async () => {
  await stack.close();
});

const owners = [actors.agent.address, actors.engine.address, actors.backup.address];

describe("tenants and API keys", () => {
  it("creates tenants once, and keys that resolve only while unrevoked", async () => {
    await stack.admin.createTenant("t-keys", "Keys Inc.");
    await expect(stack.admin.createTenant("t-keys", "Again")).rejects.toMatchObject({ code: "TENANT_EXISTS" });
    await expect(stack.admin.createTenant("bad id", "x")).rejects.toMatchObject({ code: "INVALID_ID" });
    const key = await stack.admin.createApiKey("t-keys", "agent");
    expect(key).toMatch(/^ak_[A-Za-z0-9_-]{43}$/);
    expect(await tenantForApiKey(stack.pool, key)).toBe("t-keys");
    expect(await stack.admin.revokeApiKey(key)).toBe(true);
    expect(await stack.admin.revokeApiKey(key)).toBe(false);
    expect(await tenantForApiKey(stack.pool, key)).toBeNull();
    await expect(stack.admin.createApiKey("t-none", "x")).rejects.toMatchObject({ code: "TENANT_NOT_FOUND" });
  });

  it("stores only a hash of each key", async () => {
    await stack.admin.createTenant("t-hash", "Hash Inc.");
    const key = await stack.admin.createApiKey("t-hash", "agent");
    const stored = await stack.pool.query<{ key_hash: string }>("select key_hash from api_keys where tenant_id = 't-hash'");
    expect(stored.rows).toEqual([{ key_hash: hashApiKey(key) }]);
    expect(JSON.stringify(await stack.pool.query("select * from audit_log where tenant_id = 't-hash'"))).not.toContain(key);
    expect(generateApiKey()).not.toBe(generateApiKey());
  });
});

describe("agent registration checks the Safe on-chain", () => {
  const cases: [string, Parameters<Stack["chain"]["setups"]["set"]>[1], RegExp][] = [
    ["2 owners", { owners: owners.slice(0, 2), threshold: 2n, modules: [], nonce: 0n }, /exactly 3 owners/],
    ["threshold 1", { owners, threshold: 1n, modules: [], nonce: 0n }, /threshold must be 2/],
    ["agent not an owner", { owners: [actors.stranger.address, actors.engine.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n }, /agent key must be an owner/],
    ["engine not an owner", { owners: [actors.agent.address, actors.stranger.address, actors.backup.address], threshold: 2n, modules: [], nonce: 0n }, /engine key must be an owner/],
    ["a module enabled", { owners, threshold: 2n, modules: [actors.stranger.address], nonce: 0n }, /no modules/],
  ];

  it.each(cases)("refuses a Safe with %s", async (label, setup, message) => {
    const safe = `0x${Buffer.from(label).toString("hex").padEnd(40, "0").slice(0, 40)}`;
    stack.chain.setups.set(safe, setup);
    await stack.admin.createTenant(`t-${label.replace(/\W/g, "")}`, "x");
    const attempt = stack.admin.registerAgent({ tenantId: `t-${label.replace(/\W/g, "")}`, agentId: "a", safe, agentAddress: actors.agent.address });
    await expect(attempt).rejects.toMatchObject({ code: "UNSAFE_SAFE", message: expect.stringMatching(message) as unknown });
  });

  it("refuses bad input, the engine key as agent, a missing contract and duplicates", async () => {
    await stack.admin.createTenant("t-reg", "Reg Inc.");
    const register = (p: Partial<{ safe: string; agentAddress: string; agentId: string; tenantId: string }>) =>
      stack.admin.registerAgent({ tenantId: "t-reg", agentId: "a", safe: "0x00000000000000000000000000000000000000c1", agentAddress: actors.agent.address, ...p });
    await expect(register({ safe: "0x123" })).rejects.toMatchObject({ code: "INVALID_ADDRESS" });
    await expect(register({ agentId: "bad id" })).rejects.toMatchObject({ code: "INVALID_ID" });
    await expect(register({ agentAddress: actors.engine.address })).rejects.toMatchObject({ code: "UNSAFE_SAFE" });
    await expect(register({})).rejects.toThrow(/No contract/);

    stack.chain.setups.set("0x00000000000000000000000000000000000000c1", { owners, threshold: 2n, modules: [], nonce: 0n });
    await register({});
    await expect(register({})).rejects.toMatchObject({ code: "AGENT_EXISTS" });
    await expect(register({ tenantId: "t-missing" })).rejects.toMatchObject({ code: "TENANT_NOT_FOUND" });
  });
});

describe("policies", () => {
  it("assigns versions, scopes them to the agent, and validates with the core parser", async () => {
    const t = await stack.onboard("t-pol", "a");
    const version = await stack.admin.setPolicy({ tenantId: t.tenantId, agentId: "a", policy: acmePolicy({ version: 99, tenantId: "evil" }), actor: "user-admin" });
    expect(version).toBe(2);
    const stored = await stack.pool.query<{ body: string }>("select body from policies where tenant_id = 't-pol' and version = 2");
    expect(JSON.parse(stored.rows[0]?.body ?? "{}")).toMatchObject({ tenantId: "t-pol", agentId: "a", version: 2 });

    await expect(stack.admin.setPolicy({ tenantId: t.tenantId, agentId: "a", policy: acmePolicy({ perTxCap: "-1" }), actor: "user-admin" })).rejects.toMatchObject({ code: "INVALID_POLICY" });
    await expect(stack.admin.setPolicy({ tenantId: t.tenantId, agentId: "nobody", policy: acmePolicy(), actor: "user-admin" })).rejects.toMatchObject({ code: "AGENT_NOT_FOUND" });
    await expect(stack.admin.setPolicy({ tenantId: t.tenantId, agentId: "a", policy: acmePolicy(), actor: "bad actor" })).rejects.toMatchObject({ code: "INVALID_ID" });
  });
});

describe("configuration", () => {
  const env = {
    DATABASE_URL: "postgres://localhost/x",
    RPC_URL: "https://sepolia.base.org",
    ENGINE_PRIVATE_KEY: `0x${"11".repeat(32)}`,
    GAS_WALLET_PRIVATE_KEY: `0x${"22".repeat(32)}`,
  };

  it("applies defaults and parses lists", () => {
    expect(loadConfig({ ...env, SANCTIONED_ADDRESSES: " 0xabc , ,0xdef" })).toMatchObject({
      chainId: 84532,
      port: 8787,
      maxFeePerGas: 5_000_000_000n,
      sanctioned: ["0xabc", "0xdef"],
    });
  });

  it("names the bad variable without echoing secrets", () => {
    const attempt = () => loadConfig({ ...env, ENGINE_PRIVATE_KEY: "0xsecret-value" });
    expect(attempt).toThrow(/ENGINE_PRIVATE_KEY/);
    expect(attempt).not.toThrow(/secret-value/);
    expect(() => loadConfig({ ...env, CHAIN_ID: "1" })).toThrow(/CHAIN_ID/);
    expect(() => loadConfig({ ...env, GAS_WALLET_PRIVATE_KEY: env.ENGINE_PRIVATE_KEY })).toThrow(/must differ/);
  });

  it("dashboard origin: defaults to localhost; https anywhere; never plain http elsewhere, IPs or paths", () => {
    expect(loadConfig(env)).toMatchObject({ dashboard: { origin: "http://localhost:8787", rpId: "localhost" }, email: null });
    expect(loadConfig({ ...env, DASHBOARD_ORIGIN: "https://console.warden.test/" }).dashboard).toEqual({ origin: "https://console.warden.test", rpId: "console.warden.test" });
    for (const bad of ["http://console.warden.test", "https://127.0.0.1", "http://127.0.0.1:8787", "https://[::1]", "https://x.test/path", "not a url"]) {
      expect(() => loadConfig({ ...env, DASHBOARD_ORIGIN: bad }), bad).toThrow(/DASHBOARD_ORIGIN/);
    }
  });

  it("email: Resend needs both a key and a sender", () => {
    expect(loadConfig({ ...env, RESEND_API_KEY: "re_abc12345xyz", EMAIL_FROM: "Warden <a@warden.test>" }).email).toEqual({
      resendApiKey: "re_abc12345xyz",
      from: "Warden <a@warden.test>",
    });
    expect(() => loadConfig({ ...env, RESEND_API_KEY: "re_abc12345xyz" })).toThrow(/together/);
    expect(() => loadConfig({ ...env, EMAIL_FROM: "a@warden.test" })).toThrow(/together/);
    const leaky = () => loadConfig({ ...env, RESEND_API_KEY: "sk_live_secretvalue" });
    expect(leaky).toThrow(/RESEND_API_KEY/);
    expect(leaky).not.toThrow(/secretvalue/);
  });
});

describe("small pieces", () => {
  it("screens against a fixed list, case-insensitively", async () => {
    const screening = staticListScreening(["0xABCDEF0000000000000000000000000000000000"]);
    expect(await screening.screen("0xabcdef0000000000000000000000000000000000", 5)).toEqual({
      address: "0xabcdef0000000000000000000000000000000000",
      status: "sanctioned",
      provider: "static-list",
      checkedAt: 5,
    });
    expect((await screening.screen(actors.northwind, 5)).status).toBe("clear");
  });

  it("round-trips Safe transactions through JSON", () => {
    const tx = { to: actors.northwind, value: 0n, data: "0x1234" as const, operation: 0, safeTxGas: 1n, baseGas: 2n, gasPrice: 3n, gasToken: actors.northwind, refundReceiver: actors.northwind, nonce: 7n };
    expect(safeTxFromJson(safeTxToJson(tx))).toEqual(tx);
  });
});
