import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Identity } from "../../src/console/identity.js";
import { safePath } from "../../src/console/routes.js";
import { usdc as usdcText, when } from "../../src/console/views.js";
import { createHttpApp } from "../../src/http.js";
import { Browser, firstAdmin, invite } from "../support/console.js";
import { ORIGIN, actors, createStack, signIntent, signSafeTx, usdc, type Stack, type Tenant } from "../support/stack.js";

let stack: Stack;
let tenant: Tenant;
let alice: Browser;

beforeAll(async () => {
  stack = await createStack();
  tenant = await stack.onboard("tenant-pages", "agent-1");
  alice = await firstAdmin(stack, tenant.tenantId);
});
afterAll(async () => {
  await stack.close();
});

describe("security headers and CSRF", () => {
  it("pages carry a strict CSP, a same-origin referrer policy, no framing and no caching", async () => {
    const page = await new Browser(stack).get("/dashboard/login");
    expect(page.status).toBe(200);
    const csp = page.headers.get("content-security-policy") ?? "";
    for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'"]) {
      expect(csp).toContain(directive);
    }
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    expect(page.headers.get("x-frame-options")).toBe("SAMEORIGIN");
    expect(page.headers.get("cache-control")).toBe("no-store");
    expect(page.text).not.toMatch(/<script>|style="|onclick=/);
  });

  it("refuses state changes from another origin, with no origin, or flagged cross-site", async () => {
    const forged = [
      await alice.request("POST", "/dashboard/logout", { origin: "https://evil.example" }),
      await alice.request("POST", "/dashboard/logout", { origin: null }),
      await alice.request("POST", "/dashboard/logout", { headers: { "sec-fetch-site": "cross-site" } }),
      await alice.request("POST", "/dashboard/login/options", { origin: "http://localhost:9999", accept: "application/json" }),
    ];
    for (const reply of forged) expect(reply.status).toBe(403);
    expect(forged[3]?.json().error?.code).toBe("BAD_ORIGIN");
    // Alice is still signed in: the forged sign-out did nothing.
    expect((await alice.get("/dashboard/approvals")).status).toBe(200);
    expect((await alice.request("POST", "/dashboard/login/options", { headers: { "sec-fetch-site": "same-origin" }, accept: "application/json" })).status).toBe(200);
  });

  it("uses the first value when a single-valued field is repeated", async () => {
    const reply = await alice.post("/dashboard/members/invite", { email: ["x@y.test", "z@y.test"], name: "X", roles: "viewer", _stage: ["options", "ignored"] }, "application/json");
    expect(reply.status).toBe(200);
    expect(reply.json()).toHaveProperty("challenge");
  });

  it("caps request bodies at 64 KiB", async () => {
    const reply = await alice.post("/dashboard/members/invite", { name: "x".repeat(70 * 1024) });
    expect(reply.status).toBe(413);
  });

  it("serves its own script and stylesheet", async () => {
    const js = await stack.app.request("/dashboard/assets/app.js");
    expect(js.headers.get("content-type")).toBe("text/javascript; charset=utf-8");
    expect(await js.text()).toContain("navigator.credentials.get");
    const css = await stack.app.request("/dashboard/assets/app.css");
    expect(css.headers.get("content-type")).toBe("text/css; charset=utf-8");
  });
});

describe("navigation and errors", () => {
  it("sends signed-out people to sign-in; the root goes to approvals", async () => {
    const anon = new Browser(stack);
    for (const path of ["/dashboard/approvals", "/dashboard/transactions", "/dashboard/agents", "/dashboard/policies", "/dashboard/members", "/dashboard/notifications", "/dashboard/audit"]) {
      expect((await anon.get(path)).location, path).toBe("/dashboard/login");
    }
    expect((await anon.get("/dashboard")).location).toBe("/dashboard/approvals");
    const post = await anon.post("/dashboard/approvals/x/reject");
    expect(post.status).toBe(401);
    expect(post.text).toContain("Please sign in.");
  });

  it("unknown dashboard pages get an HTML 404; the agent API keeps JSON", async () => {
    const page = await alice.get("/dashboard/nope");
    expect(page.status).toBe(404);
    expect(page.headers.get("content-type")).toMatch(/text\/html/);
    const api = await stack.app.request("/v1/nope");
    expect(api.status).toBe(401);
    expect((await stack.app.request("/nope")).status).toBe(404);
  });

  it("internal errors show nothing internal and never log invitation tokens", async () => {
    const logs: string[] = [];
    const broken = {
      resolveSession: () => Promise.reject(new Error("db down: postgres://user:pw@host")),
      inviteInfo: () => Promise.reject(new TypeError("boom")),
    } as unknown as Identity;
    const app = createHttpApp({
      pool: stack.pool,
      service: stack.service,
      onboarding: stack.onboarding,
      console: { pool: stack.pool, engine: stack.engine, service: stack.service, identity: broken, policyChanges: stack.policyChanges, onboarding: stack.onboarding, sanctions: stack.sanctions, origin: ORIGIN, chainId: 84532, now: () => stack.clock.now },
      log: (line) => logs.push(line),
    });
    const html = await app.request("/dashboard/approvals");
    expect(html.status).toBe(500);
    const body = await html.text();
    expect(body).toContain("Internal error.");
    expect(body).not.toContain("postgres://");
    const json = await app.request("/dashboard/approvals", { headers: { accept: "application/json" } });
    expect(await json.json()).toEqual({ error: { code: "INTERNAL", message: "Internal error." } });
    await app.request("/dashboard/invite/SECRET-TOKEN-VALUE");
    expect(logs.at(-1)).toBe("[api] GET /dashboard/invite/:token failed: TypeError: boom");
    expect(logs.join("\n")).not.toContain("SECRET-TOKEN-VALUE");
    expect(safePath("/v1/intents/x")).toBe("/v1/intents/x");
  });

  it("an app without a console has no dashboard", async () => {
    const app = createHttpApp({ pool: stack.pool, service: stack.service, onboarding: stack.onboarding, log: () => undefined });
    const reply = await app.request("/dashboard/login");
    expect(reply.status).toBe(404);
    expect(await reply.json()).toEqual({ error: { code: "NOT_FOUND", message: "No such route." } });
  });

  it("flash messages come from a fixed list only", async () => {
    expect((await alice.get("/dashboard/approvals?ok=rejected")).text).toContain("Payment rejected.");
    const page = await alice.get("/dashboard/approvals?ok=%3Cscript%3Ealert(1)%3C%2Fscript%3E");
    expect(page.text).not.toContain("alert(1)");
    expect(page.text).not.toContain('class="flash"');
  });
});

describe("pages", () => {
  it("escape everything people and agents control", async () => {
    const mallory = await invite(stack, alice, { email: "mallory@acme.test", name: '<script>alert("x")</script>', roles: ["viewer"] });
    const members = await alice.get("/dashboard/members");
    expect(members.text).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    expect(members.text).not.toContain('<script>alert("x")</script>');
    const notices = await mallory.get("/dashboard/notifications");
    expect(notices.text).not.toContain("<script>alert");
    expect(notices.text).toContain("Invitation sent to mallory@acme.test");
  });

  it("transactions: list, detail with evidence and explorer links, and 404s", async () => {
    const empty = await alice.get("/dashboard/transactions");
    expect(empty.text).toContain("No payment intents yet.");
    const view = await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-p1", to: actors.northwind, amount: usdc(4_200) }));
    await stack.call("POST", "/v1/intents/inv-p1/signature", tenant.apiKey, await signSafeTx(view.body));
    await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-p2", to: actors.unknown, amount: usdc(10) }));
    const awaiting = await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-p3", to: actors.contoso, amount: usdc(20) }));
    stack.chain.failNextSend = true;
    await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-p4", to: actors.contoso, amount: usdc(30) }));

    const list = await alice.get("/dashboard/transactions");
    expect(list.text).toContain("inv-p1");
    expect(list.text).toContain('class="badge executed"');
    expect(list.text).toContain('class="badge rejected"');
    expect(list.text).toContain("DESTINATION_NOT_WHITELISTED");

    const executed = await alice.get("/dashboard/transactions/inv-p1");
    expect(executed.text).toContain("https://sepolia.basescan.org/tx/0x");
    expect(executed.text).toContain("decision");
    expect(executed.text).toContain("cosigned");
    expect(executed.text).toContain("4,200 USDC");

    expect((await alice.get("/dashboard/transactions/inv-p3")).text).toContain(awaiting.body.signing?.safeTxHash as string);
    const p4 = await stack.call("GET", "/v1/intents/inv-p4", tenant.apiKey);
    await stack.call("POST", "/v1/intents/inv-p4/signature", tenant.apiKey, await signSafeTx(p4.body));
    const broadcasting = await alice.get("/dashboard/transactions/inv-p4");
    expect(broadcasting.text).toContain("not sent yet");
    expect(broadcasting.text).toContain("last error: HttpRequestError");
    await stack.call("POST", "/v1/intents/inv-p4/broadcast", tenant.apiKey);

    expect((await alice.get("/dashboard/transactions/nope")).status).toBe(404);
    expect((await alice.get("/dashboard/transactions/bad%20id")).status).toBe(404);

    // Without a known explorer, hashes show as text.
    const app = createHttpApp({
      pool: stack.pool,
      service: stack.service,
      onboarding: stack.onboarding,
      console: { pool: stack.pool, engine: stack.engine, service: stack.service, identity: stack.identity, policyChanges: stack.policyChanges, onboarding: stack.onboarding, sanctions: stack.sanctions, origin: ORIGIN, chainId: 1, now: () => stack.clock.now },
    });
    const plain = await app.request("/dashboard/transactions/inv-p1", { headers: { cookie: `__Host-session=${alice.cookie ?? ""}` } });
    const text = await plain.text();
    expect(text).not.toContain("basescan");
    const agents = await app.request("/dashboard/agents", { headers: { cookie: `__Host-session=${alice.cookie ?? ""}` } });
    expect(await agents.text()).not.toContain("basescan");
    expect(text).toMatch(/<span class="mono">0x[0-9a-f]{64}<\/span> in block/);
    // Sent but unconfirmed: the broadcast hash is shown.
    stack.chain.stallNextConfirm = true;
    const p5 = await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: "inv-p5", to: actors.contoso, amount: usdc(40) }));
    await stack.call("POST", "/v1/intents/inv-p5/signature", tenant.apiKey, await signSafeTx(p5.body));
    const pending = await app.request("/dashboard/transactions/inv-p5", { headers: { cookie: `__Host-session=${alice.cookie ?? ""}` } });
    expect(await pending.text()).toMatch(/Broadcast<\/dt><dd><span class="mono">0x/);
    expect((await alice.get("/dashboard/transactions/inv-p5")).text).toContain("https://sepolia.basescan.org/tx/0x");
  });

  it("approval queue: expiry per agent policy; detail pages show approvals and reasons", async () => {
    for (const id of ["inv-h1", "inv-h2"]) {
      await stack.call("POST", "/v1/intents", tenant.apiKey, await signIntent(stack, tenant, { intentId: id, to: actors.contoso, amount: usdc(15_000) }));
    }
    await stack.pool.query(
      `insert into agents (tenant_id, agent_id, chain_id, safe, agent_address, created_ms)
       values ($1, 'agent-bare', 84532, '0x00000000000000000000000000000000000000ab', $2, 0)`,
      [tenant.tenantId, actors.agent.address.toLowerCase()],
    );
    await stack.pool.query(
      `insert into intents (tenant_id, intent_id, agent_id, intent_hash, signed_intent, decision_fields, token, to_address, amount,
                            submitted_ms, status, last_decision, updated_ms)
       values ($1, 'inv-bare', 'agent-bare', 'h', '{}', '{}', 't', 'x', 1, $2, 'held', '{"outcome":"hold","reasons":[],"fingerprint":null,"policyVersion":null}', $2)`,
      [tenant.tenantId, stack.clock.now],
    );
    const page = await alice.get("/dashboard/approvals");
    expect(page.text).toContain("inv-h1");
    expect(page.text).toContain("inv-h2");
    expect(page.text).toContain(`expires ${when(stack.clock.now + 24 * 60 * 60_000)}`);
    expect(page.text).toContain("expires —");
    await alice.post("/dashboard/approvals/inv-bare/reject");

    await alice.stepUp("/dashboard/approvals/inv-h1/approve");
    const approved = await alice.get("/dashboard/transactions/inv-h1");
    expect(approved.text).toMatch(/Approval<\/dt><dd>mem_[A-Za-z0-9_-]+ at /);
    const rejected = await alice.get("/dashboard/transactions/inv-p2");
    expect(rejected.text).toContain("DESTINATION_NOT_WHITELISTED: ");
  });

  it("audit page verifies the chain, and shows a break", async () => {
    const ok = await alice.get("/dashboard/audit");
    expect(ok.text).toMatch(/Chain verified: \d+ entries/);
    // Inserts are allowed (appends); a forged one breaks the chain.
    await stack.pool.query(
      `insert into audit_log (tenant_id, seq, kind, intent_id, created_ms, body, prev_hash, hash)
       select tenant_id, seq + 1, 'decision', null, 0, '{}', hash, repeat('0', 64) from audit_log where tenant_id = $1 order by seq desc limit 1`,
      [tenant.tenantId],
    );
    const broken = await alice.get("/dashboard/audit");
    expect(broken.text).toMatch(/Chain broken at entry #\d+: hash does not match/);
  });

  it("notifications show delivery state", async () => {
    await stack.pool.query("update notifications set attempts = 3, status = 'failed' where tenant_id = $1 and id = (select max(id) from notifications where tenant_id = $1)", [tenant.tenantId]);
    const page = await alice.get("/dashboard/notifications");
    expect(page.text).toContain("3 attempts");
    expect(page.text).toContain('class="badge failed"');
  });

  it("empty states", async () => {
    const t = await stack.admin.createTenant("tenant-empty", "Empty Inc.").then(() => "tenant-empty");
    const admin = await firstAdmin(stack, t, "e@empty.test", "Eve");
    expect((await admin.get("/dashboard/policies")).text).toContain("No agents registered yet.");
    expect((await admin.get("/dashboard/approvals")).text).toContain("Nothing waiting for approval.");
    await stack.pool.query("delete from notifications where tenant_id = $1", [t]);
    expect((await admin.get("/dashboard/notifications")).text).toContain("No notifications yet.");
  });

  it("formats amounts and times for people", () => {
    expect(usdcText("1250500000")).toBe("1,250.5 USDC");
    expect(when(null)).toBe("—");
    expect(when(0)).toBe("1970-01-01 00:00:00 UTC");
  });
});
