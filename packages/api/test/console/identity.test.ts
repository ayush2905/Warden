import type { PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { readAudit } from "../../src/audit.js";
import { CHALLENGE_TTL_MS, INVITE_TTL_MS, SESSION_IDLE_MS, SESSION_MAX_MS } from "../../src/console/identity.js";
import { SoftAuthenticator } from "../support/authenticator.js";
import { Browser, firstAdmin, invitationLinkFor, invite } from "../support/console.js";
import { ORIGIN, createStack, type Stack } from "../support/stack.js";

let stack: Stack;
let n = 0;
/** A fresh tenant per test, so tests don't share members. */
async function tenant() {
  n += 1;
  return stack.onboard(`tenant-id-${String(n)}`, "agent-1");
}

beforeAll(async () => {
  stack = await createStack();
});
afterAll(async () => {
  await stack.close();
});

describe("first admin and invitations", () => {
  it("the operator's link creates a passkey, activates the member and signs them in", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    expect(alice.cookie).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const page = await alice.get("/dashboard/members");
    expect(page.status).toBe(200);
    expect(page.text).toContain("alice@acme.test");
    expect(page.text).toContain("admin, approver");
    const kinds = (await readAudit(stack.pool, t.tenantId)).map((e) => e.kind);
    expect(kinds).toEqual(expect.arrayContaining(["member_invited", "member_activated"]));
  });

  it("the session cookie is __Host-, HttpOnly, Secure and SameSite=Strict", async () => {
    const t = await tenant();
    const { inviteUrl } = await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    const browser = new Browser(stack);
    const path = new URL(inviteUrl).pathname;
    const options = await browser.postJson(`${path}/options`);
    const finish = await stack.app.request(`${path}/finish`, {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      body: JSON.stringify(browser.authenticator.create(options.json())),
    });
    const cookie = finish.headers.get("set-cookie") ?? "";
    expect(cookie).toMatch(/^__Host-session=/);
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/Secure/);
    expect(cookie).toMatch(/SameSite=Strict/);
    expect(cookie).toMatch(/Path=\//);
    expect(cookie).not.toMatch(/Domain=/);
  });

  it("accepts authenticators that don't report transports", async () => {
    const t = await tenant();
    const { inviteUrl } = await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    expect((await new Browser(stack).acceptInvite(inviteUrl, { noTransports: true })).status).toBe(200);
    const row = await stack.pool.query<{ transports: string[] }>("select transports from passkeys where tenant_id = $1", [t.tenantId]);
    expect(row.rows[0]?.transports).toEqual([]);
  });

  it("only the first member comes from the operator", async () => {
    const t = await tenant();
    await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    await expect(stack.identity.createFirstAdmin(t.tenantId, { email: "b@x.test", name: "B" })).rejects.toMatchObject({ code: "TENANT_HAS_MEMBERS" });
    await expect(stack.identity.createFirstAdmin("tenant-nope", { email: "b@x.test", name: "B" })).rejects.toMatchObject({ code: "TENANT_NOT_FOUND" });
    await expect(stack.identity.createFirstAdmin(t.tenantId, { email: "not-an-email", name: "B" })).rejects.toMatchObject({ code: "INVALID_MEMBER" });
  });

  it("an invitation link works once, and not after 72 hours", async () => {
    const t = await tenant();
    const { inviteUrl } = await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    const page = await new Browser(stack).get(new URL(inviteUrl).pathname);
    expect(page.status).toBe(200);
    expect(page.text).toContain("Create passkey");
    expect((await new Browser(stack).acceptInvite(inviteUrl)).status).toBe(200);
    const again = await new Browser(stack).acceptInvite(inviteUrl);
    expect(again.status).toBe(404);
    expect(again.json().error?.code).toBe("INVITE_INVALID");

    const t2 = await tenant();
    const late = await stack.identity.createFirstAdmin(t2.tenantId, { email: "a@x.test", name: "A" });
    stack.clock.now += INVITE_TTL_MS + 1;
    expect((await new Browser(stack).acceptInvite(late.inviteUrl)).status).toBe(404);
    const html = await new Browser(stack).get(new URL(late.inviteUrl).pathname);
    expect(html.status).toBe(404);
    expect(html.text).toContain("invalid, expired or already used");
  });

  it("refuses a registration with the wrong origin, without user verification, or for someone else's challenge", async () => {
    const t = await tenant();
    const { inviteUrl } = await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    for (const tamper of [{ origin: "https://evil.example" }, { userVerified: false }, { type: "webauthn.get" }]) {
      const reply = await new Browser(stack).acceptInvite(inviteUrl, tamper);
      expect(reply.status).toBe(401);
      expect(reply.json().error?.code).toBe("PASSKEY_INVALID");
    }
    // A challenge issued for another invitation can't complete this one.
    const t2 = await tenant();
    const other = await stack.identity.createFirstAdmin(t2.tenantId, { email: "b@x.test", name: "B" });
    const browser = new Browser(stack);
    const options = await browser.postJson(`${new URL(other.inviteUrl).pathname}/options`);
    const response = browser.authenticator.create(options.json());
    const reply = await browser.postJson(`${new URL(inviteUrl).pathname}/finish`, response);
    expect(reply.json().error?.code).toBe("CHALLENGE_INVALID");
    // The invitation still works afterwards.
    expect((await new Browser(stack).acceptInvite(inviteUrl)).status).toBe(200);
  });

  it("refuses malformed or replayed registration responses", async () => {
    const t = await tenant();
    const { inviteUrl } = await stack.identity.createFirstAdmin(t.tenantId, { email: "a@x.test", name: "A" });
    const path = new URL(inviteUrl).pathname;
    const browser = new Browser(stack);
    expect((await browser.postJson(`${path}/finish`, { id: "x" })).json().error?.code).toBe("PASSKEY_MALFORMED");
    expect((await browser.postJson(`${path}/finish`, "{not json")).json().error?.code).toBe("INVALID_JSON");
    const options = await browser.postJson(`${path}/options`);
    const good = browser.authenticator.create(options.json());
    const garbled = { ...good, response: { ...good.response, clientDataJSON: Buffer.from("not json").toString("base64url") } };
    expect((await browser.postJson(`${path}/finish`, garbled)).json().error?.code).toBe("PASSKEY_INVALID");
    const noChallenge = { ...good, response: { ...good.response, clientDataJSON: Buffer.from("{}").toString("base64url") } };
    expect((await browser.postJson(`${path}/finish`, noChallenge)).json().error?.code).toBe("PASSKEY_INVALID");
    // An expired challenge.
    stack.clock.now += CHALLENGE_TTL_MS + 1;
    expect((await browser.postJson(`${path}/finish`, good)).json().error?.code).toBe("CHALLENGE_INVALID");
  });

  it("refuses a passkey that is already registered", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    await alice.stepUp("/dashboard/members/invite", { email: "bob@x.test", name: "Bob", roles: ["viewer"] });
    const link = await invitationLinkFor(stack, "bob@x.test");
    const bob = new Browser(stack);
    const path = new URL(link).pathname;
    const options = await bob.postJson(`${path}/options`);
    // An authenticator that reports Alice's credential id inside its signed data.
    const stolenId = alice.authenticator.credentials[0]?.id as Buffer;
    const reply = await bob.postJson(`${path}/finish`, bob.authenticator.create(options.json(), { credentialId: stolenId }));
    expect(reply.json().error?.code).toBe("PASSKEY_EXISTS");
    // Nothing was half-applied: Bob is still invited and his link still works.
    expect((await new Browser(stack).acceptInvite(link)).status).toBe(200);
  });
});

describe("passkey sign-in", () => {
  it("signs in with a discoverable passkey and records it", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    alice.cookie = null;
    expect((await alice.get("/dashboard/approvals")).location).toBe("/dashboard/login");
    const login = await alice.login();
    expect(login.status).toBe(200);
    expect(alice.cookie).not.toBeNull();
    expect((await alice.get("/dashboard/approvals")).status).toBe(200);
    expect((await readAudit(stack.pool, t.tenantId)).at(-1)?.kind).toBe("member_login");
  });

  it("refuses a wrong origin, no user verification, a stale counter, a wrong user handle and unknown passkeys", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const credential = alice.authenticator.credentials[0];
    for (const tamper of [{ origin: "https://evil.example" }, { userVerified: false }, { userHandle: "AAAA" }]) {
      const reply = await new Browser(stack, alice.authenticator).login(tamper);
      expect(reply.status).toBe(401);
      expect(reply.json().error?.code).toBe("PASSKEY_INVALID");
    }
    expect((await new Browser(stack, alice.authenticator).login()).status).toBe(200);
    // A cloned authenticator replays an old counter value.
    const replay = await new Browser(stack, alice.authenticator).login({ counter: 1 });
    expect(replay.status).toBe(401);
    expect(credential).toBeDefined();
    // A passkey we never registered.
    const stranger = new SoftAuthenticator(ORIGIN);
    stranger.create({ challenge: "AAAA", rp: { id: "localhost", name: "x" }, user: { id: "AAAA", name: "x", displayName: "x" }, pubKeyCredParams: [] });
    const unknown = await new Browser(stack, stranger).login();
    expect(unknown.json().error?.code).toBe("PASSKEY_INVALID");
  });

  it("a login challenge can't be used twice, or after it expires, or for a step-up", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const browser = new Browser(stack, alice.authenticator);
    const options = (await browser.postJson("/dashboard/login/options")).json<PublicKeyCredentialRequestOptionsJSON>();
    const assertion = alice.authenticator.get(options);
    expect((await browser.postJson("/dashboard/login/finish", assertion)).status).toBe(200);
    expect((await browser.postJson("/dashboard/login/finish", assertion)).json().error?.code).toBe("CHALLENGE_INVALID");
    const late = (await browser.postJson("/dashboard/login/options")).json<PublicKeyCredentialRequestOptionsJSON>();
    stack.clock.now += CHALLENGE_TTL_MS + 1;
    expect((await browser.postJson("/dashboard/login/finish", alice.authenticator.get(late))).json().error?.code).toBe("CHALLENGE_INVALID");
    expect((await browser.postJson("/dashboard/login/finish", { id: 1 })).json().error?.code).toBe("PASSKEY_MALFORMED");
  });
});

describe("sessions", () => {
  it("expire after 30 minutes idle and after 12 hours in all", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    stack.clock.now += SESSION_IDLE_MS - 1_000;
    expect((await alice.get("/dashboard/approvals")).status).toBe(200);
    stack.clock.now += SESSION_IDLE_MS + 1;
    expect((await alice.get("/dashboard/approvals")).status).toBe(303);

    await alice.login();
    for (let elapsed = 0; elapsed < SESSION_MAX_MS; elapsed += SESSION_IDLE_MS - 60_000) {
      stack.clock.now += SESSION_IDLE_MS - 60_000;
      await alice.get("/dashboard/approvals");
    }
    expect((await alice.get("/dashboard/approvals")).status).toBe(303);
  });

  it("sign-out ends the session on the server, not just the cookie", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const token = alice.cookie;
    const out = await alice.post("/dashboard/logout");
    expect(out.status).toBe(303);
    expect(out.location).toBe("/dashboard/login");
    expect(alice.cookie).toBeNull();
    alice.cookie = token;
    expect((await alice.get("/dashboard/approvals")).status).toBe(303);
    // Signing out without a session is harmless.
    expect((await new Browser(stack).post("/dashboard/logout")).status).toBe(303);
  });

  it("ignores malformed cookies", async () => {
    const browser = new Browser(stack);
    browser.cookie = "not a token";
    expect((await browser.get("/dashboard/approvals")).status).toBe(303);
    const json = await browser.request("GET", "/dashboard/approvals", { accept: "application/json" });
    expect(json.status).toBe(401);
    expect(json.json().error?.code).toBe("LOGIN_REQUIRED");
  });
});

describe("members", () => {
  it("an admin invites with a passkey; everyone hears about it; the invitee joins", async () => {
    const t = await tenant();
    await stack.admin.setSecurityContact(t.tenantId, "Security@Acme.test");
    const alice = await firstAdmin(stack, t.tenantId);
    const bob = await invite(stack, alice, { email: "bob@acme.test", name: "Bob", roles: ["viewer"] });
    expect((await bob.get("/dashboard/transactions")).status).toBe(200);
    const notices = await stack.pool.query<{ recipient: string; summary: string; body: string | null; status: string }>(
      "select recipient, summary, body, status from notifications where tenant_id = $1 order by id",
      [t.tenantId],
    );
    const recipients = notices.rows.map((r) => r.recipient);
    expect(recipients).toEqual(expect.arrayContaining(["bob@acme.test", "alice@acme.test", "security@acme.test"]));
    // Delivered bodies are cleared, so the invitation link no longer sits in the database.
    expect(notices.rows.every((r) => r.status === "sent" && r.body === null)).toBe(true);
    // The dashboard summary never contains the link.
    expect(notices.rows.some((r) => r.summary.includes("/invite/"))).toBe(false);
    const audit = await readAudit(stack.pool, t.tenantId);
    const invited = audit.filter((e) => e.kind === "member_invited").at(-1);
    expect(JSON.parse(invited?.body ?? "{}")).toMatchObject({ email: "bob@acme.test", roles: ["viewer"], stepUp: { action: { type: "invite_member" } } });
  });

  it("refuses invalid or duplicate invitations", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const bad = await alice.stepUp("/dashboard/members/invite", { email: "nope", name: "X", roles: ["viewer"] });
    expect(bad.status).toBe(400);
    expect(bad.text).toContain("Invalid email, name or roles.");
    expect((await alice.stepUp("/dashboard/members/invite", { email: "b@x.test", name: "B", roles: ["root"] })).status).toBe(400);
    expect((await alice.stepUp("/dashboard/members/invite", { email: "b@x.test", name: "B\u0007", roles: ["viewer"] })).status).toBe(400);
    expect((await alice.stepUp("/dashboard/members/invite", { email: "ALICE@acme.test", name: "Alice 2", roles: ["viewer"] })).status).toBe(409);
    expect((await alice.stepUp("/dashboard/members/invite", { email: "c@x.test", name: "C" })).status).toBe(400);
    // A file where a text field belongs is treated as empty.
    const multipart = new FormData();
    multipart.set("email", new File(["x"], "x.txt"));
    multipart.set("name", "Dee");
    multipart.set("roles", "viewer");
    multipart.set("_stage", "options");
    const reply = await stack.app.request("/dashboard/members/invite", {
      method: "POST",
      headers: { origin: ORIGIN, cookie: `__Host-session=${alice.cookie ?? ""}`, accept: "application/json" },
      body: multipart,
    });
    // Refused before the passkey prompt, as JSON for the page script to show.
    expect(reply.status).toBe(400);
    expect(await reply.json()).toMatchObject({ error: { code: "INVALID_MEMBER" } });
  });

  it("removing a member ends their sessions and passkeys at once; the last admin stays", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const bob = await invite(stack, alice, { email: "bob@acme.test", name: "Bob", roles: ["admin"] });
    const bobId = (await stack.identity.listMembers(t.tenantId)).find((m) => m.email === "bob@acme.test")?.member_id as string;
    const removed = await alice.stepUp(`/dashboard/members/${bobId}/remove`);
    expect(removed.location).toBe("/dashboard/members?ok=removed");
    expect((await bob.get("/dashboard/approvals")).status).toBe(303);
    expect((await new Browser(stack, bob.authenticator).login()).status).toBe(401);
    expect((await alice.stepUp(`/dashboard/members/${bobId}/remove`)).status).toBe(404);

    const aliceId = (await stack.identity.listMembers(t.tenantId)).find((m) => m.email === "alice@acme.test")?.member_id as string;
    const carol = await invite(stack, alice, { email: "carol@acme.test", name: "Carol", roles: ["admin"] });
    // Alice is removed by Carol; then Carol is the last admin and can't be removed by anyone.
    expect((await carol.stepUp(`/dashboard/members/${aliceId}/remove`)).status).toBe(303);
    const carolId = (await stack.identity.listMembers(t.tenantId)).find((m) => m.email === "carol@acme.test")?.member_id as string;
    await expect(
      stack.identity.removeMember(
        { tenantId: t.tenantId, tenantName: "x", memberId: "someone", name: "x", email: "x@x.test", roles: ["admin"], credentialId: "x" },
        carolId,
        {} as never,
      ),
    ).rejects.toMatchObject({ code: "LAST_ADMIN" });
  });

  it("an invited member who hasn't joined yet can be removed, which kills their link", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    await alice.stepUp("/dashboard/members/invite", { email: "dan@acme.test", name: "Dan", roles: ["viewer"] });
    const link = await invitationLinkFor(stack, "dan@acme.test");
    const dan = (await stack.identity.listMembers(t.tenantId)).find((m) => m.email === "dan@acme.test");
    expect(dan?.status).toBe("invited");
    expect((await alice.stepUp(`/dashboard/members/${dan?.member_id ?? ""}/remove`)).status).toBe(303);
    expect((await new Browser(stack).acceptInvite(link)).status).toBe(404);
  });

  it("non-admins can't invite or remove, even calling the backend directly", async () => {
    const t = await tenant();
    const alice = await firstAdmin(stack, t.tenantId);
    const vera = await invite(stack, alice, { email: "vera@acme.test", name: "Vera", roles: ["viewer", "approver"] });
    expect((await vera.stepUp("/dashboard/members/invite", { email: "x@x.test", name: "X", roles: ["admin"] })).status).toBe(403);
    const session = { tenantId: t.tenantId, tenantName: "x", memberId: "m", name: "x", email: "x@x.test", roles: ["approver" as const], credentialId: "c" };
    await expect(stack.identity.invite(session, {}, {} as never)).rejects.toMatchObject({ code: "FORBIDDEN" });
    await expect(stack.identity.removeMember(session, "m", {} as never)).rejects.toMatchObject({ code: "FORBIDDEN" });
    const page = await vera.get("/dashboard/members");
    expect(page.text).not.toContain("Invite someone");
  });

  it("looks members up", async () => {
    const t = await tenant();
    await firstAdmin(stack, t.tenantId);
    const [alice] = await stack.identity.listMembers(t.tenantId);
    expect(await stack.identity.member(t.tenantId, alice?.member_id as string)).toMatchObject({ email: "alice@acme.test" });
    expect(await stack.identity.member(t.tenantId, "nobody")).toBeNull();
  });
});
