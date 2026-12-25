import type { PublicKeyCredentialCreationOptionsJSON, PublicKeyCredentialRequestOptionsJSON } from "@simplewebauthn/server";
import { SoftAuthenticator } from "./authenticator.js";
import { ORIGIN, type Stack } from "./stack.js";

/**
 * A person at a browser: a cookie jar, an Origin header, and a passkey authenticator.
 * Requests go through the real Hono app, so cookies, CSRF checks and headers are real.
 */
export interface Reply {
  readonly status: number;
  readonly headers: Headers;
  readonly text: string;
  readonly location: string | null;
  // eslint-disable-next-line @typescript-eslint/no-unnecessary-type-parameters -- test helper: the caller states the expected shape
  json<T = Record<string, unknown> & { error?: { code: string; message: string } }>(): T;
}

type Fields = Record<string, string | readonly string[]>;

export class Browser {
  cookie: string | null = null;

  constructor(
    readonly stack: Stack,
    readonly authenticator = new SoftAuthenticator(ORIGIN),
  ) {}

  async request(method: string, path: string, options: { form?: Fields; json?: unknown; accept?: string; origin?: string | null; headers?: Record<string, string> } = {}): Promise<Reply> {
    const headers: Record<string, string> = { ...options.headers };
    if (method !== "GET" && options.origin !== null) headers["origin"] = options.origin ?? ORIGIN;
    if (this.cookie !== null) headers["cookie"] = `__Host-session=${this.cookie}`;
    if (options.accept !== undefined) headers["accept"] = options.accept;
    const init: RequestInit = { method, headers };
    if (options.form !== undefined) {
      const body = new URLSearchParams();
      for (const [key, value] of Object.entries(options.form)) {
        for (const v of typeof value === "string" ? [value] : value) body.append(key, v);
      }
      headers["content-type"] = "application/x-www-form-urlencoded";
      init.body = body.toString();
    } else if (options.json !== undefined) {
      headers["content-type"] = "application/json";
      headers["accept"] ??= "application/json";
      init.body = typeof options.json === "string" ? options.json : JSON.stringify(options.json);
    }
    const response = await this.stack.app.request(path, init);
    const setCookie = response.headers.get("set-cookie");
    if (setCookie !== null) {
      const match = /__Host-session=([^;]*)/.exec(setCookie);
      if (match !== null) this.cookie = match[1] === "" || /Max-Age=0/i.test(setCookie) ? null : (match[1] as string);
    }
    const text = await response.text();
    return { status: response.status, headers: response.headers, text, location: response.headers.get("location"), json: () => JSON.parse(text) as never };
  }

  get(path: string) {
    return this.request("GET", path);
  }
  post(path: string, form: Fields = {}, accept?: string) {
    return this.request("POST", path, accept === undefined ? { form } : { form, accept });
  }
  postJson(path: string, json: unknown = {}) {
    return this.request("POST", path, { json });
  }

  /** Opens an invitation link and creates a passkey: the member is active and signed in. */
  async acceptInvite(url: string, tamper: Parameters<SoftAuthenticator["create"]>[1] = {}): Promise<Reply> {
    const path = new URL(url).pathname;
    const options = await this.postJson(`${path}/options`);
    if (options.status !== 200) return options;
    return this.postJson(`${path}/finish`, this.authenticator.create(options.json<PublicKeyCredentialCreationOptionsJSON>(), tamper));
  }

  async login(tamper: Parameters<SoftAuthenticator["get"]>[1] = {}): Promise<Reply> {
    const options = await this.postJson("/dashboard/login/options");
    return this.postJson("/dashboard/login/finish", this.authenticator.get(options.json<PublicKeyCredentialRequestOptionsJSON>(), tamper));
  }

  /** The step-up dance the page script does: options for this form, passkey, submit with the assertion. */
  async stepUp(path: string, fields: Fields = {}, tamper: Parameters<SoftAuthenticator["get"]>[1] = {}): Promise<Reply> {
    const options = await this.post(path, { ...fields, _stage: "options" }, "application/json");
    if (options.status !== 200) return options;
    const assertion = this.authenticator.get(options.json<PublicKeyCredentialRequestOptionsJSON>(), tamper);
    return this.post(path, { ...fields, assertion: JSON.stringify(assertion) });
  }

  /** Just the options stage, for tests that tamper with the second stage. */
  async stepUpOptions(path: string, fields: Fields = {}): Promise<PublicKeyCredentialRequestOptionsJSON> {
    const reply = await this.post(path, { ...fields, _stage: "options" }, "application/json");
    if (reply.status !== 200) throw new Error(`step-up options failed: ${String(reply.status)} ${reply.text}`);
    return reply.json<PublicKeyCredentialRequestOptionsJSON>();
  }
}

/** Delivers queued emails and returns the invitation link sent to `email`. */
export async function invitationLinkFor(stack: Stack, email: string): Promise<string> {
  await stack.sweeper.runOnce();
  const message = stack.emails.filter((m) => m.to === email && m.subject.includes("invited to")).at(-1);
  const link = message === undefined ? null : /(http:\/\/\S+\/dashboard\/invite\/\S+)/.exec(message.text)?.[1];
  if (link == null) throw new Error(`no invitation email for ${email}`);
  return link;
}

/** Alice: the tenant's first admin (admin + approver), signed in with her passkey. */
export async function firstAdmin(stack: Stack, tenantId: string, email = "alice@acme.test", name = "Alice") {
  const { inviteUrl } = await stack.identity.createFirstAdmin(tenantId, { email, name });
  const browser = new Browser(stack);
  const reply = await browser.acceptInvite(inviteUrl);
  if (reply.status !== 200) throw new Error(`invite failed: ${reply.text}`);
  return browser;
}

/** An admin invites someone, who accepts: returns their signed-in browser. */
export async function invite(stack: Stack, admin: Browser, person: { email: string; name: string; roles: readonly string[] }) {
  const reply = await admin.stepUp("/dashboard/members/invite", { email: person.email, name: person.name, roles: person.roles });
  if (reply.status !== 303) throw new Error(`invite failed: ${String(reply.status)} ${reply.text}`);
  const browser = new Browser(stack);
  const accepted = await browser.acceptInvite(await invitationLinkFor(stack, person.email));
  if (accepted.status !== 200) throw new Error(`accept failed: ${accepted.text}`);
  return browser;
}

/** The policy form as the dashboard posts it, in whole USDC. */
export function policyForm(overrides: Partial<Record<"perTxCap" | "rolling24hCap" | "approvalThreshold" | "holdTtlHours" | "whitelist", string>> = {}) {
  return { perTxCap: "50000", rolling24hCap: "100000", approvalThreshold: "10000", holdTtlHours: "24", whitelist: "", ...overrides };
}

/** Delivers whatever earlier tests queued, then empties the mailbox. */
export async function clearMailbox(stack: Stack): Promise<void> {
  await stack.sweeper.runOnce();
  stack.emails.length = 0;
}

/**
 * Runs `action` right after the first query starting with `sqlPrefix` returns: simulates
 * someone acting between a sweeper's read and its write. Returns a restore function.
 */
export function afterQuery(stack: Stack, sqlPrefix: string, action: () => Promise<unknown>): () => void {
  const pool = stack.pool as unknown as { query: (...args: unknown[]) => Promise<unknown> };
  const original = pool.query.bind(pool);
  pool.query = async (...args: unknown[]) => {
    const result = await original(...args);
    if (typeof args[0] === "string" && args[0].startsWith(sqlPrefix)) {
      pool.query = original;
      await action();
    }
    return result;
  };
  return () => {
    pool.query = original;
  };
}
