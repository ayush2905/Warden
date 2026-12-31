import type { Engine } from "@agent-compliance/core";
import type { Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { secureHeaders } from "hono/secure-headers";
import type { Pool } from "pg";
import { isAddress, parseUnits } from "viem";
import { readAudit, verifyAuditChain } from "../audit.js";
import { ApiError } from "../errors.js";
import type { Sanctions } from "../sanctions-list.js";
import { toView, type PaymentService } from "../service.js";
import { loadIntent, type IntentRow } from "../store.js";
import { APP_CSS, APP_JS } from "./assets.js";
import { SESSION_MAX_MS, parseInvite, requireRole, type Identity, type Session, type StepUpEvidence } from "./identity.js";
import { parseAgentProposal, type Onboarding } from "./onboarding.js";
import { MAX_WHITELIST_IN_DASHBOARD, latestPolicy, type PolicyChanges, type PolicyFields, type StoredPolicy } from "./policy-changes.js";
import {
  USDC_DECIMALS,
  agentsPage,
  approvalsPage,
  auditPage,
  errorPage,
  invitePage,
  loginPage,
  membersPage,
  notificationsPage,
  policiesPage,
  transactionPage,
  transactionsPage,
} from "./views.js";

export interface ConsoleDeps {
  readonly pool: Pool;
  readonly engine: Engine;
  readonly service: PaymentService;
  readonly identity: Identity;
  readonly policyChanges: PolicyChanges;
  readonly onboarding: Onboarding;
  readonly sanctions: Pick<Sanctions, "status">;
  /** The dashboard origin. Every state-changing request must come from it. */
  readonly origin: string;
  readonly chainId: number;
  readonly now: () => number;
}

/** __Host- prefix: Secure, Path=/, no Domain, so no other site or subdomain can set or read it. */
const COOKIE = "session";
const EXPLORERS: Readonly<Record<number, string>> = { 84532: "https://sepolia.basescan.org" };

/** Fixed messages only: a query parameter never puts free text on the page. */
const FLASH: Readonly<Record<string, string>> = {
  approved: "Approved. Every check passed again with fresh data; the agent can now sign the payment.",
  approval_rejected: "Re-checked with fresh data: the payment was rejected. See the transaction for the reasons.",
  approval_held: "Re-checked with fresh data: the payment is still held (e.g. screening was unavailable).",
  rejected: "Payment rejected.",
  tightened: "Policy tightened. The new version is active now.",
  pending: "Change proposed. It activates in 24 hours unless someone cancels it. Everyone was notified.",
  activated: "Policy change activated.",
  cancelled: "Policy change cancelled.",
  invited: "Invitation sent by email.",
  agent_proposed: "Agent proposed. Both keys must now sign their message.",
  proof_accepted: "Signature verified. Waiting for the other key.",
  deploying: "Both keys verified. We are deploying the Safe; this usually takes under a minute.",
  agent_cancelled: "Agent setup cancelled.",
  removed: "Member removed. Their sessions and passkeys no longer work.",
};

type Form = Record<string, string | File | (string | File)[]>;

const first = (value: Form[string] | undefined): string => {
  const v = Array.isArray(value) ? value[0] : value;
  return typeof v === "string" ? v : "";
};
const all = (value: Form[string] | undefined): string[] =>
  (Array.isArray(value) ? value : value === undefined ? [] : [value]).filter((v): v is string => typeof v === "string");

function usdcField(form: Form, name: string, label: string): string {
  const value = first(form[name]).trim().replaceAll(",", "");
  if (!/^\d{1,30}(\.\d{1,6})?$/.test(value)) throw new ApiError(400, "INVALID_POLICY", `${label} must be a USDC amount, e.g. 10000 or 2500.50.`);
  return parseUnits(value, USDC_DECIMALS).toString();
}

/** The policy form, in base units. Both step-up stages parse it the same way, so the challenge matches the action. */
export function parsePolicyForm(form: Form): PolicyFields {
  const hours = first(form["holdTtlHours"]).trim();
  if (!/^\d{1,3}$/.test(hours) || Number(hours) < 1 || Number(hours) > 168) {
    throw new ApiError(400, "INVALID_POLICY", "Hold expiry must be a whole number of hours from 1 to 168.");
  }
  const whitelist = first(form["whitelist"])
    .split(/[\s,]+/)
    .filter((a) => a.length > 0);
  if (whitelist.length > MAX_WHITELIST_IN_DASHBOARD) throw new ApiError(400, "INVALID_POLICY", `At most ${String(MAX_WHITELIST_IN_DASHBOARD)} whitelist addresses.`);
  for (const address of whitelist) {
    if (!isAddress(address, { strict: false })) throw new ApiError(400, "INVALID_ADDRESS", `Not an address: ${address.slice(0, 64)}`);
  }
  return {
    perTxCap: usdcField(form, "perTxCap", "Per payment cap"),
    rolling24hCap: usdcField(form, "rolling24hCap", "24h cap"),
    approvalThreshold: usdcField(form, "approvalThreshold", "Approval threshold"),
    holdTtlMs: Number(hours) * 3_600_000,
    whitelist: [...new Set(whitelist.map((a) => a.toLowerCase()))].sort(),
  };
}

const wantsJson = (c: Context) => (c.req.header("accept") ?? "").includes("application/json");

/** Paths can hold invitation tokens: never log those. */
export const safePath = (path: string) => path.replace(/\/invite\/[^/]+/, "/invite/:token");

export function registerConsole(app: Hono, deps: ConsoleDeps): void {
  const { pool, identity, service, policyChanges, onboarding, now } = deps;

  app.use(
    "/dashboard/*",
    bodyLimit({
      maxSize: 64 * 1024,
      onError: () => {
        throw new ApiError(413, "BODY_TOO_LARGE", "Request body is larger than 64 KiB.");
      },
    }),
  );
  app.use(
    "/dashboard/*",
    secureHeaders({
      contentSecurityPolicy: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'"],
        connectSrc: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        baseUri: ["'none'"],
      },
      // Not "no-referrer": that makes browsers send "Origin: null" on form posts, which the
      // CSRF check (rightly) refuses. same-origin still keeps URLs (invitation tokens) on our site.
      referrerPolicy: "same-origin",
      crossOriginResourcePolicy: "same-origin",
    }),
  );
  app.use("/dashboard/*", async (c, next) => {
    // CSRF: the session cookie is SameSite=Strict, and every state change must also come
    // from our own origin. Browsers always send Origin on POST.
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      const site = c.req.header("sec-fetch-site");
      if (c.req.header("origin") !== deps.origin || (site !== undefined && site !== "same-origin")) {
        throw new ApiError(403, "BAD_ORIGIN", "Cross-site request refused.");
      }
    }
    await next();
    c.header("cache-control", "no-store");
  });

  async function session(c: Context): Promise<Session> {
    const found = await identity.resolveSession(getCookie(c, COOKIE, "host"));
    if (found === null) throw new ApiError(401, "LOGIN_REQUIRED", "Please sign in.");
    return found;
  }

  function startSession(c: Context, token: string) {
    setCookie(c, COOKIE, token, { prefix: "host", httpOnly: true, secure: true, sameSite: "Strict", path: "/", maxAge: SESSION_MAX_MS / 1000 });
  }

  async function form(c: Context): Promise<Form> {
    const body: unknown = await c.req.parseBody({ all: true });
    return body as Form;
  }

  /**
   * Two stages on one URL. With `_stage=options` it returns passkey options whose
   * challenge commits to `action`. Otherwise it needs the resulting assertion, checks it
   * for exactly `action`, and runs the action (D34).
   */
  async function withStepUp(c: Context, who: Session, body: Form, action: unknown, run: (evidence: StepUpEvidence) => Promise<Response>) {
    if (first(body["_stage"]) === "options") return c.json(await identity.stepUpOptions(who, action));
    const assertion = first(body["assertion"]);
    if (assertion === "") throw new ApiError(403, "STEP_UP_REQUIRED", "This action needs a fresh passkey confirmation.");
    let parsed: unknown;
    try {
      parsed = JSON.parse(assertion);
    } catch {
      throw new ApiError(400, "PASSKEY_MALFORMED", "The passkey response is malformed.");
    }
    return run(await identity.verifyStepUp(who, action, parsed));
  }

  const flash = (c: Context) => FLASH[c.req.query("ok") ?? ""] ?? null;

  async function heldIntent(tenantId: string, intentId: string): Promise<IntentRow> {
    const row = /^[A-Za-z0-9._:-]{1,128}$/.test(intentId) ? await loadIntent(pool, tenantId, intentId) : null;
    if (row === null) throw new ApiError(404, "INTENT_NOT_FOUND", "No such intent.");
    if (row.status !== "held") throw new ApiError(409, "INTENT_NOT_HELD", "This payment is no longer waiting for approval.");
    return row;
  }

  // Static assets.
  app.get("/dashboard/assets/app.js", (c) => c.body(APP_JS, 200, { "content-type": "text/javascript; charset=utf-8" }));
  app.get("/dashboard/assets/app.css", (c) => c.body(APP_CSS, 200, { "content-type": "text/css; charset=utf-8" }));

  // Sign-in and invitations.
  app.get("/dashboard", (c) => c.redirect("/dashboard/approvals", 303));
  app.get("/dashboard/login", (c) => c.html(loginPage()));
  app.post("/dashboard/login/options", async (c) => c.json(await identity.loginOptions()));
  app.post("/dashboard/login/finish", async (c) => {
    startSession(c, await identity.finishLogin(await jsonBody(c)));
    return c.json({ ok: true });
  });
  app.post("/dashboard/logout", async (c) => {
    await identity.logout(getCookie(c, COOKIE, "host"));
    deleteCookie(c, COOKIE, { prefix: "host", path: "/", secure: true });
    return c.redirect("/dashboard/login", 303);
  });
  app.get("/dashboard/invite/:token", async (c) => c.html(invitePage(await identity.inviteInfo(c.req.param("token")))));
  app.post("/dashboard/invite/:token/options", async (c) => c.json(await identity.registrationOptions(c.req.param("token"))));
  app.post("/dashboard/invite/:token/finish", async (c) => {
    startSession(c, await identity.finishRegistration(c.req.param("token"), await jsonBody(c)));
    return c.json({ ok: true });
  });

  // Approvals (D25, D34).
  app.get("/dashboard/approvals", async (c) => {
    const who = await session(c);
    const rows = await pool.query<IntentRow>("select * from intents where tenant_id = $1 and status = 'held' order by submitted_ms", [who.tenantId]);
    const policies = new Map<string, Promise<StoredPolicy | null>>();
    const at = now();
    const holds = await Promise.all(
      rows.rows.map(async (row) => {
        let policy = policies.get(row.agent_id);
        if (policy === undefined) {
          policy = latestPolicy(pool, who.tenantId, row.agent_id);
          policies.set(row.agent_id, policy);
        }
        const active = await policy;
        return { ...toView(row, at), expiresAt: active === null ? null : Number(row.submitted_ms) + active.parsed.holdTtlMs };
      }),
    );
    return c.html(approvalsPage(who, holds, flash(c)));
  });
  app.post("/dashboard/approvals/:intentId/approve", async (c) => {
    const who = await session(c);
    requireRole(who, "approver");
    const body = await form(c);
    const row = await heldIntent(who.tenantId, c.req.param("intentId"));
    const action = { type: "approve_hold", tenantId: who.tenantId, intentId: row.intent_id, agentId: row.agent_id, token: row.token, to: row.to_address, amount: row.amount };
    return withStepUp(c, who, body, action, async (evidence) => {
      const result = await service.approveHold(who.tenantId, row.intent_id, who.memberId, evidence);
      const outcome = result.status === "awaiting_signature" ? "approved" : result.status === "held" ? "approval_held" : "approval_rejected";
      return c.redirect(`/dashboard/approvals?ok=${outcome}`, 303);
    });
  });
  app.post("/dashboard/approvals/:intentId/reject", async (c) => {
    const who = await session(c);
    requireRole(who, "approver");
    const row = await heldIntent(who.tenantId, c.req.param("intentId"));
    await service.rejectHold(who.tenantId, row.intent_id, who.memberId);
    return c.redirect("/dashboard/approvals?ok=rejected", 303);
  });

  // Transactions and evidence.
  app.get("/dashboard/transactions", async (c) => {
    const who = await session(c);
    const rows = await pool.query<IntentRow>("select * from intents where tenant_id = $1 order by submitted_ms desc, intent_id limit 200", [who.tenantId]);
    const at = now();
    return c.html(transactionsPage(who, rows.rows.map((row) => toView(row, at)), await deps.sanctions.status()));
  });
  app.get("/dashboard/transactions/:intentId", async (c) => {
    const who = await session(c);
    const intentId = c.req.param("intentId");
    const row = /^[A-Za-z0-9._:-]{1,128}$/.test(intentId) ? await loadIntent(pool, who.tenantId, intentId) : null;
    if (row === null) throw new ApiError(404, "INTENT_NOT_FOUND", "No such intent.");
    return c.html(transactionPage(who, toView(row, now()), await readAudit(pool, who.tenantId, intentId), EXPLORERS[deps.chainId] ?? null));
  });
  app.get("/dashboard/audit", async (c) => {
    const who = await session(c);
    const verification = await verifyAuditChain(pool, who.tenantId, deps.engine);
    const entries = await readAudit(pool, who.tenantId);
    return c.html(auditPage(who, verification, entries.slice(-100).reverse()));
  });
  app.get("/dashboard/notifications", async (c) => {
    const who = await session(c);
    const rows = await pool.query<{ id: string; created_ms: string; recipient: string; subject: string; summary: string; status: string; attempts: number }>(
      "select id, created_ms, recipient, subject, summary, status, attempts from notifications where tenant_id = $1 order by id desc limit 200",
      [who.tenantId],
    );
    return c.html(notificationsPage(who, rows.rows));
  });

  // Agents (D43, docs/adr/0009).
  app.get("/dashboard/agents", async (c) => {
    const who = await session(c);
    const [agents, setups] = await Promise.all([onboarding.agents(who.tenantId), onboarding.list(who.tenantId)]);
    return c.html(agentsPage(who, agents, setups, EXPLORERS[deps.chainId] ?? null, flash(c)));
  });
  app.post("/dashboard/agents/propose", async (c) => {
    const who = await session(c);
    requireRole(who, "admin");
    const body = await form(c);
    const input = parseAgentProposal({ agentId: first(body["agentId"]), agentAddress: first(body["agentAddress"]), backupAddress: first(body["backupAddress"]) });
    // The second stage checks everything again itself.
    if (first(body["_stage"]) === "options") await onboarding.checkProposal(who, input);
    return withStepUp(c, who, body, { type: "propose_agent", tenantId: who.tenantId, ...input }, async (evidence) => {
      await onboarding.propose(who, input, evidence);
      return c.redirect("/dashboard/agents?ok=agent_proposed", 303);
    });
  });
  app.post("/dashboard/agents/:onboardingId/proof", async (c) => {
    const who = await session(c);
    const body = await form(c);
    const role = first(body["role"]);
    if (role !== "agent" && role !== "backup") throw new ApiError(400, "INVALID_ROLE", "Role must be agent or backup.");
    const result = await onboarding.submitProof(who, c.req.param("onboardingId"), role, first(body["signature"]));
    return c.redirect(`/dashboard/agents?ok=${result.status === "deploying" ? "deploying" : "proof_accepted"}`, 303);
  });
  app.post("/dashboard/agents/:onboardingId/cancel", async (c) => {
    const who = await session(c);
    await onboarding.cancel(who, c.req.param("onboardingId"));
    return c.redirect("/dashboard/agents?ok=agent_cancelled", 303);
  });

  // Policies (D8, D21, D28).
  app.get("/dashboard/policies", async (c) => {
    const who = await session(c);
    const names = await pool.query<{ member_id: string; name: string }>("select member_id, name from members where tenant_id = $1", [who.tenantId]);
    const map = new Map(names.rows.map((r) => [r.member_id, r.name]));
    map.set("system", "automatic (24h delay)");
    return c.html(policiesPage(who, await policyChanges.overview(who.tenantId), map, flash(c)));
  });
  app.post("/dashboard/policies/:agentId/propose", async (c) => {
    const who = await session(c);
    requireRole(who, "admin");
    const body = await form(c);
    const agentId = c.req.param("agentId");
    const fields = parsePolicyForm(body);
    // Refuse before the passkey prompt if the proposal can't succeed (no change, one already pending…).
    await policyChanges.checkProposal(who, agentId, fields);
    return withStepUp(c, who, body, { type: "propose_policy", tenantId: who.tenantId, agentId, fields }, async (evidence) => {
      const result = await policyChanges.propose(who, agentId, fields, evidence);
      return c.redirect(`/dashboard/policies?ok=${result.status === "applied" ? "tightened" : "pending"}`, 303);
    });
  });
  app.post("/dashboard/policy-changes/:changeId/activate", async (c) => {
    const who = await session(c);
    requireRole(who, "admin");
    const body = await form(c);
    const changeId = c.req.param("changeId");
    await policyChanges.checkEarlyActivation(who, changeId);
    return withStepUp(c, who, body, { type: "activate_policy_change", tenantId: who.tenantId, changeId }, async (evidence) => {
      await policyChanges.activateEarly(who, changeId, evidence);
      return c.redirect("/dashboard/policies?ok=activated", 303);
    });
  });
  app.post("/dashboard/policy-changes/:changeId/cancel", async (c) => {
    const who = await session(c);
    await policyChanges.cancel(who, c.req.param("changeId"));
    return c.redirect("/dashboard/policies?ok=cancelled", 303);
  });

  // Members (D20, D8).
  app.get("/dashboard/members", async (c) => {
    const who = await session(c);
    return c.html(membersPage(who, await identity.listMembers(who.tenantId), flash(c)));
  });
  app.post("/dashboard/members/invite", async (c) => {
    const who = await session(c);
    requireRole(who, "admin");
    const body = await form(c);
    const input = parseInvite({ email: first(body["email"]), name: first(body["name"]), roles: [...new Set(all(body["roles"]))].sort() });
    return withStepUp(c, who, body, { type: "invite_member", tenantId: who.tenantId, ...input }, async (evidence) => {
      await identity.invite(who, input, evidence);
      return c.redirect("/dashboard/members?ok=invited", 303);
    });
  });
  app.post("/dashboard/members/:memberId/remove", async (c) => {
    const who = await session(c);
    requireRole(who, "admin");
    const body = await form(c);
    const memberId = c.req.param("memberId");
    return withStepUp(c, who, body, { type: "remove_member", tenantId: who.tenantId, memberId }, async (evidence) => {
      await identity.removeMember(who, memberId, evidence);
      return c.redirect("/dashboard/members?ok=removed", 303);
    });
  });
}

async function jsonBody(c: Context): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new ApiError(400, "INVALID_JSON", "Request body must be JSON.");
  }
}

/** Renders console errors: JSON for the page script, HTML otherwise; a missing session goes to sign-in. */
export function consoleError(c: Context, error: ApiError): Response | Promise<Response> {
  if (wantsJson(c)) return c.json({ error: { code: error.code, message: error.message } }, error.status);
  if (error.code === "LOGIN_REQUIRED" && c.req.method === "GET") return c.redirect("/dashboard/login", 303);
  return c.html(errorPage(null, error.status, error.message), error.status);
}
