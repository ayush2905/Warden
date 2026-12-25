import { createHash, randomBytes } from "node:crypto";
import { canonicalize } from "@agent-compliance/core";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { Pool, PoolClient } from "pg";
import { z } from "zod";
import { appendAudit } from "../audit.js";
import { inTransaction, lockTenant } from "../db.js";
import { ApiError } from "../errors.js";
import { enqueue, notifyMembers, type Role } from "../notifications.js";

/**
 * Dashboard identity: members (D20), invitations, passkey login and per-action step-up
 * (D8, D34). Passkeys are our own WebAuthn relying party (D36, amended 2026-12-05).
 *
 * Every ceremony uses a server-issued, single-use challenge. A step-up challenge is
 * SHA-256(canonical action JSON || random nonce), so the human's passkey signature
 * covers the exact action approved. The assertion is kept as evidence.
 */

export const ROLES: readonly Role[] = ["admin", "approver", "viewer"];
export const INVITE_TTL_MS = 72 * 60 * 60_000;
export const CHALLENGE_TTL_MS = 2 * 60_000;
export const SESSION_IDLE_MS = 30 * 60_000;
export const SESSION_MAX_MS = 12 * 60 * 60_000;
/** A new member can't be the second admin on a policy change for this long (see policy-changes.ts). */
export const NEW_MEMBER_COOLDOWN_MS = 24 * 60 * 60_000;

export interface WebAuthnConfig {
  /** The dashboard origin, e.g. https://console.example.com or http://localhost:8787. */
  readonly origin: string;
  readonly rpId: string;
  readonly rpName: string;
}

export interface Session {
  readonly tenantId: string;
  readonly tenantName: string;
  readonly memberId: string;
  readonly name: string;
  readonly email: string;
  readonly roles: readonly Role[];
  readonly credentialId: string;
}

/** Proof that a member confirmed one action with a fresh passkey check. Stored in the audit log. */
export interface StepUpEvidence {
  readonly memberId: string;
  readonly credentialId: string;
  readonly aaguid: string;
  readonly action: unknown;
  readonly nonce: string;
  readonly challenge: string;
  readonly verifiedAt: number;
  readonly assertion: { readonly clientDataJSON: string; readonly authenticatorData: string; readonly signature: string };
}

export interface MemberRow {
  readonly tenant_id: string;
  readonly member_id: string;
  readonly user_handle: string;
  readonly email: string;
  readonly name: string;
  readonly roles: Role[];
  readonly status: "invited" | "active" | "removed";
  readonly invited_by: string;
  readonly created_ms: string;
  readonly activated_ms: string | null;
  readonly removed_ms: string | null;
}

const sha256hex = (value: string) => createHash("sha256").update(value).digest("hex");
const randomToken = () => randomBytes(32).toString("base64url");

const b64url = z.string().min(1).max(4096).regex(/^[A-Za-z0-9_-]+$/);
const registrationSchema = z.object({
  id: b64url,
  rawId: b64url,
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: b64url,
    attestationObject: b64url,
    transports: z.array(z.string().max(32)).max(8).optional(),
  }),
  clientExtensionResults: z.object({}).loose().default({}),
  authenticatorAttachment: z.string().max(32).optional(),
});
const authenticationSchema = z.object({
  id: b64url,
  rawId: b64url,
  type: z.literal("public-key"),
  response: z.object({
    clientDataJSON: b64url,
    authenticatorData: b64url,
    signature: b64url,
    userHandle: z.string().max(512).regex(/^[A-Za-z0-9_-]*$/).optional(),
  }),
  clientExtensionResults: z.object({}).loose().default({}),
  authenticatorAttachment: z.string().max(32).optional(),
});

const email = z
  .string()
  .trim()
  .max(254)
  .regex(/^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/, "must be an email address")
  .transform((v) => v.toLowerCase());
const displayName = z
  .string()
  .trim()
  .min(1)
  .max(100)
  // No control characters: names end up in emails and logs.
  .regex(/^[^\p{Cc}]+$/u, "must not contain control characters");
const inviteSchema = z.strictObject({
  email,
  name: displayName,
  roles: z.array(z.enum(["admin", "approver", "viewer"])).min(1).max(3),
});

/** Backend role check (D20): the dashboard hides what you can't do, but this is the enforcement. */
export function requireRole(session: Session, ...roles: readonly Role[]): void {
  if (!roles.some((role) => session.roles.includes(role))) {
    throw new ApiError(403, "FORBIDDEN", `This needs the ${roles.join(" or ")} role.`);
  }
}

export type InviteInput = z.infer<typeof inviteSchema>;

/** Validates an invitation's fields, so the dashboard can refuse before asking for a passkey. */
export function parseInvite(raw: unknown): InviteInput {
  const parsed = inviteSchema.safeParse(raw);
  if (!parsed.success) invalid("INVALID_MEMBER", "Invalid email, name or roles.");
  return parsed.data;
}

function invalid(code: string, message: string): never {
  throw new ApiError(400, code, message);
}

/** The challenge the browser signed, read from clientDataJSON. */
function challengeOf(clientDataJSON: string): string {
  try {
    const data = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString("utf8")) as { challenge?: unknown };
    if (typeof data.challenge === "string" && data.challenge.length > 0 && data.challenge.length <= 256) return data.challenge;
  } catch {
    // fall through
  }
  throw new ApiError(401, "PASSKEY_INVALID", "The passkey response is not valid.");
}

export interface IdentityDeps {
  readonly pool: Pool;
  readonly now: () => number;
  readonly webauthn: WebAuthnConfig;
}

export function createIdentity(deps: IdentityDeps) {
  const { pool, now, webauthn } = deps;
  const inviteUrl = (token: string) => `${webauthn.origin}/dashboard/invite/${token}`;

  /** Atomically marks a challenge used. Fails if it is unknown, used, expired or for another purpose. */
  async function consumeChallenge(db: Pool | PoolClient, challenge: string, purpose: "register" | "login" | "step_up") {
    const result = await db.query<{ tenant_id: string | null; member_id: string | null; action: string | null; nonce: string | null }>(
      `update webauthn_challenges set used_ms = $3
       where challenge = $1 and purpose = $2 and used_ms is null and expires_ms >= $3
       returning tenant_id, member_id, action, nonce`,
      [challenge, purpose, now()],
    );
    const row = result.rows[0];
    if (row === undefined) throw new ApiError(401, "CHALLENGE_INVALID", "This passkey request expired or was already used. Try again.");
    return row;
  }

  async function storeChallenge(challenge: string, purpose: string, extra: { tenantId?: string; memberId?: string; action?: string; nonce?: string } = {}) {
    const at = now();
    await pool.query(
      `insert into webauthn_challenges (challenge, purpose, tenant_id, member_id, action, nonce, created_ms, expires_ms)
       values ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [challenge, purpose, extra.tenantId ?? null, extra.memberId ?? null, extra.action ?? null, extra.nonce ?? null, at, at + CHALLENGE_TTL_MS],
    );
  }

  async function createSession(client: PoolClient, tenantId: string, memberId: string, credentialId: string, at: number): Promise<string> {
    const token = randomToken();
    await client.query(
      `insert into sessions (token_hash, tenant_id, member_id, credential_id, created_ms, last_seen_ms, expires_ms)
       values ($1, $2, $3, $4, $5, $5, $6)`,
      [sha256hex(token), tenantId, memberId, credentialId, at, at + SESSION_MAX_MS],
    );
    return token;
  }

  async function validInvite(db: Pool | PoolClient, token: string, forUpdate = false) {
    const result = await db.query<MemberRow & { expires_ms: string; tenant_name: string }>(
      `select m.*, i.expires_ms, t.name as tenant_name from invites i
       join members m on m.tenant_id = i.tenant_id and m.member_id = i.member_id
       join tenants t on t.id = i.tenant_id
       where i.token_hash = $1 and i.used_ms is null and i.expires_ms >= $2 and m.status = 'invited'${forUpdate ? " for update of i, m" : ""}`,
      [sha256hex(token), now()],
    );
    const row = result.rows[0];
    if (row === undefined) throw new ApiError(404, "INVITE_INVALID", "This invitation link is invalid, expired or already used.");
    return row;
  }

  /** Creates an invited member and its single-use link. Caller holds the tenant lock. */
  async function createInvite(
    client: PoolClient,
    tenantId: string,
    input: z.infer<typeof inviteSchema>,
    invitedBy: string,
    at: number,
    stepUp: StepUpEvidence | null,
  ) {
    const memberId = `mem_${randomBytes(12).toString("base64url")}`;
    const token = randomToken();
    const inserted = await client.query(
      `insert into members (tenant_id, member_id, user_handle, email, name, roles, status, invited_by, created_ms)
       values ($1, $2, $3, $4, $5, $6, 'invited', $7, $8) on conflict do nothing`,
      [tenantId, memberId, randomBytes(32).toString("base64url"), input.email, input.name, input.roles, invitedBy, at],
    );
    if (inserted.rowCount !== 1) throw new ApiError(409, "MEMBER_EXISTS", "Someone with this email is already a member or invited.");
    await client.query("insert into invites (token_hash, tenant_id, member_id, created_ms, expires_ms) values ($1, $2, $3, $4, $5)", [
      sha256hex(token),
      tenantId,
      memberId,
      at,
      at + INVITE_TTL_MS,
    ]);
    await appendAudit(client, {
      tenantId,
      kind: "member_invited",
      intentId: null,
      body: { memberId, email: input.email, name: input.name, roles: input.roles, invitedBy, stepUp },
      now: at,
    });
    return { memberId, token };
  }

  async function loadPasskey(db: Pool | PoolClient, credentialId: string) {
    const result = await db.query<{
      credential_id: string;
      tenant_id: string;
      member_id: string;
      public_key: string;
      counter: string;
      transports: string[];
      aaguid: string;
      user_handle: string;
    }>(
      `select p.*, m.user_handle from passkeys p
       join members m on m.tenant_id = p.tenant_id and m.member_id = p.member_id
       where p.credential_id = $1 and p.revoked_ms is null and m.status = 'active'`,
      [credentialId],
    );
    return result.rows[0] ?? null;
  }

  /** Verifies an assertion against a stored passkey and advances its signature counter. */
  async function verifyAssertion(response: AuthenticationResponseJSON, challenge: string, passkey: NonNullable<Awaited<ReturnType<typeof loadPasskey>>>) {
    let verified: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
    try {
      verified = await verifyAuthenticationResponse({
        response,
        expectedChallenge: challenge,
        expectedOrigin: webauthn.origin,
        expectedRPID: webauthn.rpId,
        credential: {
          id: passkey.credential_id,
          publicKey: new Uint8Array(Buffer.from(passkey.public_key, "base64url")),
          counter: Number(passkey.counter),
          transports: passkey.transports,
        },
        requireUserVerification: true,
      });
    } catch {
      throw new ApiError(401, "PASSKEY_INVALID", "The passkey response is not valid.");
    }
    // The library throws on every failed check in this version; this guards a future change.
    /* v8 ignore next */
    if (!verified.verified) throw new ApiError(401, "PASSKEY_INVALID", "The passkey response is not valid.");
    await pool.query("update passkeys set counter = $2, last_used_ms = $3 where credential_id = $1", [
      passkey.credential_id,
      verified.authenticationInfo.newCounter,
      now(),
    ]);
  }

  function parseAuthentication(raw: unknown): AuthenticationResponseJSON {
    const parsed = authenticationSchema.safeParse(raw);
    if (!parsed.success) throw new ApiError(400, "PASSKEY_MALFORMED", "The passkey response is malformed.");
    return parsed.data as AuthenticationResponseJSON;
  }

  async function memberRow(db: Pool | PoolClient, tenantId: string, memberId: string): Promise<MemberRow | null> {
    const result = await db.query<MemberRow>("select * from members where tenant_id = $1 and member_id = $2", [tenantId, memberId]);
    return result.rows[0] ?? null;
  }

  return {
    inviteUrl,

    /**
     * Operator action: the first admin of a tenant (who is also an approver). Allowed only
     * while the tenant has no members. Returns the invitation link for out-of-band delivery.
     */
    async createFirstAdmin(tenantId: string, input: { email: string; name: string }): Promise<{ memberId: string; inviteUrl: string }> {
      const parsed = inviteSchema.safeParse({ ...input, roles: ["admin", "approver"] });
      if (!parsed.success) invalid("INVALID_MEMBER", "Invalid email or name.");
      return inTransaction(pool, async (client) => {
        if (!(await lockTenant(client, tenantId))) throw new ApiError(404, "TENANT_NOT_FOUND", "No such tenant.");
        const existing = await client.query("select 1 from members where tenant_id = $1 and status <> 'removed'", [tenantId]);
        if (existing.rows.length > 0) throw new ApiError(409, "TENANT_HAS_MEMBERS", "This tenant already has members; an admin must invite new ones.");
        const { memberId, token } = await createInvite(client, tenantId, parsed.data, "operator", now(), null);
        return { memberId, inviteUrl: inviteUrl(token) };
      });
    },

    /** An admin invites a member (step-up checked by the caller). The link goes by email only. */
    async invite(session: Session, raw: unknown, evidence: StepUpEvidence): Promise<string> {
      requireRole(session, "admin");
      const input = parseInvite(raw);
      return inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const at = now();
        const { memberId, token } = await createInvite(client, session.tenantId, input, session.memberId, at, evidence);
        await enqueue(
          client,
          session.tenantId,
          [input.email],
          {
            kind: "invitation",
            subject: `You're invited to ${session.tenantName} on Warden`,
            summary: `Invitation sent to ${input.email} (${input.roles.join(", ")}).`,
            body: `${session.name} invited you to ${session.tenantName} as ${input.roles.join(", ")}.\n\nCreate your passkey here (valid for 72 hours, single use):\n${inviteUrl(token)}\n\nIf you didn't expect this, ignore this email.`,
          },
          at,
        );
        // Everyone hears about new members, so a hijacked admin account can't add people quietly.
        await notifyMembers(
          client,
          session.tenantId,
          ROLES,
          {
            kind: "member_invited",
            subject: `${input.name} was invited to ${session.tenantName}`,
            summary: `${session.name} invited ${input.name} <${input.email}> as ${input.roles.join(", ")}.`,
            body: `${session.name} invited ${input.name} <${input.email}> as ${input.roles.join(", ")}.\nIf this is unexpected, remove them in the dashboard and contact your security team.`,
          },
          at,
          { securityContact: true },
        );
        return memberId;
      });
    },

    async inviteInfo(token: string): Promise<{ tenantName: string; email: string; name: string; roles: readonly Role[] }> {
      const row = await validInvite(pool, token);
      return { tenantName: row.tenant_name, email: row.email, name: row.name, roles: row.roles };
    },

    async registrationOptions(token: string): Promise<PublicKeyCredentialCreationOptionsJSON> {
      const row = await validInvite(pool, token);
      const options = await generateRegistrationOptions({
        rpName: webauthn.rpName,
        rpID: webauthn.rpId,
        userName: row.email,
        userDisplayName: row.name,
        userID: new Uint8Array(Buffer.from(row.user_handle, "base64url")),
        attestationType: "none",
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        timeout: 60_000,
      });
      await storeChallenge(options.challenge, "register", { tenantId: row.tenant_id, memberId: row.member_id });
      return options;
    },

    /** Completes an invitation: stores the passkey, activates the member, and signs them in. */
    async finishRegistration(token: string, raw: unknown): Promise<string> {
      const parsed = registrationSchema.safeParse(raw);
      if (!parsed.success) throw new ApiError(400, "PASSKEY_MALFORMED", "The passkey response is malformed.");
      const response = parsed.data as RegistrationResponseJSON;
      const invite = await validInvite(pool, token);
      const challenge = challengeOf(response.response.clientDataJSON);
      const stored = await consumeChallenge(pool, challenge, "register");
      if (stored.tenant_id !== invite.tenant_id || stored.member_id !== invite.member_id) {
        throw new ApiError(401, "CHALLENGE_INVALID", "This passkey request is for someone else.");
      }
      let info: Extract<Awaited<ReturnType<typeof verifyRegistrationResponse>>, { verified: true }>["registrationInfo"];
      try {
        const verified = await verifyRegistrationResponse({
          response,
          expectedChallenge: challenge,
          expectedOrigin: webauthn.origin,
          expectedRPID: webauthn.rpId,
          requireUserVerification: true,
        });
        // The library throws on every failed check in this version; this guards a future change.
        /* v8 ignore next */
        if (!verified.verified) throw new Error("not verified");
        info = verified.registrationInfo;
      } catch {
        throw new ApiError(401, "PASSKEY_INVALID", "The passkey response is not valid.");
      }
      return inTransaction(pool, async (client) => {
        await lockTenant(client, invite.tenant_id);
        const fresh = await validInvite(client, token, true);
        const at = now();
        await client.query("update invites set used_ms = $2 where token_hash = $1", [sha256hex(token), at]);
        await client.query("update members set status = 'active', activated_ms = $3 where tenant_id = $1 and member_id = $2", [
          fresh.tenant_id,
          fresh.member_id,
          at,
        ]);
        const inserted = await client.query(
          `insert into passkeys (credential_id, tenant_id, member_id, public_key, counter, transports, aaguid, created_ms)
           values ($1, $2, $3, $4, $5, $6, $7, $8) on conflict do nothing`,
          [
            info.credential.id,
            fresh.tenant_id,
            fresh.member_id,
            Buffer.from(info.credential.publicKey).toString("base64url"),
            info.credential.counter,
            response.response.transports ?? [],
            info.aaguid,
            at,
          ],
        );
        if (inserted.rowCount !== 1) throw new ApiError(409, "PASSKEY_EXISTS", "This passkey is already registered.");
        await appendAudit(client, {
          tenantId: fresh.tenant_id,
          kind: "member_activated",
          intentId: null,
          body: { memberId: fresh.member_id, credentialId: info.credential.id, aaguid: info.aaguid },
          now: at,
        });
        return createSession(client, fresh.tenant_id, fresh.member_id, info.credential.id, at);
      });
    },

    async loginOptions(): Promise<PublicKeyCredentialRequestOptionsJSON> {
      // No allowCredentials: the browser offers the passkeys it holds for this site.
      const options = await generateAuthenticationOptions({ rpID: webauthn.rpId, userVerification: "required", timeout: 60_000 });
      await storeChallenge(options.challenge, "login");
      return options;
    },

    /** Verifies a passkey login and returns a new session token. */
    async finishLogin(raw: unknown): Promise<string> {
      const response = parseAuthentication(raw);
      const challenge = challengeOf(response.response.clientDataJSON);
      await consumeChallenge(pool, challenge, "login");
      const passkey = await loadPasskey(pool, response.id);
      if (passkey === null) throw new ApiError(401, "PASSKEY_INVALID", "This passkey is not registered or was revoked.");
      if (response.response.userHandle !== undefined && response.response.userHandle !== passkey.user_handle) {
        throw new ApiError(401, "PASSKEY_INVALID", "The passkey response is not valid.");
      }
      await verifyAssertion(response, challenge, passkey);
      return inTransaction(pool, async (client) => {
        await lockTenant(client, passkey.tenant_id);
        const at = now();
        await appendAudit(client, {
          tenantId: passkey.tenant_id,
          kind: "member_login",
          intentId: null,
          body: { memberId: passkey.member_id, credentialId: passkey.credential_id },
          now: at,
        });
        return createSession(client, passkey.tenant_id, passkey.member_id, passkey.credential_id, at);
      });
    },

    /** The session for a cookie value, or null. Each use slides the idle timeout. */
    async resolveSession(token: string | undefined): Promise<Session | null> {
      if (token === undefined || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
      const at = now();
      const result = await pool.query<MemberRow & { tenant_name: string; credential_id: string }>(
        `update sessions s set last_seen_ms = $2
         from members m, tenants t
         where s.token_hash = $1 and s.revoked_ms is null and s.expires_ms >= $2 and s.last_seen_ms >= $2 - $3::bigint
           and m.tenant_id = s.tenant_id and m.member_id = s.member_id and m.status = 'active' and t.id = s.tenant_id
         returning m.*, t.name as tenant_name, s.credential_id`,
        [sha256hex(token), at, SESSION_IDLE_MS],
      );
      const row = result.rows[0];
      if (row === undefined) return null;
      return {
        tenantId: row.tenant_id,
        tenantName: row.tenant_name,
        memberId: row.member_id,
        name: row.name,
        email: row.email,
        roles: row.roles,
        credentialId: row.credential_id,
      };
    },

    async logout(token: string | undefined): Promise<void> {
      if (token === undefined) return;
      await pool.query("update sessions set revoked_ms = $2 where token_hash = $1 and revoked_ms is null", [sha256hex(token), now()]);
    },

    /** Passkey options whose challenge commits to `action`. */
    async stepUpOptions(session: Session, action: unknown): Promise<PublicKeyCredentialRequestOptionsJSON> {
      const credentials = await pool.query<{ credential_id: string; transports: string[] }>(
        "select credential_id, transports from passkeys where tenant_id = $1 and member_id = $2 and revoked_ms is null",
        [session.tenantId, session.memberId],
      );
      const nonce = randomBytes(32).toString("base64url");
      const canonical = canonicalize(action);
      const challenge = createHash("sha256").update(canonical).update(nonce).digest("base64url");
      const options = await generateAuthenticationOptions({
        rpID: webauthn.rpId,
        userVerification: "required",
        timeout: 60_000,
        challenge: new Uint8Array(Buffer.from(challenge, "base64url")),
        allowCredentials: credentials.rows.map((c) => ({ id: c.credential_id, transports: c.transports })),
      });
      await storeChallenge(options.challenge, "step_up", { tenantId: session.tenantId, memberId: session.memberId, action: canonical, nonce });
      return options;
    },

    /**
     * Checks a fresh passkey assertion for exactly `action` by this session's member (D34).
     * The challenge is single-use, so an assertion can't be replayed for another action.
     */
    async verifyStepUp(session: Session, action: unknown, raw: unknown): Promise<StepUpEvidence> {
      const response = parseAuthentication(raw);
      const challenge = challengeOf(response.response.clientDataJSON);
      const stored = await consumeChallenge(pool, challenge, "step_up");
      const canonical = canonicalize(action);
      if (stored.tenant_id !== session.tenantId || stored.member_id !== session.memberId || stored.action !== canonical) {
        throw new ApiError(403, "STEP_UP_MISMATCH", "This passkey confirmation was for a different action or person.");
      }
      const passkey = await loadPasskey(pool, response.id);
      if (passkey === null || passkey.tenant_id !== session.tenantId || passkey.member_id !== session.memberId) {
        throw new ApiError(401, "PASSKEY_INVALID", "This passkey doesn't belong to you or was revoked.");
      }
      await verifyAssertion(response, challenge, passkey);
      return {
        memberId: session.memberId,
        credentialId: passkey.credential_id,
        aaguid: passkey.aaguid,
        action,
        nonce: stored.nonce as string,
        challenge,
        verifiedAt: now(),
        assertion: {
          clientDataJSON: response.response.clientDataJSON,
          authenticatorData: response.response.authenticatorData,
          signature: response.response.signature,
        },
      };
    },

    /** An admin removes a member: their sessions and passkeys stop working at once. */
    async removeMember(session: Session, memberId: string, evidence: StepUpEvidence): Promise<void> {
      requireRole(session, "admin");
      await inTransaction(pool, async (client) => {
        await lockTenant(client, session.tenantId);
        const target = await memberRow(client, session.tenantId, memberId);
        if (target === null || target.status === "removed") throw new ApiError(404, "MEMBER_NOT_FOUND", "No such member.");
        if (target.status === "active" && target.roles.includes("admin")) {
          const admins = await client.query(
            "select 1 from members where tenant_id = $1 and status = 'active' and 'admin' = any(roles)",
            [session.tenantId],
          );
          if (admins.rowCount === 1) throw new ApiError(409, "LAST_ADMIN", "You can't remove the last admin.");
        }
        const at = now();
        await client.query("update members set status = 'removed', removed_ms = $3 where tenant_id = $1 and member_id = $2", [session.tenantId, memberId, at]);
        await client.query("update sessions set revoked_ms = $3 where tenant_id = $1 and member_id = $2 and revoked_ms is null", [session.tenantId, memberId, at]);
        await client.query("update passkeys set revoked_ms = $3 where tenant_id = $1 and member_id = $2 and revoked_ms is null", [session.tenantId, memberId, at]);
        await client.query("update invites set used_ms = $3 where tenant_id = $1 and member_id = $2 and used_ms is null", [session.tenantId, memberId, at]);
        await appendAudit(client, {
          tenantId: session.tenantId,
          kind: "member_removed",
          intentId: null,
          body: { memberId, email: target.email, removedBy: session.memberId, stepUp: evidence },
          now: at,
        });
        await notifyMembers(
          client,
          session.tenantId,
          ROLES,
          {
            kind: "member_removed",
            subject: `${target.name} was removed from ${session.tenantName}`,
            summary: `${session.name} removed ${target.name} <${target.email}>.`,
            body: `${session.name} removed ${target.name} <${target.email}> from ${session.tenantName}.`,
          },
          at,
          { securityContact: true },
        );
      });
    },

    async listMembers(tenantId: string): Promise<MemberRow[]> {
      const result = await pool.query<MemberRow>("select * from members where tenant_id = $1 and status <> 'removed' order by created_ms, member_id", [tenantId]);
      return result.rows;
    },

    async member(tenantId: string, memberId: string): Promise<MemberRow | null> {
      return memberRow(pool, tenantId, memberId);
    },
  };
}

export type Identity = ReturnType<typeof createIdentity>;
