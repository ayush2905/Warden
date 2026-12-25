import type { Pool, PoolClient } from "pg";

/**
 * Notifications (D44): a transactional outbox. Events write their notifications in the
 * same database transaction, so a notice exists if and only if its event happened. A
 * sweeper delivers them by email; every notification also shows in the dashboard.
 */

export type Role = "admin" | "approver" | "viewer";

export interface Notice {
  readonly kind: string;
  readonly subject: string;
  /** Shown in the dashboard. Must not contain secrets. */
  readonly summary: string;
  /** The email text. May contain a secret (an invitation link); cleared once delivery ends. */
  readonly body: string;
}

export interface EmailMessage {
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  /** Lets the provider drop a duplicate if we re-send after a lost response. */
  readonly idempotencyKey: string;
}

export interface EmailPort {
  send(message: EmailMessage): Promise<void>;
}

/** A delivery failure. `permanent` failures are not retried. */
export class EmailDeliveryError extends Error {
  override readonly name = "EmailDeliveryError";
  constructor(
    message: string,
    readonly permanent: boolean,
  ) {
    super(message);
  }
}

/** Development: prints each email. Invitation links appear here, so use it only locally. */
export function consoleEmail(log: (line: string) => void = (line) => {
  console.log(line);
}): EmailPort {
  return {
    send(message) {
      log(`[email] to=${message.to} subject=${JSON.stringify(message.subject)}\n${message.text}\n[/email]`);
      return Promise.resolve();
    },
  };
}

/** Resend (https://resend.com/docs/api-reference/emails/send-email). */
export function resendEmail(options: { apiKey: string; from: string; fetch?: typeof fetch; timeoutMs?: number }): EmailPort {
  const doFetch = options.fetch ?? fetch;
  return {
    async send(message) {
      let response: Response;
      try {
        response = await doFetch("https://api.resend.com/emails", {
          method: "POST",
          headers: {
            authorization: `Bearer ${options.apiKey}`,
            "content-type": "application/json",
            "idempotency-key": message.idempotencyKey,
          },
          body: JSON.stringify({ from: options.from, to: [message.to], subject: message.subject, text: message.text }),
          signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
        });
      } catch {
        throw new EmailDeliveryError("network error", false);
      }
      if (response.ok) return;
      // 429 (rate limit) and 409 (idempotent request still in progress) are worth retrying.
      const permanent = response.status < 500 && response.status !== 429 && response.status !== 409;
      throw new EmailDeliveryError(`HTTP ${String(response.status)}`, permanent);
    },
  };
}

/** Queues one notice per recipient (deduplicated, case-insensitive). */
export async function enqueue(client: PoolClient, tenantId: string, recipients: readonly string[], notice: Notice, at: number): Promise<void> {
  const unique = [...new Set(recipients.map((r) => r.toLowerCase()))];
  for (const recipient of unique) {
    await client.query(
      `insert into notifications (tenant_id, kind, recipient, subject, summary, body, status, next_attempt_ms, created_ms)
       values ($1, $2, $3, $4, $5, $6, 'pending', $7, $7)`,
      [tenantId, notice.kind, recipient, notice.subject, notice.summary, notice.body, at],
    );
  }
}

/**
 * Notifies the tenant's active members with any of `roles`. With `securityContact`, the
 * tenant's security contact is included too (D28).
 */
export async function notifyMembers(
  client: PoolClient,
  tenantId: string,
  roles: readonly Role[],
  notice: Notice,
  at: number,
  options: { securityContact?: boolean } = {},
): Promise<void> {
  const members = await client.query<{ email: string }>(
    "select email from members where tenant_id = $1 and status = 'active' and roles && $2::text[]",
    [tenantId, roles],
  );
  const recipients = members.rows.map((r) => r.email);
  if (options.securityContact === true) {
    const tenant = await client.query<{ security_contact: string | null }>("select security_contact from tenants where id = $1", [tenantId]);
    const contact = tenant.rows[0]?.security_contact;
    if (contact != null) recipients.push(contact);
  }
  await enqueue(client, tenantId, recipients, notice, at);
}

export const MAX_DELIVERY_ATTEMPTS = 8;
const LEASE_MS = 5 * 60_000;
const RETRY_BASE_MS = 30_000;

export interface DeliveryReport {
  readonly sent: number;
  readonly retrying: number;
  readonly failed: number;
}

/**
 * Sends due notifications. Each batch is leased first (its next attempt moved 5 minutes
 * ahead), so parallel sweepers never send the same row at once and no lock is held
 * while we talk to the provider.
 */
export async function deliverDueNotifications(pool: Pool, email: EmailPort, now: () => number, limit = 20): Promise<DeliveryReport> {
  const at = now();
  const leased = await pool.query<{ id: string; recipient: string; subject: string; summary: string; body: string | null; attempts: number }>(
    `update notifications set next_attempt_ms = $2
     where id in (select id from notifications where status = 'pending' and next_attempt_ms <= $1
                  order by id limit $3 for update skip locked)
     returning id, recipient, subject, summary, body, attempts`,
    [at, at + LEASE_MS, limit],
  );
  let sent = 0;
  let retrying = 0;
  let failed = 0;
  for (const row of leased.rows.sort((a, b) => Number(a.id) - Number(b.id))) {
    const attempts = row.attempts + 1;
    try {
      await email.send({ to: row.recipient, subject: row.subject, text: row.body ?? row.summary, idempotencyKey: `notification-${row.id}` });
      await pool.query("update notifications set status = 'sent', sent_ms = $2, attempts = $3, body = null, last_error = null where id = $1", [row.id, now(), attempts]);
      sent += 1;
    } catch (error) {
      // Our own errors carry a safe message; anything else could echo secrets, so keep its class only.
      const reason = error instanceof EmailDeliveryError ? `${error.name}: ${error.message}` : error instanceof Error ? error.name : "UnknownError";
      const permanent = error instanceof EmailDeliveryError && error.permanent;
      if (permanent || attempts >= MAX_DELIVERY_ATTEMPTS) {
        await pool.query("update notifications set status = 'failed', attempts = $2, body = null, last_error = $3 where id = $1", [row.id, attempts, reason]);
        failed += 1;
      } else {
        await pool.query("update notifications set attempts = $2, last_error = $3, next_attempt_ms = $4 where id = $1", [
          row.id,
          attempts,
          reason,
          now() + RETRY_BASE_MS * 2 ** (attempts - 1),
        ]);
        retrying += 1;
      }
    }
  }
  return { sent, retrying, failed };
}
