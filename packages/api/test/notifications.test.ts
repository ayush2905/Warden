import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createSweeper } from "../src/jobs.js";
import { EmailDeliveryError, MAX_DELIVERY_ATTEMPTS, consoleEmail, deliverDueNotifications, enqueue, resendEmail, type EmailPort } from "../src/notifications.js";
import { inTransaction } from "../src/db.js";
import { createStack, type Stack } from "./support/stack.js";

let stack: Stack;
let tenantId: string;
let n = 0;

beforeAll(async () => {
  stack = await createStack();
  tenantId = (await stack.onboard("tenant-mail", "agent-1")).tenantId;
});
afterAll(async () => {
  await stack.close();
});

async function queue(body: string | null = "secret link") {
  n += 1;
  const subject = `subject-${String(n)}`;
  await inTransaction(stack.pool, (client) => enqueue(client, tenantId, [`to${String(n)}@x.test`], { kind: "test", subject, summary: "summary", body: body ?? "" }, stack.clock.now));
  if (body === null) await stack.pool.query("update notifications set body = null where subject = $1", [subject]);
  return subject;
}

async function row(subject: string) {
  const r = await stack.pool.query<{ status: string; attempts: number; body: string | null; last_error: string | null; next_attempt_ms: string }>(
    "select status, attempts, body, last_error, next_attempt_ms from notifications where subject = $1",
    [subject],
  );
  return r.rows[0];
}

/** Drains other tests' pending rows so each test sees only its own. */
async function drain() {
  await deliverDueNotifications(stack.pool, { send: () => Promise.resolve() }, () => stack.clock.now + 365 * 24 * 60 * 60_000, 1000);
}

describe("outbox delivery", () => {
  it("sends once, then clears the body (it may hold an invitation link)", async () => {
    await drain();
    const subject = await queue();
    const sent: string[] = [];
    const port: EmailPort = {
      send: (m) => {
        sent.push(`${m.to}|${m.subject}|${m.text}|${m.idempotencyKey}`);
        return Promise.resolve();
      },
    };
    expect(await deliverDueNotifications(stack.pool, port, () => stack.clock.now)).toEqual({ sent: 1, retrying: 0, failed: 0 });
    expect(sent[0]).toMatch(new RegExp(`^to\\d+@x.test\\|${subject}\\|secret link\\|notification-\\d+$`));
    expect(await row(subject)).toMatchObject({ status: "sent", attempts: 1, body: null, last_error: null });
    expect(await deliverDueNotifications(stack.pool, port, () => stack.clock.now)).toEqual({ sent: 0, retrying: 0, failed: 0 });
  });

  it("sends the summary if the body is gone", async () => {
    await drain();
    await queue(null);
    const texts: string[] = [];
    const port: EmailPort = {
      send: (m) => {
        texts.push(m.text);
        return Promise.resolve();
      },
    };
    await deliverDueNotifications(stack.pool, port, () => stack.clock.now);
    expect(texts).toEqual(["summary"]);
  });

  it("retries transient failures with backoff, keeping only the error class", async () => {
    await drain();
    const subject = await queue();
    const failing: EmailPort = { send: () => Promise.reject(new EmailDeliveryError("HTTP 429", false)) };
    expect((await deliverDueNotifications(stack.pool, failing, () => stack.clock.now)).retrying).toBe(1);
    const first = await row(subject);
    expect(first).toMatchObject({ status: "pending", attempts: 1, last_error: "EmailDeliveryError: HTTP 429" });
    expect(Number(first?.next_attempt_ms)).toBe(stack.clock.now + 30_000);
    // Not due yet.
    expect((await deliverDueNotifications(stack.pool, failing, () => stack.clock.now + 29_999)).retrying).toBe(0);
    // A provider error with secrets in its message: only its class is stored.
    const leaky = new Error("https://user:password@smtp.example failed");
    leaky.name = "FetchError";
    await deliverDueNotifications(stack.pool, { send: () => Promise.reject(leaky) }, () => stack.clock.now + 30_000);
    expect(await row(subject)).toMatchObject({ attempts: 2, last_error: "FetchError" });
    await deliverDueNotifications(stack.pool, { send: () => Promise.reject(new Error("x")) }, () => stack.clock.now + 90_000);
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- deliberately not an Error
    await deliverDueNotifications(stack.pool, { send: () => Promise.reject("a string") }, () => stack.clock.now + 210_000);
    expect(await row(subject)).toMatchObject({ attempts: 4, last_error: "UnknownError" });
  });

  it("gives up after a permanent failure, or after the last attempt, and clears the body", async () => {
    await drain();
    const permanent = await queue();
    await deliverDueNotifications(stack.pool, { send: () => Promise.reject(new EmailDeliveryError("HTTP 422", true)) }, () => stack.clock.now);
    expect(await row(permanent)).toMatchObject({ status: "failed", attempts: 1, body: null });

    const subject = await queue();
    await stack.pool.query("update notifications set attempts = $2 where subject = $1", [subject, MAX_DELIVERY_ATTEMPTS - 1]);
    const report = await deliverDueNotifications(stack.pool, { send: () => Promise.reject(new EmailDeliveryError("HTTP 500", false)) }, () => stack.clock.now);
    expect(report.failed).toBe(1);
    expect(await row(subject)).toMatchObject({ status: "failed", attempts: MAX_DELIVERY_ATTEMPTS, body: null });
  });

  it("parallel sweepers never send the same notification twice", async () => {
    await drain();
    for (let i = 0; i < 10; i += 1) await queue();
    const sent: string[] = [];
    const port: EmailPort = {
      send: (m) => {
        sent.push(m.idempotencyKey);
        return Promise.resolve();
      },
    };
    await Promise.all([1, 2, 3].map(() => deliverDueNotifications(stack.pool, port, () => stack.clock.now)));
    expect(sent).toHaveLength(10);
    expect(new Set(sent).size).toBe(10);
  });
});

describe("email adapters", () => {
  it("Resend: one POST with the key, an idempotency key and a plain-text body", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetchFn = ((url: string, init: RequestInit) => {
      calls.push({ url, init });
      return Promise.resolve(new Response(JSON.stringify({ id: "x" }), { status: 200 }));
    }) as typeof fetch;
    await resendEmail({ apiKey: "re_test_key", from: "Warden <alerts@warden.test>", fetch: fetchFn }).send({ to: "a@x.test", subject: "Hi", text: "Body", idempotencyKey: "notification-7" });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://api.resend.com/emails");
    expect(calls[0]?.init.method).toBe("POST");
    expect(calls[0]?.init.headers).toEqual({ authorization: "Bearer re_test_key", "content-type": "application/json", "idempotency-key": "notification-7" });
    expect(JSON.parse(calls[0]?.init.body as string)).toEqual({ from: "Warden <alerts@warden.test>", to: ["a@x.test"], subject: "Hi", text: "Body" });
  });

  it("Resend: rate limits and server errors retry; client errors don't; network errors retry", async () => {
    const withStatus = (status: number) => resendEmail({ apiKey: "re_k", from: "f@x.test", fetch: () => Promise.resolve(new Response("{}", { status })) });
    const outcome = async (port: EmailPort) => {
      try {
        await port.send({ to: "a@x.test", subject: "s", text: "t", idempotencyKey: "k" });
        return "ok";
      } catch (error) {
        return error instanceof EmailDeliveryError ? `${error.message}:${String(error.permanent)}` : "other";
      }
    };
    expect(await outcome(withStatus(202))).toBe("ok");
    expect(await outcome(withStatus(429))).toBe("HTTP 429:false");
    expect(await outcome(withStatus(409))).toBe("HTTP 409:false");
    expect(await outcome(withStatus(503))).toBe("HTTP 503:false");
    expect(await outcome(withStatus(422))).toBe("HTTP 422:true");
    expect(await outcome(withStatus(401))).toBe("HTTP 401:true");
    const offline = resendEmail({ apiKey: "re_k", from: "f@x.test", fetch: () => Promise.reject(new TypeError("fetch failed: secret")), timeoutMs: 5 });
    expect(await outcome(offline)).toBe("network error:false");
  });

  it("Resend: uses the global fetch by default", async () => {
    const stub = vi.fn(() => Promise.resolve(new Response("{}", { status: 200 })));
    vi.stubGlobal("fetch", stub);
    try {
      await resendEmail({ apiKey: "re_k", from: "f@x.test" }).send({ to: "a@x.test", subject: "s", text: "t", idempotencyKey: "k" });
    } finally {
      vi.unstubAllGlobals();
    }
    expect(stub).toHaveBeenCalledOnce();
  });

  it("console: prints the email (development only)", async () => {
    const lines: string[] = [];
    await consoleEmail((line) => lines.push(line)).send({ to: "a@x.test", subject: "Hi", text: "Body", idempotencyKey: "k" });
    expect(lines[0]).toBe('[email] to=a@x.test subject="Hi"\nBody\n[/email]');
    const spy = vi.spyOn(console, "log").mockImplementation(() => undefined);
    await consoleEmail().send({ to: "b@x.test", subject: "S", text: "T", idempotencyKey: "k" });
    expect(spy).toHaveBeenCalledOnce();
    spy.mockRestore();
  });
});

describe("sweeper", () => {
  const noop = { expireHolds: () => Promise.resolve(0) } as unknown as Stack["service"];
  const noChanges = { activateDue: () => Promise.resolve(0) } as unknown as Stack["policyChanges"];
  const mail: EmailPort = { send: () => Promise.resolve() };

  it("a failing step is logged and the others still run", async () => {
    const logs: string[] = [];
    const failing = { expireHolds: () => Promise.reject(new Error("boom")) } as unknown as Stack["service"];
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- deliberately not an Error
    const weird = { activateDue: () => Promise.reject(42) } as unknown as Stack["policyChanges"];
    const sweeper = createSweeper({ pool: stack.pool, service: failing, policyChanges: weird, email: mail, now: () => stack.clock.now, log: (l) => logs.push(l) });
    const result = await sweeper.runOnce();
    expect(result).toMatchObject({ holdsExpired: 0, policiesActivated: 0 });
    expect(logs).toEqual(["[sweeper] expire holds failed: Error: boom", "[sweeper] activate policy changes failed: unknown error"]);

    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    await createSweeper({ pool: stack.pool, service: failing, policyChanges: noChanges, email: mail, now: () => stack.clock.now }).runOnce();
    expect(spy).toHaveBeenCalledWith("[sweeper] expire holds failed: Error: boom");
    spy.mockRestore();
  });

  it("purges challenges and sessions a day after they end", async () => {
    const old = stack.clock.now - 2 * 24 * 60 * 60_000;
    await stack.pool.query("insert into webauthn_challenges (challenge, purpose, created_ms, expires_ms) values ('old-one', 'login', $1, $1), ('fresh-one', 'login', $2, $2)", [old, stack.clock.now]);
    const sweeper = createSweeper({ pool: stack.pool, service: noop, policyChanges: noChanges, email: mail, now: () => stack.clock.now });
    expect((await sweeper.runOnce()).purged).toBeGreaterThanOrEqual(1);
    const left = await stack.pool.query<{ challenge: string }>("select challenge from webauthn_challenges where challenge in ('old-one', 'fresh-one')");
    expect(left.rows.map((r) => r.challenge)).toEqual(["fresh-one"]);
  });

  it("runs on an interval, never overlapping, until stopped", async () => {
    let runs = 0;
    let concurrent = 0;
    let maxConcurrent = 0;
    const slow = {
      expireHolds: async () => {
        runs += 1;
        concurrent += 1;
        maxConcurrent = Math.max(maxConcurrent, concurrent);
        await new Promise((r) => setTimeout(r, 30));
        concurrent -= 1;
        return 0;
      },
    } as unknown as Stack["service"];
    const stop = createSweeper({ pool: stack.pool, service: slow, policyChanges: noChanges, email: mail, now: () => stack.clock.now }).start(5);
    await new Promise((r) => setTimeout(r, 150));
    stop();
    const after = runs;
    await new Promise((r) => setTimeout(r, 60));
    expect(after).toBeGreaterThanOrEqual(2);
    expect(maxConcurrent).toBe(1);
    expect(runs).toBeLessThanOrEqual(after + 1);
  });
});
