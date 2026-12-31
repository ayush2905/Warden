import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { Pool } from "pg";
import { z } from "zod";
import { tenantForApiKey } from "./api-keys.js";
import { consoleError, registerConsole, safePath, type ConsoleDeps } from "./console/routes.js";
import { errorPage } from "./console/views.js";
import { ApiError } from "./errors.js";
import type { Onboarding } from "./console/onboarding.js";
import type { PaymentService } from "./service.js";

type Env = { Variables: { tenantId: string } };

/**
 * One server, two audiences:
 * - /v1/*: the agent API. Every route is scoped to the tenant of the API key (D32).
 * - /dashboard/*: the console for the client's humans, with passkey sessions (L3).
 */
export function createHttpApp(deps: { pool: Pool; service: PaymentService; onboarding: Onboarding; console?: ConsoleDeps; log?: (line: string) => void }) {
  const { pool, service, onboarding } = deps;
  const log = deps.log ?? ((line: string) => {
    console.error(line);
  });
  const app = new Hono<Env>();

  app.use(
    "/v1/*",
    bodyLimit({
      maxSize: 16 * 1024,
      onError: () => {
        throw new ApiError(413, "BODY_TOO_LARGE", "Request body is larger than 16 KiB.");
      },
    }),
  );

  app.get("/healthz", (c) => c.json({ ok: true }));

  app.use("/v1/*", async (c, next) => {
    const header = c.req.header("authorization") ?? "";
    const match = /^Bearer (\S+)$/.exec(header);
    const tenantId = match?.[1] === undefined ? null : await tenantForApiKey(pool, match[1]);
    if (tenantId === null) throw new ApiError(401, "UNAUTHORIZED", "Missing or invalid API key.");
    c.set("tenantId", tenantId);
    await next();
  });

  const json = async (body: () => Promise<unknown>) => {
    try {
      return await body();
    } catch {
      throw new ApiError(400, "INVALID_JSON", "Request body must be JSON.");
    }
  };

  app.post("/v1/intents", async (c) => {
    const body = await json(() => c.req.json());
    return c.json(await service.submitIntent(c.get("tenantId"), body), 201);
  });
  app.get("/v1/intents/:intentId", async (c) => c.json(await service.getIntent(c.get("tenantId"), c.req.param("intentId"))));
  app.post("/v1/intents/:intentId/signature", async (c) => {
    const body = await json(() => c.req.json());
    return c.json(await service.submitSignature(c.get("tenantId"), c.req.param("intentId"), body));
  });
  app.post("/v1/intents/:intentId/prepare", async (c) => c.json(await service.prepareAgain(c.get("tenantId"), c.req.param("intentId"))));
  app.post("/v1/intents/:intentId/cancel", async (c) => c.json(await service.cancel(c.get("tenantId"), c.req.param("intentId"))));
  app.post("/v1/intents/:intentId/broadcast", async (c) => c.json(await service.retryBroadcast(c.get("tenantId"), c.req.param("intentId"))));

  // The agent proves its own key while it is being set up (docs/adr/0009).
  app.get("/v1/onboardings/:onboardingId", async (c) => c.json(await onboarding.get(c.get("tenantId"), c.req.param("onboardingId"))));
  app.post("/v1/onboardings/:onboardingId/proof", async (c) => {
    const body = z.strictObject({ signature: z.string().max(200) }).safeParse(await json(() => c.req.json()));
    if (!body.success) throw new ApiError(400, "INVALID_REQUEST", "Expected { signature }.");
    return c.json(await onboarding.submitAgentProof(c.get("tenantId"), c.req.param("onboardingId"), body.data.signature));
  });

  if (deps.console !== undefined) registerConsole(app as unknown as Hono, deps.console);

  const isConsole = (path: string) => deps.console !== undefined && (path === "/dashboard" || path.startsWith("/dashboard/"));

  app.notFound((c) =>
    isConsole(c.req.path)
      ? c.html(errorPage(null, 404, "No such page."), 404)
      : c.json({ error: { code: "NOT_FOUND", message: "No such route." } }, 404),
  );

  app.onError((error, c) => {
    if (error instanceof ApiError) {
      return isConsole(c.req.path) ? consoleError(c, error) : c.json({ error: { code: error.code, message: error.message } }, error.status);
    }
    // Never leak internals. Log the class and message only: no request bodies, headers or tokens.
    log(`[api] ${c.req.method} ${safePath(c.req.path)} failed: ${error.name}: ${error.message}`);
    return isConsole(c.req.path)
      ? consoleError(c, new ApiError(500, "INTERNAL", "Internal error."))
      : c.json({ error: { code: "INTERNAL", message: "Internal error." } }, 500);
  });

  return app;
}
