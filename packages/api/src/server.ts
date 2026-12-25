import { serve } from "@hono/node-server";
import { bootstrap } from "./bootstrap.js";
import { loadConfig } from "./config.js";
import { migrate } from "./migrations.js";

const config = loadConfig(process.env);
const api = bootstrap(config);
const applied = await migrate(api.pool);
if (applied.length > 0) console.log(`Applied migrations: ${applied.join(", ")}`);

const stopSweeper = api.sweeper.start(5_000);
const server = serve({ fetch: api.app.fetch, port: config.port, hostname: "127.0.0.1" }, (info) => {
  console.log(`API listening on http://127.0.0.1:${String(info.port)} (chain ${String(config.chainId)}, co-signer ${api.signer.address})`);
  console.log(`Dashboard: ${config.dashboard.origin}/dashboard (email: ${config.email === null ? "printed here, development only" : "Resend"})`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    stopSweeper();
    server.close();
    void api.close().then(() => process.exit(0));
  });
}
