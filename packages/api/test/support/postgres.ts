import { randomBytes } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import EmbeddedPostgres from "embedded-postgres";
import pg from "pg";

export interface Postgres {
  /** Server URL without a database name. */
  readonly url: string;
  stop(): Promise<void>;
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => {
        resolve(port);
      });
    });
  });
}

/**
 * A real, throwaway Postgres 18 server from npm (no Docker), listening on localhost only.
 * Its data directory is deleted on stop. Set TEST_DATABASE_URL to use your own server
 * instead (the user needs CREATEDB).
 */
export async function startPostgres(): Promise<Postgres> {
  const external = process.env["TEST_DATABASE_URL"];
  if (external !== undefined) return { url: external.replace(/\/[^/]*$/, ""), stop: () => Promise.resolve() };

  const port = await freePort();
  const password = randomBytes(16).toString("hex");
  const server = new EmbeddedPostgres({
    databaseDir: await mkdtemp(join(tmpdir(), "agent-compliance-pg-")),
    port,
    user: "postgres",
    password,
    persistent: false,
    autoRehydrateSymlinks: true,
    postgresFlags: ["-c", "listen_addresses=127.0.0.1"],
    onLog: () => undefined,
    onError: () => undefined,
  });
  await server.initialise();
  await server.start();
  return { url: `postgres://postgres:${password}@127.0.0.1:${String(port)}`, stop: () => server.stop() };
}

/** Creates an empty database on the server and returns its URL. */
export async function createDatabase(serverUrl: string, prefix = "t"): Promise<string> {
  const name = `${prefix}_${randomBytes(6).toString("hex")}`;
  const admin = new pg.Client({ connectionString: `${serverUrl}/postgres` });
  await admin.connect();
  try {
    await admin.query(`create database ${name}`);
  } finally {
    await admin.end();
  }
  return `${serverUrl}/${name}`;
}
