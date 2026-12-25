import type { TestProject } from "vitest/node";
import { startPostgres } from "./postgres.js";

declare module "vitest" {
  export interface ProvidedContext {
    pgUrl: string;
  }
}

/** One Postgres server for the whole run; each test file gets its own database. */
export default async function setup(project: TestProject) {
  const postgres = await startPostgres();
  project.provide("pgUrl", postgres.url);
  return () => postgres.stop();
}
