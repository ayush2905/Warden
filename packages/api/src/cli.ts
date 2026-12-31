import { verifyAuditChain } from "./audit.js";
import { bootstrap } from "./bootstrap.js";
import { loadConfig } from "./config.js";
import { ApiError } from "./errors.js";
import { migrate } from "./migrations.js";

/**
 * Operator CLI. Uses the same environment as the server. Policies and hold approvals are
 * not here: only the client's own people change them, in the dashboard with a passkey (D8, D34).
 * Agents are set up there too, with proof of both keys (D43).
 *   migrate
 *   tenant:create <tenantId> <name>
 *   tenant:security-contact <tenantId> <email>
 *   member:first-admin <tenantId> <email> <name>   prints a single-use invitation link
 *   apikey:create <tenantId> <label>                prints the key once
 *   sanctions:refresh [--accept-smaller]            downloads the OFAC list now
 *   sanctions:status
 *   audit:verify <tenantId>
 */
const USAGE =
  "Usage: cli <migrate | tenant:create | tenant:security-contact | member:first-admin | apikey:create | sanctions:refresh | sanctions:status | audit:verify> [args]";

const [command, ...args] = process.argv.slice(2);
const api = bootstrap(loadConfig(process.env));
const arg = (i: number) => {
  const value = args[i];
  if (value === undefined) throw new Error(USAGE);
  return value;
};

try {
  switch (command) {
    case "migrate":
      console.log(`Applied: ${(await migrate(api.pool)).join(", ") || "nothing (up to date)"}`);
      break;
    case "tenant:create":
      await api.admin.createTenant(arg(0), arg(1));
      console.log(`Created tenant ${arg(0)}`);
      break;
    case "apikey:create":
      console.log(await api.admin.createApiKey(arg(0), arg(1)));
      break;
    case "sanctions:refresh": {
      if (args[0] !== undefined && args[0] !== "--accept-smaller") throw new Error(USAGE);
      const list = await api.sanctions.refresh({ acceptSmaller: args[0] === "--accept-smaller" });
      console.log(`OFAC SDN list of ${list.published}: ${String(list.records)} records, ${String(list.addresses.length)} EVM addresses (sha256 ${list.sha256})`);
      break;
    }
    case "sanctions:status":
      console.log(JSON.stringify(await api.sanctions.status(), null, 2));
      break;
    case "tenant:security-contact":
      await api.admin.setSecurityContact(arg(0), arg(1));
      console.log(`Security contact for ${arg(0)} set`);
      break;
    case "member:first-admin": {
      const { inviteUrl } = await api.identity.createFirstAdmin(arg(0), { email: arg(1), name: arg(2) });
      console.log(`Send this single-use link to ${arg(1)} over a trusted channel (valid 72h):\n${inviteUrl}`);
      break;
    }
    case "audit:verify":
      console.log(JSON.stringify(await verifyAuditChain(api.pool, arg(0), api.engine), null, 2));
      break;
    default:
      throw new Error(USAGE);
  }
} catch (error) {
  console.error(error instanceof ApiError ? `${error.code}: ${error.message}` : error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
} finally {
  await api.close();
}
