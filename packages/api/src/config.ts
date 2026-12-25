import { CHAIN } from "@agent-compliance/evm";
import type { Hex } from "viem";
import { z } from "zod";

const key = z.string().regex(/^0x[0-9a-fA-F]{64}$/, "must be a 32-byte hex private key");

const envSchema = z.object({
  DATABASE_URL: z.string().min(1),
  RPC_URL: z.url(),
  // L2 supports Base Sepolia only. Mainnet waits for KMS (D13).
  CHAIN_ID: z.coerce.number().pipe(z.literal(CHAIN.BASE_SEPOLIA)).default(CHAIN.BASE_SEPOLIA),
  ENGINE_PRIVATE_KEY: key,
  GAS_WALLET_PRIVATE_KEY: key,
  MAX_FEE_PER_GAS_GWEI: z.coerce.number().positive().default(5),
  SANCTIONED_ADDRESSES: z.string().default(""),
  PORT: z.coerce.number().int().min(1).max(65535).default(8787),
  // The dashboard's public origin. Passkeys are bound to its host name (the WebAuthn RP ID).
  DASHBOARD_ORIGIN: z.string().optional(),
  // Email through Resend when set; otherwise emails are printed (development only).
  RESEND_API_KEY: z.string().regex(/^re_\S{8,}$/, "must be a Resend API key (re_…)").optional(),
  EMAIL_FROM: z.string().max(320).optional(),
});

export interface Config {
  readonly databaseUrl: string;
  readonly rpcUrl: string;
  readonly chainId: number;
  readonly enginePrivateKey: Hex;
  readonly gasWalletPrivateKey: Hex;
  readonly maxFeePerGas: bigint;
  readonly sanctioned: readonly string[];
  readonly port: number;
  readonly dashboard: { readonly origin: string; readonly rpId: string };
  readonly email: { readonly resendApiKey: string; readonly from: string } | null;
}

/**
 * WebAuthn needs a secure context: https, or http only on localhost. The RP ID can't be
 * an IP address, so 127.0.0.1 is refused: open the dashboard at http://localhost.
 */
function dashboardOrigin(raw: string): { origin: string; rpId: string } {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Invalid configuration: DASHBOARD_ORIGIN must be a URL.");
  }
  const secure = url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "localhost");
  if (!secure || url.origin !== raw.replace(/\/$/, "") || /^[\d.]+$|:/.test(url.hostname)) {
    throw new Error("Invalid configuration: DASHBOARD_ORIGIN must be an https origin (or http://localhost:<port>), with no path.");
  }
  return { origin: url.origin, rpId: url.hostname };
}

/** Reads and validates the environment. Error messages name the variable, never its value. */
export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`Invalid configuration: ${problems}`);
  }
  const e = parsed.data;
  if (e.ENGINE_PRIVATE_KEY.toLowerCase() === e.GAS_WALLET_PRIVATE_KEY.toLowerCase()) {
    throw new Error("Invalid configuration: the engine key and the gas wallet key must differ.");
  }
  if ((e.RESEND_API_KEY === undefined) !== (e.EMAIL_FROM === undefined)) {
    throw new Error("Invalid configuration: set RESEND_API_KEY and EMAIL_FROM together.");
  }
  return {
    databaseUrl: e.DATABASE_URL,
    rpcUrl: e.RPC_URL,
    chainId: e.CHAIN_ID,
    enginePrivateKey: e.ENGINE_PRIVATE_KEY as Hex,
    gasWalletPrivateKey: e.GAS_WALLET_PRIVATE_KEY as Hex,
    maxFeePerGas: BigInt(Math.round(e.MAX_FEE_PER_GAS_GWEI * 1e9)),
    sanctioned: e.SANCTIONED_ADDRESSES.split(",").map((a) => a.trim()).filter((a) => a.length > 0),
    port: e.PORT,
    dashboard: dashboardOrigin(e.DASHBOARD_ORIGIN ?? `http://localhost:${String(e.PORT)}`),
    email: e.RESEND_API_KEY === undefined || e.EMAIL_FROM === undefined ? null : { resendApiKey: e.RESEND_API_KEY, from: e.EMAIL_FROM },
  };
}
