import { createHash } from "node:crypto";
import type { Pool } from "pg";
import type { Address } from "viem";
import { inTransaction } from "./db.js";
import type { ScreeningPort } from "./screening.js";

/**
 * OFAC's Specially Designated Nationals list, from Treasury's own service (docs/adr/0008).
 * We download the whole list on a schedule, check it, and screen against our copy, so a
 * payment decision never waits for, or leaks a destination to, a third party.
 */
export const OFAC_SDN_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML";

const HOUR_MS = 60 * 60_000;
export const REFRESH_INTERVAL_MS = 6 * HOUR_MS;
/** The file is about 30 MB, so a failing source isn't hammered. */
export const REFRESH_RETRY_MS = 15 * 60_000;
/** Without a successful check for this long, screening is unavailable: payments are held (D19). */
export const MAX_LIST_AGE_MS = 24 * HOUR_MS;

/** Far below the real list (19,635 records, 127 addresses in December 2026): less means a broken file. */
const MIN_RECORDS = 1_000;
const MIN_ADDRESSES = 50;
const MAX_BYTES = 200 * 1024 * 1024;

/** A list we refuse to use. Messages are ours, so they are safe to log and store. */
export class SanctionsListError extends Error {
  override readonly name = "SanctionsListError";
}

export interface SanctionsList {
  /** OFAC's publish date, YYYY-MM-DD. */
  readonly published: string;
  readonly records: number;
  /** Lowercase, sorted, unique. */
  readonly addresses: readonly string[];
  /** SHA-256 of the exact file, so a decision can be traced to it. */
  readonly sha256: string;
}

/**
 * Extracts every EVM address from OFAC's SDN.XML. The currency label is ignored on purpose:
 * OFAC files 0x addresses under ETH, USDC, USDT, ARB, BSC and more, and the same key
 * controls the address on every EVM chain. Anything unexpected is an error, never a shorter list.
 */
export function parseSdnList(xml: string): SanctionsList {
  if (!/<sdnList[\s>]/.test(xml.slice(0, 2_000)) || !xml.trimEnd().endsWith("</sdnList>")) {
    throw new SanctionsListError("The file is not a complete SDN list.");
  }
  const date = /<Publish_Date>(\d{2})\/(\d{2})\/(\d{4})<\/Publish_Date>/.exec(xml);
  const stated = /<Record_Count>(\d+)<\/Record_Count>/.exec(xml);
  if (date === null || stated === null) throw new SanctionsListError("The list has no publish date or record count.");
  const records = xml.split("<sdnEntry>").length - 1;
  if (records !== Number(stated[1])) {
    throw new SanctionsListError(`The list states ${String(stated[1])} records but has ${String(records)}.`);
  }

  const labels = xml.split("Digital Currency Address - ").length - 1;
  const ids = [...xml.matchAll(/<idType>Digital Currency Address - [^<]*<\/idType>\s*<idNumber>([^<]*)<\/idNumber>/g)].map((m) => String(m[1]).trim());
  if (ids.length !== labels) throw new SanctionsListError("Some digital currency addresses are in a format we don't know.");
  const malformed = ids.some((id) => /^0x/i.test(id) && !/^0x[0-9a-fA-F]{40}$/.test(id));
  if (malformed) throw new SanctionsListError("The list has a malformed 0x address.");

  // The whole file, not only those fields: an address mentioned in a remark counts too.
  const addresses = [...new Set([...xml.matchAll(/\b0x[0-9a-fA-F]{40}\b/g)].map((m) => m[0].toLowerCase()))].sort();
  if (records < MIN_RECORDS || addresses.length < MIN_ADDRESSES) {
    throw new SanctionsListError(`The list is suspiciously small: ${String(records)} records, ${String(addresses.length)} EVM addresses.`);
  }
  return {
    published: `${String(date[3])}-${String(date[1])}-${String(date[2])}`,
    records,
    addresses,
    sha256: createHash("sha256").update(xml).digest("hex"),
  };
}

/** Returns the current SDN.XML. */
export type SanctionsSource = () => Promise<string>;

export function ofacSource(options: { url?: string; fetch?: typeof fetch; timeoutMs?: number; maxBytes?: number } = {}): SanctionsSource {
  const doFetch = options.fetch ?? fetch;
  const maxBytes = options.maxBytes ?? MAX_BYTES;
  return async () => {
    let bytes = 0;
    const chunks: Uint8Array[] = [];
    try {
      const response = await doFetch(options.url ?? OFAC_SDN_URL, { signal: AbortSignal.timeout(options.timeoutMs ?? 90_000) });
      if (!response.ok || response.body === null) throw new SanctionsListError(`OFAC answered HTTP ${String(response.status)}.`);
      for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
        bytes += chunk.byteLength;
        if (bytes > maxBytes) throw new SanctionsListError("The list is larger than we accept.");
        chunks.push(chunk);
      }
    } catch (error) {
      if (error instanceof SanctionsListError) throw error;
      throw new SanctionsListError("OFAC could not be reached.");
    }
    return Buffer.concat(chunks).toString("utf8");
  };
}

export interface SanctionsStatus {
  readonly published: string | null;
  readonly records: number | null;
  readonly addresses: number | null;
  readonly sha256: string | null;
  /** When we last confirmed we hold OFAC's current list. */
  readonly checkedAt: number | null;
  readonly lastError: string | null;
  readonly fresh: boolean;
}

const SOURCE = "ofac-sdn";

export function createSanctionsList(deps: { pool: Pool; now: () => number; source: SanctionsSource }) {
  const { pool, now, source } = deps;
  const isFresh = (checkedMs: string | null, at: number) => checkedMs !== null && at - Number(checkedMs) <= MAX_LIST_AGE_MS;

  /**
   * Downloads, checks and activates the current list. On any problem the previous list stays,
   * and stops being used once it is too old. A list that lost over 20% of its addresses is
   * refused unless an operator accepts it: OFAC does delist, but a broken export looks the same.
   */
  async function refresh(options: { acceptSmaller?: boolean } = {}): Promise<SanctionsList> {
    try {
      const list = parseSdnList(await source());
      await inTransaction(pool, async (client) => {
        const state = await client.query<{ published: string | null; count: number | null }>(
          `select l.published, cardinality(l.addresses) as count from sanctions_state s
           left join sanctions_lists l on l.sha256 = s.sha256 where s.source = $1 for update of s`,
          [SOURCE],
        );
        const previous = state.rows[0] as { published: string | null; count: number | null };
        if (previous.published !== null && list.published < previous.published) {
          throw new SanctionsListError(`The list is older (${list.published}) than the one we have (${previous.published}).`);
        }
        if (previous.count !== null && list.addresses.length < previous.count * 0.8 && options.acceptSmaller !== true) {
          throw new SanctionsListError(`The list shrank from ${String(previous.count)} to ${String(list.addresses.length)} addresses. An operator must accept it.`);
        }
        const at = now();
        await client.query(
          "insert into sanctions_lists (sha256, source, published, records, addresses, fetched_ms) values ($1, $2, $3, $4, $5, $6) on conflict do nothing",
          [list.sha256, SOURCE, list.published, list.records, list.addresses, at],
        );
        await client.query("update sanctions_state set sha256 = $2, checked_ms = $3, next_attempt_ms = $4, last_error = null where source = $1", [
          SOURCE,
          list.sha256,
          at,
          at + REFRESH_INTERVAL_MS,
        ]);
      });
      return list;
    } catch (error) {
      const reason = error instanceof SanctionsListError ? error.message : "Unexpected error while refreshing.";
      await pool.query("update sanctions_state set last_error = $2 where source = $1", [SOURCE, reason]);
      throw error;
    }
  }

  const screening: ScreeningPort = {
    async screen(address, at) {
      const result = await pool.query<{ checked_ms: string | null; published: string | null; sha256: string | null; listed: boolean | null }>(
        `select s.checked_ms, l.published, l.sha256, $2 = any(l.addresses) as listed from sanctions_state s
         left join sanctions_lists l on l.sha256 = s.sha256 where s.source = $1`,
        [SOURCE, address.toLowerCase()],
      );
      const row = result.rows[0];
      const usable = row !== undefined && row.published !== null && row.sha256 !== null;
      return {
        address: address.toLowerCase() as Address,
        // A match counts even on an old list; "clear" needs a current one.
        status: row?.listed === true ? "sanctioned" : usable && isFresh(row.checked_ms, at) ? "clear" : "unavailable",
        // Names the exact list, so the evidence shows what was checked.
        provider: usable ? `${SOURCE}:${String(row.published)}:${String(row.sha256).slice(0, 12)}` : `${SOURCE}:none`,
        checkedAt: at,
      };
    },
  };

  return {
    refresh,
    screening,

    /** Refreshes if it's time. Run by the sweeper; the lease keeps parallel sweepers from downloading twice. */
    async refreshDue(): Promise<boolean> {
      const at = now();
      const leased = await pool.query("update sanctions_state set next_attempt_ms = $3 where source = $1 and next_attempt_ms <= $2", [SOURCE, at, at + REFRESH_RETRY_MS]);
      if (leased.rowCount !== 1) return false;
      await refresh();
      return true;
    },

    async status(): Promise<SanctionsStatus> {
      const result = await pool.query<{ checked_ms: string | null; last_error: string | null; published: string | null; records: number | null; count: number | null; sha256: string | null }>(
        `select s.checked_ms, s.last_error, l.published, l.records, cardinality(l.addresses) as count, l.sha256
         from sanctions_state s left join sanctions_lists l on l.sha256 = s.sha256 where s.source = $1`,
        [SOURCE],
      );
      const row = result.rows[0] as (typeof result.rows)[number];
      return {
        published: row.published,
        records: row.records,
        addresses: row.count,
        sha256: row.sha256,
        checkedAt: row.checked_ms === null ? null : Number(row.checked_ms),
        lastError: row.last_error,
        fresh: isFresh(row.checked_ms, now()),
      };
    },
  };
}

export type Sanctions = ReturnType<typeof createSanctionsList>;
