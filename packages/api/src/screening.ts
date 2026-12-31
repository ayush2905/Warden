import type { ScreeningSnapshot } from "@agent-compliance/core";
import type { Address } from "viem";

/** Sanctions screening (D7, D27). The OFAC list is in sanctions-list.ts; vendors plug in here. */
export interface ScreeningPort {
  screen(address: Address, now: number): Promise<ScreeningSnapshot>;
}

/** Screens against a fixed list: the operator's own blocked addresses, on top of OFAC's. */
export function staticListScreening(sanctioned: Iterable<string>): ScreeningPort {
  const list = new Set([...sanctioned].map((a) => a.toLowerCase()));
  return {
    screen: (address, now) =>
      Promise.resolve({
        address: address.toLowerCase() as Address,
        status: list.has(address.toLowerCase()) ? "sanctioned" : "clear",
        provider: "static-list",
        checkedAt: now,
      }),
  };
}

/**
 * Asks every source. One match is enough to reject; "clear" needs every source to say so.
 * A source that fails counts as unavailable, which holds the payment (D19).
 */
export function combineScreening(sources: readonly [ScreeningPort, ...ScreeningPort[]]): ScreeningPort {
  return {
    async screen(address, now) {
      const results = await Promise.all(
        sources.map((s) =>
          s.screen(address, now).catch((): ScreeningSnapshot => ({ address: address.toLowerCase() as Address, status: "unavailable", provider: "failed", checkedAt: now })),
        ),
      );
      const status = results.some((r) => r.status === "sanctioned") ? "sanctioned" : results.some((r) => r.status === "unavailable") ? "unavailable" : "clear";
      // Name the sources behind the outcome. (".." because the engine's ids allow few characters.)
      const behind = results.filter((r) => r.status === status);
      return {
        address: address.toLowerCase() as Address,
        status,
        provider: behind.map((r) => r.provider).join("..").slice(0, 128),
        checkedAt: Math.min(...behind.map((r) => r.checkedAt)),
      };
    },
  };
}
