import type { ScreeningSnapshot } from "@agent-compliance/core";
import type { Address } from "viem";

/** Sanctions screening (D7, D27). L4 adds the TRM adapter; L2 uses a fixed list. */
export interface ScreeningPort {
  screen(address: Address, now: number): Promise<ScreeningSnapshot>;
}

/** Screens against a fixed list of sanctioned addresses. For development and tests only. */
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
