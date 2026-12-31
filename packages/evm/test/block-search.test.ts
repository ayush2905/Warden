import { describe, expect, it } from "vitest";
import { searchBlocks } from "../src/block-search.js";

/** A provider that refuses ranges above `limit` blocks and has one event at `at`. */
function provider(limit: bigint, at: bigint | null = null) {
  const accepted: [bigint, bigint][] = [];
  return {
    accepted,
    find: (from: bigint, to: bigint): Promise<string | null> => {
      if (to - from + 1n > limit) return Promise.reject(new Error(`limited to a ${String(limit)} range`));
      accepted.push([from, to]);
      return Promise.resolve(at !== null && at >= from && at <= to ? "event" : null);
    },
  };
}

describe("searchBlocks", () => {
  it("uses one request when the provider allows the range", async () => {
    const p = provider(5_000n, 1_500n);
    expect(await searchBlocks({ from: 1_000n, to: 4_000n, find: p.find })).toEqual({ found: "event", searchedTo: 4_000n });
    expect(p.accepted).toEqual([[1_000n, 4_000n]]);
  });

  it("shrinks to a 200-block limit and covers every block once, without gaps", async () => {
    const p = provider(200n);
    expect(await searchBlocks({ from: 1_000n, to: 3_000n, find: p.find })).toEqual({ found: null, searchedTo: 3_000n });
    expect(p.accepted[0]?.[0]).toBe(1_000n);
    expect(p.accepted.at(-1)?.[1]).toBe(3_000n);
    for (const [i, [from]] of p.accepted.entries()) if (i > 0) expect(from).toBe((p.accepted[i - 1]?.[1] ?? 0n) + 1n);
  });

  it.each([1_000n, 1_199n, 1_200n, 3_000n])("finds an event at block %s, including range edges", async (at) => {
    expect((await searchBlocks({ from: 1_000n, to: 3_000n, find: provider(200n, at).find })).found).toBe("event");
  });

  it("stops at the request budget and says how far it got; the caller can continue", async () => {
    const p = provider(200n, 9_000n);
    let from = 0n;
    let rounds = 0;
    for (;;) {
      const result = await searchBlocks({ from, to: 10_000n, find: p.find });
      rounds += 1;
      if (result.found !== null) break;
      expect(result.searchedTo).toBeLessThan(9_000n);
      expect(result.searchedTo).toBeGreaterThanOrEqual(from);
      from = result.searchedTo + 1n;
    }
    expect(rounds).toBeGreaterThan(1);
  });

  it("throws when nothing could be searched: never mistaken for 'not there'", async () => {
    await expect(searchBlocks({ from: 1n, to: 5_000n, find: () => Promise.reject(new Error("rpc down")) })).rejects.toThrow("rpc down");
  });

  it("keeps its progress when the provider fails midway", async () => {
    let calls = 0;
    const find = () => (++calls === 1 ? Promise.resolve(null) : Promise.reject(new Error("rpc down")));
    expect(await searchBlocks({ from: 1n, to: 500n, find, maxRange: 100n, minRange: 100n })).toEqual({ found: null, searchedTo: 100n });
  });

  it("has nothing to do when the range is empty", async () => {
    expect(await searchBlocks({ from: 10n, to: 9n, find: provider(1n).find })).toEqual({ found: null, searchedTo: 9n });
  });
});
