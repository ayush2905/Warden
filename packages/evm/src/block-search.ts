export interface BlockSearch<T> {
  readonly found: T | null;
  /** Every block up to this one was searched. Only `searchedTo >= to` means "not there". */
  readonly searchedTo: bigint;
}

/**
 * Searches blocks `from`..`to` in order, in ranges the provider accepts. Providers cap log
 * queries very differently (Base's public RPC: 200 blocks) and report it in different ways,
 * so any failure is retried with a quarter of the range (3200, 800, 200, 50).
 *
 * Bounded work: after `maxRequests`, or on a failure after some progress, it returns how
 * far it got and the caller continues from there. A failure with no progress is thrown.
 */
export async function searchBlocks<T>(params: {
  from: bigint;
  to: bigint;
  find: (from: bigint, to: bigint) => Promise<T | null>;
  maxRequests?: number;
  maxRange?: bigint;
  minRange?: bigint;
}): Promise<BlockSearch<T>> {
  const { from, to, find, maxRequests = 20, maxRange = 3_200n, minRange = 50n } = params;
  let range = maxRange;
  let next = from;
  for (let requests = 0; next <= to && requests < maxRequests; requests += 1) {
    const end = next + range - 1n < to ? next + range - 1n : to;
    let found: T | null;
    try {
      found = await find(next, end);
    } catch (error) {
      if (range > minRange) {
        range = range / 4n > minRange ? range / 4n : minRange;
        continue;
      }
      if (next > from) break;
      throw error;
    }
    if (found !== null) return { found, searchedTo: end };
    next = end + 1n;
  }
  return { found: null, searchedTo: next - 1n };
}
