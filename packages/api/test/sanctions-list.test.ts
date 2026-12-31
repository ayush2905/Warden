import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { MAX_LIST_AGE_MS, REFRESH_INTERVAL_MS, REFRESH_RETRY_MS, createSanctionsList, ofacSource, parseSdnList } from "../src/sanctions-list.js";
import { combineScreening, staticListScreening, type ScreeningPort } from "../src/screening.js";
import { sdnXml } from "./support/sdn.js";
import { actors, createStack, type Stack } from "./support/stack.js";

const LISTED = "0x1111111111111111111111111111111111111111";

describe("parsing SDN.XML", () => {
  it("takes every EVM address whatever its label, lowercased and unique", () => {
    const list = parseSdnList(
      sdnXml({
        listed: [
          { label: "USDC", address: "0xAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAaAa" },
          { label: "ARB", address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
          { label: "BSC", address: ` ${LISTED} ` },
          { label: "XBT", address: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq" },
          { label: "TRX", address: "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8" },
        ],
        remark: "Also uses 0x2222222222222222222222222222222222222222.",
      }),
    );
    expect(list).toMatchObject({ published: "2026-12-18", records: 1_200 });
    expect(list.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(list.addresses).toHaveLength(63);
    expect(list.addresses).toEqual(expect.arrayContaining(["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", LISTED, "0x2222222222222222222222222222222222222222"]));
  });

  const good = sdnXml();
  const broken: [string, string, RegExp][] = [
    ["an HTML error page", "<html>Service unavailable</html>", /not a complete SDN list/],
    ["a truncated download", good.slice(0, good.length / 2), /not a complete SDN list/],
    ["no publish date", good.replace("Publish_Date", "Other_Date"), /no publish date/],
    ["no record count", good.replace("Record_Count", "Other"), /no publish date or record count/],
    ["missing records", sdnXml({ statedRecords: 1_300 }), /states 1300 records but has 1200/],
    ["a new address format", good.replace("</idType>\n        <idNumber>", "</idType><note/>\n        <idNumber>"), /format we don't know/],
    ["a malformed address", sdnXml({ listed: [{ label: "ETH", address: "0x1234" }] }), /malformed 0x address/],
    ["too few records", sdnXml({ records: 999 }), /suspiciously small: 999 records/],
    ["too few addresses", sdnXml({ addresses: 49 }), /suspiciously small: 1200 records, 49/],
  ];
  it.each(broken)("refuses %s", (_, xml, message) => {
    expect(() => parseSdnList(xml)).toThrow(message);
  });
});

describe("downloading", () => {
  const answer = (body: string | null, status = 200) => () => Promise.resolve(new Response(body, { status }));

  it("asks OFAC and returns the text", async () => {
    const urls: string[] = [];
    const source = ofacSource({
      fetch: (url) => {
        urls.push(url as string);
        return answer("<sdnList/>")();
      },
    });
    expect(await source()).toBe("<sdnList/>");
    expect(urls).toEqual(["https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML"]);
  });

  it("refuses HTTP errors, empty answers, huge files and network failures, without provider text", async () => {
    await expect(ofacSource({ fetch: answer("nope", 503) })()).rejects.toThrow("OFAC answered HTTP 503.");
    await expect(ofacSource({ fetch: answer(null) })()).rejects.toThrow("OFAC answered HTTP 200.");
    await expect(ofacSource({ fetch: answer("x".repeat(100)), maxBytes: 99 })()).rejects.toThrow("larger than we accept");
    await expect(ofacSource({ fetch: () => Promise.reject(new Error("secret proxy url")), url: "https://x.test", timeoutMs: 5 })()).rejects.toThrow("OFAC could not be reached.");
  });

  it("uses the real fetch by default", async () => {
    await expect(ofacSource({ url: "http://127.0.0.1:1/none" })()).rejects.toThrow("OFAC could not be reached.");
  });
});

describe("the stored list", () => {
  let stack: Stack;
  beforeAll(async () => {
    stack = await createStack();
  });
  afterAll(async () => {
    await stack.close();
  });
  beforeEach(async () => {
    await stack.pool.query("update sanctions_state set sha256 = null, checked_ms = null, next_attempt_ms = 0, last_error = null");
    stack.ofac.next = sdnXml({ listed: [{ label: "USDT", address: LISTED }] });
  });
  const screen = (address: string) => stack.sanctions.screening.screen(address as `0x${string}`, stack.clock.now);

  it("is unavailable until the first download, so payments are held", async () => {
    expect(await screen(actors.northwind)).toMatchObject({ status: "unavailable", provider: "ofac-sdn:none" });
    expect(await stack.sanctions.status()).toEqual({ published: null, records: null, addresses: null, sha256: null, checkedAt: null, lastError: null, fresh: false });
  });

  it("screens case-insensitively and names the exact list", async () => {
    const list = await stack.sanctions.refresh();
    const provider = `ofac-sdn:2026-12-18:${list.sha256.slice(0, 12)}`;
    expect(await screen(LISTED.toUpperCase().replace("0X", "0x"))).toEqual({ address: LISTED, status: "sanctioned", provider, checkedAt: stack.clock.now });
    expect(await screen(actors.northwind)).toMatchObject({ status: "clear", provider });
    expect(await stack.sanctions.status()).toMatchObject({ published: "2026-12-18", records: 1_200, addresses: 61, checkedAt: stack.clock.now, fresh: true });
  });

  it("past 24h without a check: clear becomes unavailable, a match still rejects", async () => {
    await stack.sanctions.refresh();
    stack.clock.now += MAX_LIST_AGE_MS;
    expect(await screen(actors.northwind)).toMatchObject({ status: "clear" });
    stack.clock.now += 1;
    expect(await screen(actors.northwind)).toMatchObject({ status: "unavailable" });
    expect(await screen(LISTED)).toMatchObject({ status: "sanctioned" });
    // The same list again: still current, so it counts as fresh.
    await stack.sanctions.refresh();
    expect(await screen(actors.northwind)).toMatchObject({ status: "clear" });
  });

  it("a broken or older list never replaces the current one", async () => {
    const { sha256 } = await stack.sanctions.refresh();
    const refused: [string | Error, RegExp][] = [
      ["<html>", /not a complete SDN list/],
      [sdnXml({ published: "12/17/2026", addresses: 70 }), /older \(2026-12-17\) than the one we have \(2026-12-18\)/],
      [new Error("connect https://user:pw@proxy"), /./],
    ];
    for (const [next, message] of refused) {
      stack.ofac.next = next;
      await expect(stack.sanctions.refresh()).rejects.toThrow(message);
      expect(await stack.sanctions.status()).toMatchObject({ sha256, published: "2026-12-18" });
    }
    expect((await stack.sanctions.status()).lastError).toBe("Unexpected error while refreshing.");
    expect(await screen(LISTED)).toMatchObject({ status: "sanctioned" });
  });

  it("an operator can accept a list that shrank", async () => {
    stack.ofac.next = sdnXml({ addresses: 100 });
    await stack.sanctions.refresh();
    stack.ofac.next = sdnXml({ published: "12/20/2026", addresses: 79 });
    await expect(stack.sanctions.refresh()).rejects.toThrow("The list shrank from 100 to 79 addresses. An operator must accept it.");
    await stack.sanctions.refresh({ acceptSmaller: true });
    expect(await stack.sanctions.status()).toMatchObject({ published: "2026-12-20", addresses: 79, lastError: null });
  });

  it("refreshes every 6h, retries failures after 15 min, and never twice at once", async () => {
    expect(await Promise.all([stack.sanctions.refreshDue(), stack.sanctions.refreshDue()])).toEqual(expect.arrayContaining([true, false]));
    stack.clock.now += REFRESH_INTERVAL_MS - 1;
    expect(await stack.sanctions.refreshDue()).toBe(false);
    stack.clock.now += 1;
    stack.ofac.next = "<html>";
    await expect(stack.sanctions.refreshDue()).rejects.toThrow();
    expect(await stack.sanctions.refreshDue()).toBe(false);
    stack.clock.now += REFRESH_RETRY_MS;
    stack.ofac.next = sdnXml();
    expect(await stack.sanctions.refreshDue()).toBe(true);
  });

  it("a database without the state row screens as unavailable", async () => {
    await stack.pool.query("create table saved_state as select * from sanctions_state");
    await stack.pool.query("delete from sanctions_state");
    expect(await screen(LISTED)).toMatchObject({ status: "unavailable" });
    await stack.pool.query("insert into sanctions_state select * from saved_state");
  });

  it("is a fresh object per pool and clock", () => {
    expect(createSanctionsList({ pool: stack.pool, now: () => 0, source: () => Promise.resolve("") })).toHaveProperty("refresh");
  });
});

describe("combining sources", () => {
  const source = (status: "clear" | "sanctioned" | "unavailable", provider: string, checkedAt = 10): ScreeningPort => ({
    screen: (address) => Promise.resolve({ address, status, provider, checkedAt }),
  });
  const failing: ScreeningPort = { screen: () => Promise.reject(new Error("db down")) };
  const run = (...sources: [ScreeningPort, ...ScreeningPort[]]) => combineScreening(sources).screen(actors.northwind, 10);

  it("one match rejects, whatever the others say", async () => {
    expect(await run(source("clear", "a"), source("sanctioned", "b"), failing)).toEqual({ address: actors.northwind, status: "sanctioned", provider: "b", checkedAt: 10 });
  });
  it("one failure or outage means unavailable, never clear", async () => {
    expect(await run(source("clear", "a"), failing)).toMatchObject({ status: "unavailable", provider: "failed" });
    expect(await run(source("unavailable", "a"), source("clear", "b"))).toMatchObject({ status: "unavailable", provider: "a" });
  });
  it("clear names every source and the oldest check", async () => {
    expect(await run(source("clear", "a", 7), staticListScreening([]))).toEqual({ address: actors.northwind, status: "clear", provider: "a..static-list", checkedAt: 7 });
  });
});
