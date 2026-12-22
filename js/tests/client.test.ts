import { describe, expect, it } from "vitest";

import { createStoreClient, csrfFromEndpoint, PreconditionFailed, StoreError } from "../src/index";
import { fakeEnlace } from "./fakeEnlace";

const make = (server = fakeEnlace(), extra = {}) => ({
  server,
  client: createStoreClient({ app: "notes", fetch: server.fetch, ...extra }),
});

describe("createStoreClient", () => {
  it("round-trips a value with its ETag, and says null for a missing key", async () => {
    const { client } = make();
    expect(await client.get("prefs")).toBeNull();
    const etag = await client.put("prefs", { theme: "dark" }, { ifNoneMatch: "*" });
    expect(await client.get("prefs")).toEqual({ value: { theme: "dark" }, etag });
  });

  it.each(["\uDC00", "a\uDC00", "\uD83D", "\uD83Da", "\uD83D\uDE00\uDE00"])(
    "refuses a key with half a character in it (%j), before sending anything",
    async (key) => {
      const { server, client } = make();
      await expect(client.get(key)).rejects.toThrow(/surrogate|character/i);
      expect(server.calls()).toEqual([]);
    },
  );

  it("takes a key with a whole one", async () => {
    const { client } = make();
    await client.put("a\u{1F600}\u{1F600}b", 1);
    expect((await client.get("a\u{1F600}\u{1F600}b"))?.value).toBe(1);
  });

  it("encodes each segment of a key and keeps / as a separator", async () => {
    const { server, client } = make();
    await client.put("note/a b?#", 1);
    expect(server.calls().at(-1)).toBe("PUT /api/notes/store/note/a%20b%3F%23");
    expect(server.value("note/a b?#")).toBe(1);
  });

  it("refuses a stale write with the server's current copy", async () => {
    const { server, client } = make();
    const etag = await client.put("k", 1);
    server.write("k", 2);
    const err = await client.put("k", 3, { ifMatch: etag }).catch((e) => e);
    expect(err).toBeInstanceOf(PreconditionFailed);
    expect(err.current.value).toBe(2);
    expect(server.value("k")).toBe(2);
    const created = await client.put("k", 4, { ifNoneMatch: "*" }).catch((e) => e);
    expect(created).toBeInstanceOf(PreconditionFailed);
  });

  it("lists under a prefix, sorted, with ETags", async () => {
    const { server, client } = make();
    server.write("note/b", { t: "b" });
    server.write("note/a", { t: "a" });
    server.write("other", 0);
    const { items, truncated } = await client.list("note/");
    expect(Object.keys(items)).toEqual(["note/a", "note/b"]);
    expect(items["note/a"]?.value).toEqual({ t: "a" });
    expect(truncated).toBe(false);
  });

  it("deletes, conditionally too, and says false for a missing key", async () => {
    const { server, client } = make();
    const etag = await client.put("k", 1);
    server.write("k", 2);
    await expect(client.remove("k", { ifMatch: etag })).rejects.toBeInstanceOf(PreconditionFailed);
    expect(await client.remove("k")).toBe(true);
    expect(await client.remove("k")).toBe(false);
  });

  it("fetches the CSRF token once, and refreshes it once on a 403", async () => {
    const { server, client } = make();
    await client.put("a", 1);
    await client.put("b", 2);
    expect(server.requests.filter((r) => r.url === "/auth/csrf")).toHaveLength(1);
    server.rotateCsrf();
    await client.put("c", 3);
    expect(server.value("c")).toBe(3);
    expect(server.requests.filter((r) => r.url === "/auth/csrf")).toHaveLength(2);
  });

  it("gives up after one refresh, with the server's words", async () => {
    const { client } = make(fakeEnlace(), { csrf: async () => "wrong" });
    const err = await client.put("k", 1).catch((e) => e);
    expect(err).toBeInstanceOf(StoreError);
    expect(err.status).toBe(403);
    expect(err.message).toMatch(/CSRF/);
  });

  it("does not cache a failed CSRF fetch", async () => {
    let calls = 0;
    const source = csrfFromEndpoint({
      fetch: async () => (++calls === 1 ? new Response("", { status: 503 }) : Response.json({ csrf: "t" })),
    });
    await expect(source()).rejects.toThrow(/503/);
    expect(await source()).toBe("t");
  });

  it("reaches a shared store with ?owner=, and only as far as the share goes", async () => {
    const server = fakeEnlace({ shares: { "bob@example.com": { "ann@example.com": "ro" } } });
    server.write("doc", { from: "bob" }, { owner: "bob@example.com" });
    const { client } = make(server, { owner: "bob@example.com" });
    expect((await client.get("doc"))?.value).toEqual({ from: "bob" });
    const err = await client.put("doc", {}).catch((e) => e);
    expect(err.status).toBe(404);
    expect(err.detail).toBe("no_access");
    const stranger = make(server, { owner: "carol@example.com" }).client;
    await expect(stranger.get("doc")).rejects.toMatchObject({ status: 404, detail: "no_access" });
  });

  it("reports a signed-out visitor and an app with no store as errors with their status", async () => {
    await expect(make(fakeEnlace({ user: null })).client.get("k")).rejects.toMatchObject({ status: 401 });
    const noStore = createStoreClient({ app: "elsewhere", fetch: fakeEnlace().fetch });
    await expect(noStore.get("k")).rejects.toMatchObject({ status: 404 });
  });
});


describe("a write over a store limit", () => {
  it("is a StoreError carrying the server's words and its detail", async () => {
    const fetch = async (url: string) =>
      url.startsWith("/auth/csrf")
        ? new Response(JSON.stringify({ csrf: "t" }), { status: 200 })
        : new Response(
            JSON.stringify({
              detail: { code: "over_limit", limit: "max_keys", max: 2, message: "at most 2 keys" },
            }),
            { status: 413, headers: { "Content-Type": "application/json" } },
          );
    const client = createStoreClient({ app: "notes", fetch });
    const error = await client.put("k", 1).catch((e) => e);
    expect(error).toBeInstanceOf(StoreError);
    expect(error.status).toBe(413);
    expect(error.message).toMatch(/at most 2 keys/);
    expect(error.detail).toMatchObject({ code: "over_limit", limit: "max_keys" });
  });
});
