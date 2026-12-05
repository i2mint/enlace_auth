/**
 * Regressions from the adversarial review of the first version (PR #125): each
 * test failed on that version.
 */
import { isWriteConflict } from "@zodal/store";
import { type ContractRow, providerContract } from "@zodal/store/testing";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { createStoreClient, createUserDoc, type FetchLike, StoreError } from "../src/index";
import { createUserStoreProvider, newId } from "../src/zodal";
import { fakeEnlace } from "./fakeEnlace";

const Schema = z.object({ n: z.number().default(0) });
const puts = (server: ReturnType<typeof fakeEnlace>) =>
  server.requests.filter((r) => r.method === "PUT");

describe("createUserDoc after review", () => {
  it("a change queued behind the one that found an unreadable copy never writes", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    const newer = { n: "from a newer page" };
    server.write("prefs", newer);
    const a = doc.change((d) => ({ n: d.n + 1 }));
    const b = doc.change((d) => ({ n: d.n + 10 }));
    await a;
    await b;
    expect(server.value("prefs")).toEqual(newer);
    expect(puts(server)).toHaveLength(1); // a's attempt (412); b never wrote
    expect(doc.get()).toMatchObject({ readOnly: true, saving: false });
    expect(doc.get().error).toMatch(/reload/);
  });

  it("a reset whose load fails shows no document, nothing pending, saving off", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    void doc.change(() => ({ n: 2 }));
    server.fail(503, 503); // the save, then the reset's read
    await expect(doc.load({ reset: true })).rejects.toThrow(/503/);
    expect(doc.get()).toMatchObject({ saving: false, value: null });
  });

  it("signing out mid-save ends with no document and saving off", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    server.holdWith(async ({ method }) => {
      if (method === "PUT") await gate;
    });
    const a = doc.change(() => ({ n: 2 }));
    await new Promise((r) => setTimeout(r, 5));
    server.holdWith(null);
    server.signIn(null);
    const loaded = doc.load(); // a refresh waits for the save on the wire
    release();
    await loaded;
    await a;
    expect(doc.get()).toMatchObject({ value: null, saving: false });
  });

  it("an account switch (reset) clears the old document from view at once", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 100 }); // ann's
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn("bob@example.com");
    server.write("prefs", { n: 5 }); // bob's
    const loaded = doc.load({ reset: true });
    expect(doc.get()).toMatchObject({ value: null, loaded: false });
    await doc.change((d) => ({ n: d.n + 1 })); // no document yet: ignored
    await loaded;
    expect(doc.get().value).toEqual({ n: 5 });
    expect(server.value("prefs", { owner: "ann@example.com" })).toEqual({ n: 100 });
    expect(puts(server)).toHaveLength(0);
  });

  it("a refresh during a save keeps both the in-flight and the queued change", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 0 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let held = false;
    server.holdWith(async ({ method }) => {
      if (method === "PUT" && !held) {
        held = true;
        await gate;
      }
    });
    const a = doc.change((d) => ({ n: d.n + 1 })); // on the wire
    const b = doc.change((d) => ({ n: d.n + 10 })); // queued
    await new Promise((r) => setTimeout(r, 5));
    const refreshed = doc.load();
    expect(doc.get().value).toEqual({ n: 11 }); // nothing typed vanishes
    release();
    await refreshed;
    await a;
    await b;
    expect(server.value("prefs")).toEqual({ n: 11 });
    expect(doc.get()).toMatchObject({ value: { n: 11 }, saving: false, error: null });
  });

  it("a refresh reads what the save on the wire left, not the copy from before it", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 0 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    server.holdWith(async ({ method }) => {
      if (method === "PUT") await gate;
    });
    const a = doc.change(() => ({ n: 7 }));
    await new Promise((r) => setTimeout(r, 5));
    server.holdWith(null);
    const refreshed = doc.load();
    release();
    await refreshed;
    expect(doc.get()).toMatchObject({ value: { n: 7 }, saving: false });
    await a;
    const order = server.requests.filter((r) => !r.url.startsWith("/auth/csrf")).map((r) => r.method);
    expect(order).toEqual(["GET", "PUT", "GET"]); // the refresh read after the save landed
  });

  it("a change made during a superseded refresh survives the newer one", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 0 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    const first = doc.load();
    const changed = doc.change((d) => ({ n: d.n + 1 }));
    const second = doc.load();
    await first;
    await second;
    await changed;
    expect(server.value("prefs")).toEqual({ n: 1 });
    expect(doc.get()).toMatchObject({ value: { n: 1 }, saving: false });
  });

  it("another account signing in (another tab) never gets this page's change", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 }); // ann's
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn("bob@example.com"); // in another tab: this one is not told
    server.write("prefs", { n: 100 }); // bob's
    await doc.change((d) => ({ n: d.n + 1 }));
    await new Promise((r) => setTimeout(r, 10)); // the reload as bob
    expect(server.value("prefs")).toEqual({ n: 100 }); // bob's store untouched
    expect(server.value("prefs", { owner: "ann@example.com" })).toEqual({ n: 1 });
    expect(doc.get()).toMatchObject({ value: { n: 100 }, saving: false, loaded: true });
    expect(doc.get().error).toMatch(/someone else: one unsaved change was not saved/);
  });

  it("nor is a document created in the other account's store", async () => {
    const server = fakeEnlace();
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load(); // ann has none
    server.signIn("bob@example.com"); // nor has bob
    await doc.change((d) => ({ n: d.n + 1 }));
    expect(server.value("prefs")).toBeUndefined();
  });

  it("a plain refresh that finds another account drops this account's unsaved changes", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    server.holdWith(async ({ method }) => {
      if (method === "PUT") await gate;
    });
    const a = doc.change((d) => ({ n: d.n + 1 })); // on the wire, lands for ann
    const b = doc.change((d) => ({ n: d.n + 10 })); // queued
    await new Promise((r) => setTimeout(r, 5));
    server.holdWith(null);
    release();
    await a;
    server.signIn("bob@example.com");
    server.write("prefs", { n: 100 });
    // b is refused (409) as bob is now signed in; nothing of ann's reaches bob
    await doc.load();
    await b;
    expect(server.value("prefs")).toEqual({ n: 100 });
    expect(server.value("prefs", { owner: "ann@example.com" })).toEqual({ n: 2 });
    expect(doc.get().value).toEqual({ n: 100 });
  });

  it("two refreshes around a queued change never show a copy older than the save", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    const first = doc.load();
    const changed = doc.change((d) => ({ n: d.n + 1 }));
    const second = doc.load();
    await Promise.all([first, changed, second]);
    const order = server.requests.filter((r) => !r.url.startsWith("/auth/csrf")).map((r) => r.method);
    expect(order).toEqual(["GET", "GET", "PUT", "GET"]); // strictly in turn
    expect(doc.get()).toMatchObject({ value: { n: 2 }, saving: false });
  });

  it("a sign-out that drops unsaved changes says so", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn(null);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    server.holdWith(async ({ method }) => {
      if (method === "PUT") await gate;
    });
    const a = doc.change((d) => ({ n: d.n + 1 })); // still on the wire...
    const loaded = doc.load({ reset: true }); // ...when the page learns it is signed out
    release();
    await loaded;
    await a;
    expect(doc.get().value).toBeNull();
    expect(doc.get().error).toBe("The account changed: one unsaved change was not saved.");
  });

  it("a refresh right after a refused change does not erase what was dropped", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn("bob@example.com");
    server.write("prefs", { n: 100 });
    const changed = doc.change((d) => ({ n: d.n + 1 }));
    const refreshed = doc.load(); // the tab regains focus in the same tick
    await changed;
    await refreshed;
    expect(doc.get().value).toEqual({ n: 100 });
    expect(doc.get().error).toMatch(/one unsaved change was not saved/);
    await doc.load(); // and a later refresh still says it, until the user acts
    expect(doc.get().error).toMatch(/one unsaved change was not saved/);
    await doc.change((d) => ({ n: d.n + 5 })); // resolves once bob's copy is on screen
    expect(server.value("prefs")).toEqual({ n: 105 });
    expect(doc.get().error).toBeNull();
  });

  it("an owner change into an unreadable document says both things", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn("bob@example.com");
    server.write("prefs", { n: "a newer shape" });
    await doc.change((d) => ({ n: d.n + 1 }));
    expect(doc.get().error).toMatch(/not saved\. .*newer version/);
  });

  it("a reply without the owner header keeps the guard on", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    let strip = false;
    const fetch = async (url: string, init?: RequestInit) => {
      const res = await server.fetch(url, init);
      if (!strip) return res;
      const headers = new Headers(res.headers);
      headers.delete("X-Store-Owner"); // a proxy dropped it
      return new Response(await res.text(), { status: res.status, headers });
    };
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch });
    await doc.load();
    strip = true;
    await doc.load();
    server.signIn("bob@example.com");
    await doc.change((d) => ({ n: d.n + 1 }));
    expect(server.value("prefs")).toBeUndefined(); // still refused: the old tag was kept
    expect(warn).toHaveBeenCalledOnce();
    warn.mockRestore();
  });

  it("a reset frees the save queue from a request that never returns", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 1 });
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.holdWith(({ method }) => (method === "GET" ? new Promise<void>(() => {}) : undefined));
    void doc.load(); // a refresh whose GET hangs, holding the queue
    await new Promise((r) => setTimeout(r, 5)); // its GET is on the wire
    server.holdWith(null);
    await doc.load({ reset: true });
    await doc.change((d) => ({ n: d.n + 4 }));
    expect(server.value("prefs")).toEqual({ n: 5 });
    expect(doc.get()).toMatchObject({ value: { n: 5 }, saving: false });
  });

  it("uses the body's etag, so a proxy rewriting the ETag header costs no 412s", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 0 });
    const proxied: FetchLike = async (url, init) => {
      const res = await server.fetch(url, init);
      const headers = new Headers(res.headers);
      const tag = headers.get("ETag");
      if (tag) headers.set("ETag", `W/${tag.slice(0, -1)}-gzip"`);
      return new Response(await res.text(), { status: res.status, headers });
    };
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: proxied });
    await doc.load();
    await doc.change((d) => ({ n: d.n + 1 }));
    await doc.change((d) => ({ n: d.n + 1 }));
    expect(server.value("prefs")).toEqual({ n: 2 });
    expect(puts(server)).toHaveLength(2);
  });
});

describe("createStoreClient after review", () => {
  it.each([
    "../../other/store/k",
    "a/../../x",
    "a/./b",
    "./a",
    ".hidden",
    "a//b",
    "a/",
    "/a",
    "a\\b",
    "a%2Fb",
    "a%2e%2e",
    "a\u0000b",
    "a\ud800b",
    "x".repeat(1025),
    "",
  ])("refuses %j before sending anything", async (key) => {
    const server = fakeEnlace({ apps: ["notes", "other"] });
    const client = createStoreClient({ app: "notes", fetch: server.fetch });
    for (const call of [() => client.get(key), () => client.put(key, 1), () => client.remove(key)]) {
      const err = await call().catch((e) => e);
      expect(err).toBeInstanceOf(StoreError);
      expect(err.status).toBe(400);
    }
    expect(server.requests).toHaveLength(0);
  });

  it("does not replay a write refused with a 403 that is not the CSRF check", async () => {
    const server = fakeEnlace();
    let writes = 0;
    const gated: FetchLike = async (url, init) => {
      if (init?.method === "PUT") {
        writes++;
        return Response.json({ detail: "Not allowed for this account" }, { status: 403 });
      }
      return server.fetch(url, init);
    };
    const client = createStoreClient({ app: "notes", fetch: gated });
    await expect(client.put("k", 1)).rejects.toMatchObject({ status: 403 });
    expect(writes).toBe(1);
  });
});

describe("createUserStoreProvider after review", async () => {
  const cases = await providerContract({
    make: (seed) => {
      const server = fakeEnlace();
      for (const row of seed) server.write(`row/${row.id}`, row);
      return createUserStoreProvider<ContractRow>({ app: "notes", prefix: "row/", fetch: server.fetch });
    },
  });
  for (const c of cases) (c.skip ? it.skip : it)(`zodal contract: ${c.name}`, c.run);

  it("rebases on a PreconditionFailed from another copy of the package (the CJS builds)", async () => {
    const server = fakeEnlace();
    const real = createStoreClient({ app: "notes", fetch: server.fetch });
    class PreconditionFailed extends Error {
      readonly status = 412;
      constructor(readonly current: { value: unknown; etag: string | null }) {
        super("foreign copy");
        this.name = "PreconditionFailed";
      }
    }
    const foreign = {
      ...real,
      async put(key: string, value: unknown, c?: Parameters<typeof real.put>[2]) {
        try {
          return await real.put(key, value, c);
        } catch (e) {
          const cur = (e as { current?: { value: unknown; etag: string | null } }).current;
          if (cur) throw new PreconditionFailed(cur);
          throw e;
        }
      },
    };
    const notes = createUserStoreProvider<{ id: string; a?: number; b?: number }>({
      app: "notes",
      prefix: "n/",
      client: foreign,
    });
    await notes.create({ id: "x", a: 1 });
    let raced = false;
    server.holdWith(({ method }) => {
      if (method === "PUT" && !raced) {
        raced = true;
        server.write("n/x", { id: "x", a: 1, b: 2 });
      }
    });
    expect(await notes.update("x", { a: 5 })).toEqual({ id: "x", a: 5, b: 2 });
  });

  it("updateIfVersion on a deleted item is a WriteConflict", async () => {
    const server = fakeEnlace();
    const notes = createUserStoreProvider<{ id: string }>({ app: "notes", prefix: "n/", fetch: server.fetch });
    await notes.create({ id: "x" });
    const { version } = await notes.getVersioned!("x");
    server.remove("n/x");
    await expect(notes.updateIfVersion!("x", {}, version)).rejects.toSatisfy(isWriteConflict);
  });

  it("upsert never replaces an item the schema rejects", async () => {
    const server = fakeEnlace();
    const Note = z.object({ id: z.string(), title: z.string() });
    const notes = createUserStoreProvider<z.infer<typeof Note>>({
      app: "notes",
      prefix: "n/",
      schema: Note,
      fetch: server.fetch,
    });
    server.write("n/x", { id: "x", title: 42 });
    await expect(notes.upsert!({ id: "x", title: "mine" })).rejects.toThrow(/cannot read/);
    expect(server.value("n/x")).toEqual({ id: "x", title: 42 });
    await notes.upsert!({ id: "y", title: "new" });
    expect(server.value("n/y")).toEqual({ id: "y", title: "new" });
  });

  it("delete never removes an item the schema rejects", async () => {
    const server = fakeEnlace();
    const Note = z.object({ id: z.string(), title: z.string() });
    const notes = createUserStoreProvider<z.infer<typeof Note>>({
      app: "notes",
      prefix: "n/",
      schema: Note,
      fetch: server.fetch,
    });
    server.write("n/x", { id: "x", title: 42 });
    await expect(notes.delete("x")).rejects.toThrow(/cannot read/);
    await expect(notes.deleteMany(["x"])).rejects.toThrow(/cannot read/);
    expect(server.value("n/x")).toEqual({ id: "x", title: 42 });
  });

  it("reports a truncated listing", async () => {
    const server = fakeEnlace({ maxItems: 2 });
    for (const id of ["a", "b", "c"]) server.write(`n/${id}`, { id });
    const seen: number[] = [];
    const notes = createUserStoreProvider<{ id: string }>({
      app: "notes",
      prefix: "n/",
      fetch: server.fetch,
      onTruncated: ({ returned }) => seen.push(returned),
    });
    expect((await notes.getList({})).total).toBe(2);
    expect(seen).toEqual([2]);
  });

  it("makes v4 ids without randomUUID (a plain-http page)", () => {
    const original = globalThis.crypto.randomUUID;
    try {
      Object.defineProperty(globalThis.crypto, "randomUUID", { value: undefined, configurable: true });
      expect(newId()).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    } finally {
      Object.defineProperty(globalThis.crypto, "randomUUID", { value: original, configurable: true });
    }
  });
});
