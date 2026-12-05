/**
 * Regressions from the adversarial review of the first version (PR #125): each
 * test failed on that version.
 */
import { isWriteConflict } from "@zodal/store";
import { type ContractRow, providerContract } from "@zodal/store/testing";
import { describe, expect, it } from "vitest";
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

  it("a load() that fails mid-save leaves nothing pending and saving off", async () => {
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
    server.fail(500);
    await expect(doc.load()).rejects.toThrow(/500/);
    expect(doc.get()).toMatchObject({ saving: false, value: { n: 1 } });
    release();
    await a;
    await doc.change(() => ({ n: 3 }));
    expect(doc.get()).toMatchObject({ saving: false, value: { n: 3 }, error: null });
    expect(server.value("prefs")).toEqual({ n: 3 });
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
    await doc.load();
    release();
    await a;
    expect(doc.get()).toMatchObject({ value: null, saving: false });
  });

  it("a change made during an account switch is saved on the new account's copy, once", async () => {
    const server = fakeEnlace();
    server.write("prefs", { n: 100 }); // ann's
    const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
    await doc.load();
    server.signIn("bob@example.com");
    server.write("prefs", { n: 5 }); // bob's
    const loaded = doc.load();
    const changed = doc.change((d) => ({ n: d.n + 1 }));
    await loaded;
    expect(doc.get().value).toEqual({ n: 6 }); // shown on bob's copy, still pending
    await changed;
    expect(server.value("prefs")).toEqual({ n: 6 });
    expect(server.value("prefs", { owner: "ann@example.com" })).toEqual({ n: 100 });
    expect(puts(server)).toHaveLength(1); // no 412 round trip from ann's version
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
