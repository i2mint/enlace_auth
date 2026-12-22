import { isWriteConflict } from "@zodal/store";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { createUserStoreProvider, isOwnerChanged, ItemNotFound } from "../src/zodal";
import { fakeEnlace } from "./fakeEnlace";

const Note = z.object({ id: z.string(), title: z.string(), stars: z.number().default(0) });
type Note = z.infer<typeof Note>;

function setup(schema?: typeof Note) {
  const server = fakeEnlace();
  const notes = createUserStoreProvider<Note>({
    app: "notes",
    prefix: "note/",
    fetch: server.fetch,
    ...(schema ? { schema } : {}),
  });
  return { server, notes };
}

type Provider = ReturnType<typeof createUserStoreProvider<Note>>;

describe("createUserStoreProvider", () => {
  it("creates items under the prefix, with the key as the id", async () => {
    const { server, notes } = setup(Note);
    const a = await notes.create({ id: "a", title: "first" });
    expect(a).toEqual({ id: "a", title: "first", stars: 0 });
    expect(server.value("note/a")).toEqual({ id: "a", title: "first", stars: 0 });
    const b = await notes.create({ title: "no id given" });
    expect(b.id).toMatch(/^[0-9a-f-]{36}$/);
    await expect(notes.create({ id: "a", title: "again" })).rejects.toThrow(/already exists/);
  });

  it("lists, filters, searches, sorts and pages in the browser", async () => {
    const { server, notes } = setup(Note);
    for (const [id, title, stars] of [
      ["a", "apple", 3],
      ["b", "banana", 1],
      ["c", "cherry", 2],
    ] as const) {
      await notes.create({ id, title, stars });
    }
    server.write("other", { id: "x", title: "outside the prefix" });
    const all = await notes.getList({ sort: [{ id: "stars", desc: true }] });
    expect(all.total).toBe(3);
    expect(all.data.map((n) => n.id)).toEqual(["a", "c", "b"]);
    const found = await notes.getList({ search: "ban" });
    expect(found.data.map((n) => n.id)).toEqual(["b"]);
    const page = await notes.getList({ sort: [{ id: "title", desc: false }], pagination: { page: 2, pageSize: 2 } });
    expect(page).toMatchObject({ total: 3, data: [{ id: "c" }] });
  });

  it("the key decides the id, whatever the stored value says", async () => {
    const { server, notes } = setup();
    server.write("note/real", { id: "spoofed", title: "t" });
    expect((await notes.getOne("real")).id).toBe("real");
  });

  it("update merges, and after a 412 merges the same fields into the newer copy", async () => {
    const { server, notes } = setup(Note);
    await notes.create({ id: "a", title: "old", stars: 1 });
    let raced = false;
    server.holdWith(({ method }) => {
      if (method === "PUT" && !raced) {
        raced = true; // another device saves between our read and our write
        server.write("note/a", { id: "a", title: "old", stars: 9 });
      }
    });
    const updated = await notes.update("a", { title: "new" });
    expect(updated).toEqual({ id: "a", title: "new", stars: 9 });
    expect(server.value("note/a")).toEqual({ id: "a", title: "new", stars: 9 });
  });

  it("an item the schema rejects is left out of lists and never written over", async () => {
    const { server, notes } = setup(Note);
    await notes.create({ id: "ok", title: "fine" });
    const newer = { id: "bad", title: 42 };
    server.write("note/bad", newer);
    expect((await notes.getList({})).data.map((n) => n.id)).toEqual(["ok"]);
    await expect(notes.getOne("bad")).rejects.toThrow(/cannot read/);
    await expect(notes.update("bad", { title: "x" })).rejects.toThrow(/cannot read/);
    expect(server.value("note/bad")).toEqual(newer);
  });

  it("missing ids reject singly and are skipped in bulk", async () => {
    const { notes } = setup(Note);
    await notes.create({ id: "a", title: "a" });
    await expect(notes.getOne("zz")).rejects.toBeInstanceOf(ItemNotFound);
    await expect(notes.update("zz", { title: "x" })).rejects.toBeInstanceOf(ItemNotFound);
    await expect(notes.delete("zz")).rejects.toBeInstanceOf(ItemNotFound);
    expect((await notes.updateMany(["a", "zz"], { stars: 5 })).map((n) => n.id)).toEqual(["a"]);
    await notes.deleteMany(["a", "zz"]);
    expect((await notes.getList({})).total).toBe(0);
  });

  it("exposes the ETag as a version, and a stale versioned write is a WriteConflict", async () => {
    const { server, notes } = setup(Note);
    await notes.create({ id: "a", title: "t" });
    const read = await notes.getVersioned!("a");
    server.write("note/a", { id: "a", title: "elsewhere", stars: 0 });
    const conflict = await notes.updateIfVersion!("a", { title: "mine" }, read.version).catch((e) => e);
    expect(isWriteConflict(conflict)).toBe(true);
    await expect(notes.deleteIfVersion!("a", read.version)).rejects.toSatisfy(isWriteConflict);
    const fresh = await notes.getVersioned!("a");
    const done = await notes.updateIfVersion!("a", { title: "mine" }, fresh.version);
    expect(done.item.title).toBe("mine");
    await notes.deleteIfVersion!("a", done.version);
    expect(server.value("note/a")).toBeUndefined();
  });

  it("upsert writes unconditionally and needs an id", async () => {
    const { server, notes } = setup(Note);
    server.write("note/a", { id: "a", title: "before", stars: 0 });
    await notes.upsert!({ id: "a", title: "after", stars: 2 });
    expect(server.value("note/a")).toEqual({ id: "a", title: "after", stars: 2 });
    await expect(notes.upsert!({ title: "x" } as Note)).rejects.toThrow(/needs the item's id/);
  });

  it("says what it supports", () => {
    expect(setup().notes.getCapabilities!()).toMatchObject({ versioned: true, canUpsert: true, serverSort: false });
  });
});

describe("writes name the store the page last read", () => {
  const Note = z.object({ id: z.string(), text: z.string() });
  const setup = () => {
    const server = fakeEnlace();
    server.write("note/a", { text: "ann's" });
    const notes = createUserStoreProvider({
      app: "notes",
      prefix: "note/",
      schema: Note,
      fetch: server.fetch,
    });
    return { server, notes };
  };
  const isOwnerChanged = (e: unknown) => e instanceof Error && e.name === "OwnerChanged";

  it("a create from a form drawn for another account is refused", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    server.signIn("bob@example.com"); // in another tab
    await expect(notes.create({ text: "typed as ann" } as never)).rejects.toSatisfy(isOwnerChanged);
    expect(server.value("note/a")).toBeUndefined(); // nothing in bob's store
  });

  it("so are an upsert (though it reads first) and a delete", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    server.signIn("bob@example.com");
    server.write("note/a", { text: "bob's" });
    await expect(notes.upsert!({ id: "b", text: "x" })).rejects.toSatisfy(isOwnerChanged);
    await expect(notes.delete("a")).rejects.toSatisfy(isOwnerChanged);
    expect(server.value("note/a")).toEqual({ text: "bob's" });
    expect(server.value("note/b")).toBeUndefined();
  });

  it("the read-then-save flow is refused too (getVersioned, getOne)", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    server.signIn("bob@example.com");
    server.write("note/a", { text: "bob's" });
    await expect(notes.getVersioned!("a")).rejects.toSatisfy(isOwnerChanged);
    await expect(notes.getOne("a")).rejects.toSatisfy(isOwnerChanged);
    await expect(notes.update("a", { text: "ann's edit" })).rejects.toSatisfy(isOwnerChanged);
    expect(server.value("note/a")).toEqual({ text: "bob's" });
  });

  it("updateIfVersion with a version read as the old account is refused", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    const { version } = await notes.getVersioned!("a"); // ann's copy
    server.signIn("bob@example.com");
    server.write("note/a", { text: "ann's" }); // same content: same version
    await expect(notes.updateIfVersion!("a", { text: "x" }, version)).rejects.toSatisfy(
      isOwnerChanged,
    );
    expect(server.value("note/a")).toEqual({ text: "ann's" });
  });

  it("a bulk delete of ids the new account lacks says so, not silent success", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    server.signIn("bob@example.com"); // bob has no note/a
    await expect(notes.deleteMany(["a"])).rejects.toSatisfy(isOwnerChanged);
    await expect(notes.updateMany(["a"], { text: "x" })).rejects.toSatisfy(isOwnerChanged);
  });

  it("OwnerChanged is exported from the zodal entry", async () => {
    const zodal = await import("../src/zodal");
    expect(typeof zodal.isOwnerChanged).toBe("function");
    expect(new zodal.OwnerChanged(null)).toBeInstanceOf(Error);
  });

  it("after reading the new account's store, writes follow it", async () => {
    const { server, notes } = setup();
    await notes.getList({});
    server.signIn("bob@example.com");
    expect((await notes.getList({})).data).toEqual([]); // bob's (empty) store
    await notes.create({ id: "c", text: "bob's" });
    expect(server.value("note/c")).toEqual({ id: "c", text: "bob's" });
  });
});

describe("whose store it is", () => {
  it("is not known before the first read, then the server's tag, never an address", async () => {
    const { server, notes } = setup();
    expect(notes.owner()).toBeNull();
    await notes.getList({});
    const ann = notes.owner();
    expect(ann).toEqual(expect.any(String));
    expect(ann).not.toContain("ann");
    server.signIn("bob@example.com"); // in another tab: nothing here has seen it yet
    expect(notes.owner()).toBe(ann);
    await expect(notes.getOne("a")).rejects.toThrow();
    expect(notes.owner()).toBe(ann); // refused, and still the store writes name
    await notes.getList({});
    expect(notes.owner()).not.toBe(ann);
    server.signIn("ann@example.com");
    await notes.getList({});
    expect(notes.owner()).toBe(ann); // the same account, the same key
  });

  it("ownerReady guards the writes that follow, as a first read does", async () => {
    const { server, notes } = setup();
    const ann = await notes.ownerReady();
    expect(ann).toEqual(expect.any(String));
    expect(notes.owner()).toBe(ann);
    server.signIn("bob@example.com");
    await expect(notes.create({ title: "typed as ann" } as never)).rejects.toThrow(
      /someone else/i,
    );
  });

  it("ownerReady never gives the previous account's key", async () => {
    const { server, notes } = setup();
    const ann = await notes.ownerReady();
    server.signIn(null);
    await expect(notes.getList({})).rejects.toThrow();
    server.signIn("bob@example.com"); // the same page, no reload
    await expect(notes.ownerReady()).rejects.toSatisfy(isOwnerChanged);
    await notes.getList({});
    const bob = await notes.ownerReady();
    expect(bob).toEqual(expect.any(String));
    expect(bob).not.toBe(ann);
  });

  it("an answer overtaken by another account's listing is refused, not returned", async () => {
    const { server, notes } = setup();
    let letGo = () => {};
    const held = new Promise<void>((go) => (letGo = go));
    server.holdWith(({ url }) => (url.includes("owner-probe") ? held : undefined));
    const late = notes.ownerReady();
    server.signIn("bob@example.com");
    await notes.getList({});
    const bob = notes.owner();
    server.signIn("ann@example.com"); // the held request is answered as ann's
    letGo();
    await expect(late).rejects.toSatisfy(isOwnerChanged);
    expect(notes.owner()).toBe(bob);
  });

  it("a copy begun for one account stops when a listing moves the page to another", async () => {
    const { server, notes } = setup();
    const who = await notes.ownerReady();
    for (const id of ["one", "two"]) {
      if (notes.owner() !== who) break;
      await notes.upsert!({ id, title: id, stars: 0 });
      server.signIn("bob@example.com"); // in another tab
      await notes.getList({}); // a refresh on focus
    }
    expect(server.value("note/one", { owner: "ann@example.com" })).toBeDefined();
    expect(server.value("note/two", { owner: "bob@example.com" })).toBeUndefined();
  });

  it.each<[string, (notes: ReturnType<typeof setup>["notes"]) => Promise<unknown>]>([
    ["upsert", (notes) => notes.upsert!({ id: "a", title: "ann's edit", stars: 0 })],
    ["update", (notes) => notes.update("a", { title: "ann's edit" })],
    ["updateMany", (notes) => notes.updateMany(["a"], { title: "ann's edit" })],
    ["delete", (notes) => notes.delete("a")],
    ["deleteMany", (notes) => notes.deleteMany(["a"])],
  ])("%s under way stays with its account when a listing moves the page", async (_, write) => {
    const { server, notes } = setup();
    for (const owner of ["ann@example.com", "bob@example.com"]) {
      server.write("note/a", { title: "as it was" }, { owner });
    }
    await notes.getList({});
    let letGo = () => {};
    const held = new Promise<void>((go) => (letGo = go));
    server.holdWith(({ method, url }) =>
      method === "GET" && url.endsWith("/note/a") ? held : undefined,
    );
    const writing = write(notes); // it reads first
    server.signIn("bob@example.com");
    await notes.getList({}); // the page is bob's now
    letGo();
    await expect(writing).rejects.toSatisfy(isOwnerChanged);
    expect(server.value("note/a")).toEqual({ title: "as it was" });
  });

  describe("another account signs in between a write's read and what follows it", () => {
    type Notes = ReturnType<typeof setup>["notes"];
    const edit = { title: "ann's edit" };
    const writes: [string, (notes: Notes, version: string) => Promise<unknown>][] = [
      ["upsert", (notes) => notes.upsert!({ id: "a", stars: 0, ...edit })],
      ["upsert of a new item", (notes) => notes.upsert!({ id: "new", stars: 0, ...edit })],
      ["update", (notes) => notes.update("a", edit)],
      ["updateMany", (notes) => notes.updateMany(["a", "b"], edit)],
      ["delete", (notes) => notes.delete("a")],
      ["deleteMany", (notes) => notes.deleteMany(["a", "b"])],
      ["updateIfVersion", (notes, version) => notes.updateIfVersion!("a", edit, version)],
    ];
    /** The page's provider; `then` runs once the first read of `key` (or write, with `on`) is answered, before the page sees it. */
    async function interrupted(
      key: string,
      then: (notes: Notes) => Promise<unknown>,
      on: "read" | "write" = "read",
    ) {
      const server = fakeEnlace();
      for (const owner of ["bob@example.com", "ann@example.com"]) {
        for (const id of ["a", "b"]) {
          server.write(`note/${id}`, { title: "as it was" }, { owner });
        }
      }
      server.signIn("ann@example.com");
      const plain = createUserStoreProvider<Note>({ app: "notes", prefix: "note/", fetch: server.fetch });
      const version = String((await plain.getVersioned!("a")).version);
      let left = 1;
      const notes: Notes = createUserStoreProvider<Note>({
        app: "notes",
        prefix: "note/",
        fetch: async (url, init) => {
          const res = await server.fetch(url as string, init);
          const did = (init?.method ?? "GET") === "GET" ? "read" : "write";
          if (did === on && String(url).endsWith(`/note/${key}`) && left-- > 0) {
            server.signIn("bob@example.com");
            await then(notes);
          }
          return res;
        },
      });
      const bobs = () =>
        ["a", "b", "new"].map((id) => server.value(`note/${id}`, { owner: "bob@example.com" }));
      return { notes, bobs, version };
    }
    const untouched = [{ title: "as it was" }, { title: "as it was" }, undefined];

    it.each(writes)("%s is refused, though a listing moved the page", async (name, write) => {
      const key = name === "upsert of a new item" ? "new" : "a";
      const { notes, bobs, version } = await interrupted(key, (n) => n.getList({}));
      await notes.getList({});
      await expect(write(notes, version)).rejects.toSatisfy(isOwnerChanged);
      expect(bobs()).toEqual(untouched);
    });

    it.each(writes)("%s is refused, though the page had read nothing", async (name, write) => {
      const key = name === "upsert of a new item" ? "new" : "a";
      const { notes, bobs, version } = await interrupted(key, async () => undefined);
      await expect(write(notes, version)).rejects.toSatisfy(isOwnerChanged);
      expect(bobs()).toEqual(untouched);
    });

    it.each(writes.filter(([name]) => name.endsWith("Many")))(
      "%s stops when it happens between two items",
      async (_, write) => {
        const { notes, bobs, version } = await interrupted("a", (n) => n.getList({}), "write");
        await notes.getList({});
        await expect(write(notes, version)).rejects.toSatisfy(isOwnerChanged);
        expect(bobs()).toEqual(untouched);
      },
    );

    it("deleteIfVersion names the page's store", async () => {
      const { notes, bobs, version } = await interrupted("a", async () => undefined);
      await notes.getList({});
      await notes.getOne("a"); // bob signs in as this is answered
      await expect(notes.deleteIfVersion!("a", version)).rejects.toSatisfy(isOwnerChanged);
      expect(bobs()).toEqual(untouched);
    });
  });

  describe("the README's copy-up loop", () => {
    type Notes = ReturnType<typeof setup>["notes"];
    const local = ["one", "two"].map((id) => ({ id, title: "local", stars: 0 }));
    async function copyUp(notes: Notes, record: Map<string, Set<string>>) {
      const who = await notes.ownerReady();
      if (who === null) return;
      const done = record.get(who) ?? new Set<string>();
      for (const item of local) {
        if (done.has(item.id)) continue;
        let there = true;
        try {
          await notes.getOne(item.id);
        } catch (e) {
          if (!(e instanceof ItemNotFound)) throw e;
          there = false;
        }
        if (notes.owner() !== who) break;
        if (!there) await notes.create(item);
        record.set(who, done.add(item.id));
      }
    }

    it("leaves what was edited in the account since", async () => {
      const { server, notes } = setup();
      await copyUp(notes, new Map());
      await notes.update("one", { title: "edited since" });
      await copyUp(notes, new Map()); // the record was lost
      expect(server.value("note/one")).toMatchObject({ title: "edited since" });
      expect(server.value("note/two")).toMatchObject({ title: "local" });
    });

    const cases = [1, 2, 3, 4, 5]
      .flatMap((at) => ["before", "after"].map((when) => [at, when] as const))
      .slice(1) // before the first answer, the whole copy is the other account's own
      .flatMap(([at, when]) => [true, false].map((has) => [at, when, has] as const));
    it.each(cases)(
      "another account at request %i (%s its answer; it has the item: %s): nothing theirs, nothing falsely recorded",
      async (at, when, has) => {
        const server = fakeEnlace();
        const bob = { owner: "bob@example.com" };
        if (has) for (const { id } of local) server.write(`note/${id}`, { title: "bob's" }, bob);
        let count = 0;
        const notes: Notes = createUserStoreProvider<Note>({
          app: "notes",
          prefix: "note/",
          fetch: async (url, init) => {
            const now = !String(url).endsWith("prefix=note%2F") && ++count === at;
            const change = async () => {
              server.signIn("bob@example.com"); // in another tab
              await notes.getList({}); // a refresh on focus
            };
            if (now && when === "before") await change();
            const res = await server.fetch(url as string, init);
            if (now && when === "after") await change();
            return res;
          },
        });
        const record = new Map<string, Set<string>>();
        await copyUp(notes, record).catch(() => undefined);
        for (const { id } of local) {
          const theirs = server.value(`note/${id}`, bob);
          expect(theirs).toEqual(has ? { title: "bob's" } : undefined);
          const recorded = [...record.values()].some((done) => done.has(id));
          if (recorded) {
            expect(server.value(`note/${id}`, { owner: "ann@example.com" })).toBeDefined();
          }
        }
      },
    );
  });

  it.each([
    ["update", (p: Provider) => p.update("a", { title: "ann's edit" })],
    ["upsert", (p: Provider) => p.upsert!({ id: "a", title: "ann's edit", stars: 1 })],
    ["delete", (p: Provider) => p.delete("a")],
  ])("%s begun while the first listing is under way must match its answer", async (_, write) => {
    const { server, notes } = setup();
    for (const owner of ["ann@example.com", "bob@example.com"]) {
      server.write("note/a", { title: "as it was" }, { owner });
    }
    const late = createUserStoreProvider<Note>({
      app: "notes",
      prefix: "note/",
      fetch: async (url, init) => {
        const res = await server.fetch(url as string, init);
        if (String(url).endsWith("/note/a") && (init?.method ?? "GET") === "GET") {
          answerListing(); // the listing, served as ann's, arrives during the write's read
          await listing;
        }
        if (String(url).includes("prefix=")) await held;
        return res;
      },
    });
    let answerListing = () => {};
    const held = new Promise<void>((go) => (answerListing = go));
    const listing = late.getList({});
    await notes.getList({}); // the listing above was served by now
    server.signIn("bob@example.com");
    await expect(write(late)).rejects.toSatisfy(isOwnerChanged);
    expect(server.value("note/a")).toEqual({ title: "as it was" });
  });

  it("only lists, so it works where a single key outside the share would not", async () => {
    const { server, notes } = setup();
    await notes.ownerReady();
    expect(server.calls()).toEqual([expect.stringMatching(/store\?prefix=note%2Fowner-probe$/)]);
  });

  it("says nothing when the reply does not name the store", async () => {
    const server = fakeEnlace();
    const notes = createUserStoreProvider<Note>({
      app: "notes",
      prefix: "note/",
      fetch: async (url, init) => {
        const res = await server.fetch(url as string, init);
        const headers = new Headers(res.headers);
        headers.delete("X-Store-Owner"); // a proxy
        return new Response(res.body, { status: res.status, headers });
      },
    });
    expect(await notes.ownerReady()).toBeNull();
    expect(notes.owner()).toBeNull();
  });

  it("ownerReady rejects for a visitor, and answers after the sign-in", async () => {
    const { server, notes } = setup();
    server.signIn(null);
    await expect(notes.ownerReady()).rejects.toThrow();
    expect(notes.owner()).toBeNull();
    server.signIn("ann@example.com");
    expect(await notes.ownerReady()).toEqual(expect.any(String));
  });
});
