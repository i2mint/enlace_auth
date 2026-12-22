import { isWriteConflict } from "@zodal/store";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { createUserStoreProvider, ItemNotFound } from "../src/zodal";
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

  it("ownerReady asks once, and guards the writes that follow", async () => {
    const { server, notes } = setup();
    const ann = await notes.ownerReady();
    expect(ann).toEqual(expect.any(String));
    expect(notes.owner()).toBe(ann);
    const asked = server.calls().length;
    expect(await notes.ownerReady()).toBe(ann);
    expect(server.calls()).toHaveLength(asked);
    server.signIn("bob@example.com");
    await expect(notes.create({ title: "typed as ann" } as never)).rejects.toThrow(
      /someone else/i,
    );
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
