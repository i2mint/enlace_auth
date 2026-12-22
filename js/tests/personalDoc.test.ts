import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import {
  createPersonalDoc,
  createStoreClient,
  deviceDocKey,
  type DeviceStorage,
  type FetchLike,
  type PersonalDocOptions,
} from "../src/index";
import { type FakeEnlace, fakeEnlace } from "./fakeEnlace";

const Schema = z.object({ stars: z.array(z.string()).default([]) });
type Doc = z.infer<typeof Schema>;

const ANN = "ann@example.com";
const BOB = "bob@example.com";
const KEY = deviceDocKey("notes", "stars");
const union = (a: Doc, b: Doc): Doc => ({ ...a, stars: [...new Set([...a.stars, ...b.stars])] });
const star = (id: string) => (d: Doc): Doc => ({ ...d, stars: [...d.stars, id] });

/** One device: entries shared by its tabs; a write in one tab fires `storage` in the others. */
function fakeDevice() {
  const entries = new Map<string, string>();
  const tabs: DeviceStorage[] = [];
  const broken = { read: false, write: false, remove: false };
  function tab(): DeviceStorage {
    const tellOthers = (key: string) => {
      for (const other of tabs.filter((t) => t !== self)) {
        globalThis.dispatchEvent(Object.assign(new Event("storage"), { key, storageArea: other }));
      }
    };
    const self: DeviceStorage = {
      getItem(k) {
        if (broken.read) throw new Error("storage is blocked");
        return entries.get(k) ?? null;
      },
      setItem(k, v) {
        if (broken.write) throw new Error("the quota has been exceeded");
        entries.set(k, v);
        tellOthers(k);
      },
      removeItem(k) {
        if (broken.remove) throw new Error("storage is blocked");
        entries.delete(k);
        tellOthers(k);
      },
    };
    tabs.push(self);
    return self;
  }
  return {
    entries,
    broken,
    tab,
    put: (value: unknown) => entries.set(KEY, JSON.stringify({ value })),
    value: () => (entries.has(KEY) ? JSON.parse(entries.get(KEY)!).value : undefined),
  };
}
type Device = ReturnType<typeof fakeDevice>;

function openTab(
  { server, device }: { server: FakeEnlace; device: Device },
  options: Partial<PersonalDocOptions<Doc>> = {},
) {
  return createPersonalDoc<Doc>({
    app: "notes",
    key: "stars",
    schema: Schema,
    merge: union,
    storage: device.tab(),
    fetch: server.fetch,
    ...options,
  });
}

function setup({ user = null as string | null, account = undefined as unknown, held = undefined as unknown } = {}) {
  const server = fakeEnlace({ user });
  const device = fakeDevice();
  if (account !== undefined) server.write("stars", account, { owner: user ?? ANN });
  if (held !== undefined) device.put(held);
  return { server, device, doc: openTab({ server, device }) };
}

const puts = (server: FakeEnlace) => server.requests.filter((r) => r.method === "PUT");

/** Hold the next PUT on the wire: `arrived` resolves when it is there, `release()` lets it go. */
function holdPut(server: FakeEnlace) {
  let release!: () => void;
  let here!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const arrived = new Promise<void>((r) => (here = r));
  server.holdWith(async ({ method }) => {
    if (method !== "PUT") return;
    server.holdWith(null);
    here();
    await gate;
  });
  return { arrived, release };
}

beforeEach(() => {
  const page = new EventTarget();
  vi.stubGlobal("addEventListener", page.addEventListener.bind(page));
  vi.stubGlobal("dispatchEvent", page.dispatchEvent.bind(page));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("createPersonalDoc, signed out", () => {
  it("knows nothing before the first load, and ignores a change until then", async () => {
    const { device, doc } = setup();
    expect(doc.get()).toMatchObject({ loaded: false, value: null, where: null });
    await doc.change(star("a"));
    expect(device.entries.size).toBe(0);
  });

  it("reads and writes the device, under the documented key, and sends no write", async () => {
    const { server, device, doc } = setup();
    expect(await doc.load()).toEqual({ stars: [] });
    expect(doc.get()).toEqual({
      loaded: true, value: { stars: [] }, saving: false, error: null, readOnly: false, where: "device",
    });
    await doc.change(star("a"));
    expect(doc.get().value).toEqual({ stars: ["a"] });
    expect([...device.entries]).toEqual([["enlace-store/device/notes/stars", '{"value":{"stars":["a"]}}']]);
    expect(puts(server)).toHaveLength(0);
    expect(await openTab({ server, device }).load()).toEqual({ stars: ["a"] }); // the next visit
  });

  it("keys never collide across apps and keys", () => {
    expect(deviceDocKey("a/b", "c")).not.toBe(deviceDocKey("a", "b/c"));
  });

  it("defaults to localStorage", async () => {
    const device = fakeDevice();
    vi.stubGlobal("localStorage", device.tab());
    const doc = openTab({ server: fakeEnlace({ user: null }), device }, { storage: undefined });
    await doc.load();
    await doc.change(star("a"));
    expect(device.value()).toEqual({ stars: ["a"] });
  });

  it.each<[string, FetchLike, RegExp | null]>([
    ["a static server's 404 page", async () => new Response("<h1>no</h1>", { status: 404 }), null],
    ["a dev server answering every path with its page", async () => new Response("<html>"), null],
    ["no answer at all", async () => Promise.reject(new TypeError("Failed to fetch")), /could not be reached/],
  ])("no platform there (%s): the device", async (_, fetch, error) => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const { server, device } = setup({ held: { stars: ["a"] } });
    const doc = openTab({ server, device }, { fetch });
    expect(await doc.load()).toEqual({ stars: ["a"] });
    expect(doc.get()).toMatchObject({ where: "device", loaded: true });
    if (error) expect(doc.get().error).toMatch(error);
    else expect(doc.get().error).toBeNull();
    await doc.change(star("b"));
    expect(doc.get()).toMatchObject({ value: { stars: ["a", "b"] }, error: null });
  });

  it("a platform that fails says nothing about who is there: nothing is chosen", async () => {
    const { server, device, doc } = setup({ user: ANN, held: { stars: ["a"] } });
    server.fail(503);
    await expect(doc.load()).rejects.toThrow(/503/);
    expect(doc.get()).toMatchObject({ where: null, value: null });
    await doc.change(star("x"));
    expect(device.value()).toEqual({ stars: ["a"] });
  });

  it("a change saved on the device clears what an earlier load failed with", async () => {
    const { server, device, doc } = setup({ user: ANN });
    await doc.load();
    server.signIn(null);
    await doc.change(star("lost")); // signed out meanwhile: said, and now on the device
    expect(doc.get()).toMatchObject({ where: "device", error: expect.stringMatching(/Signed out/) });
    server.fail(503);
    await doc.load().catch(() => undefined);
    expect(doc.get()).toMatchObject({ where: "device", error: expect.stringMatching(/503/) });
    await doc.change(star("a"));
    expect(device.value()).toEqual({ stars: ["a"] });
    expect(doc.get().error).toBeNull();
  });

  it("a failed save shows in error and leaves the screen on what is stored", async () => {
    const { device, doc } = setup({ held: { stars: ["a"] } });
    await doc.load();
    device.broken.write = true;
    await doc.change(star("b"));
    expect(doc.get()).toMatchObject({ value: { stars: ["a"] }, saving: false });
    expect(doc.get().error).toMatch(/quota/);
    device.broken.write = false;
    await doc.change(star("c"));
    expect(doc.get()).toMatchObject({ value: { stars: ["a", "c"] }, error: null });
  });

  it("storage that throws on every access: an empty document and an error, never a crash", async () => {
    vi.stubGlobal("localStorage", undefined);
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      get() {
        throw new Error("access is denied");
      },
    });
    const ctx = { server: fakeEnlace({ user: null }), device: fakeDevice() };
    const doc = openTab(ctx, { storage: undefined });
    expect(await doc.load()).toEqual({ stars: [] });
    expect(doc.get().error).toMatch(/access is denied/);
    await doc.change(star("a"));
    expect(doc.get()).toMatchObject({ value: { stars: [] }, where: "device" });
    globalThis.dispatchEvent(Object.assign(new Event("storage"), { key: null, storageArea: null }));
    ctx.server.signIn(ANN);
    expect(await doc.load()).toEqual({ stars: [] });
    expect(doc.get()).toMatchObject({ where: "account", error: null });
  });

  it.each([
    ["the schema rejects it", JSON.stringify({ value: { stars: "from a newer page" } })],
    ["it is not JSON", "{oops"],
    ["it is not an entry of ours", "[1]"],
  ])("a device copy is never overwritten when %s", async (_, raw) => {
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const { server, device, doc } = setup();
    device.entries.set(KEY, raw);
    expect(await doc.load()).toEqual({ stars: [] });
    expect(doc.get()).toMatchObject({ readOnly: true, where: "device" });
    await doc.change(star("a"));
    expect(doc.get().error).toMatch(/reload/);
    server.signIn(ANN);
    await doc.load();
    expect(doc.get().deviceCopy).toBeUndefined(); // it cannot be merged
    expect(await doc.adoptDeviceCopy()).toBe(false);
    doc.dismissDeviceCopy();
    expect(device.entries.get(KEY)).toBe(raw);
  });

  it("a change that throws, or gives a document the schema rejects, is dropped", async () => {
    const { device, doc } = setup({ held: { stars: ["a"] } });
    await doc.load();
    await doc.change(() => {
      throw new Error("bad change");
    });
    expect(doc.get()).toMatchObject({ error: "bad change", value: { stars: ["a"] } });
    await doc.change(() => ({ stars: 3 }) as unknown as Doc);
    await doc.change(() => undefined as unknown as Doc);
    expect(doc.get().error).toMatch(/cannot read/);
    expect(device.value()).toEqual({ stars: ["a"] });
  });

  it("two tabs: a change shows in the other, and neither undoes the other's", async () => {
    const { server, device, doc } = setup();
    const other = openTab({ server, device });
    await Promise.all([doc.load(), other.load()]);
    const seen = vi.fn();
    other.subscribe(seen);
    await doc.change(star("a"));
    expect(seen).toHaveBeenCalled();
    expect(other.get().value).toEqual({ stars: ["a"] });
    device.entries.set(KEY, JSON.stringify({ value: { stars: ["a", "b"] } })); // its event still on the way
    await doc.change(star("c"));
    expect(device.value()).toEqual({ stars: ["a", "b", "c"] });
  });

  it("ignores storage events for other entries, and keeps get() stable between changes", async () => {
    const { server, device, doc } = setup();
    const otherTab = device.tab();
    await doc.load();
    const before = doc.get();
    otherTab.setItem(deviceDocKey("notes", "other"), "1");
    expect(doc.get()).toBe(before);
    void server;
  });
});

describe("createPersonalDoc, signed in", () => {
  it("goes through the account, and writes nothing to the device", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] } });
    expect(await doc.load()).toEqual({ stars: ["a"] });
    const saved = doc.change(star("b"));
    expect(doc.get()).toMatchObject({ where: "account", saving: true, value: { stars: ["a", "b"] } });
    await saved;
    expect(server.value("stars")).toEqual({ stars: ["a", "b"] });
    expect(device.entries.size).toBe(0);
    expect("deviceCopy" in doc.get()).toBe(false);
  });

  it("keeps the account's document open when a refresh gets no answer", async () => {
    const { server, device } = setup({ user: ANN, account: { stars: ["a"] } });
    let down = false;
    const doc = openTab({ server, device }, {
      fetch: (i, o) => (down ? Promise.reject(new TypeError("Failed to fetch")) : server.fetch(i, o)),
    });
    await doc.load();
    down = true;
    await expect(doc.load()).rejects.toThrow(/Failed to fetch/);
    await doc.change(star("b"));
    expect(doc.get()).toMatchObject({ where: "account", value: { stars: ["a"] } });
    expect(device.entries.size).toBe(0);
  });

  it("refuses a change whose result the schema rejects, as the device does", async () => {
    const { server, doc } = setup({ user: ANN, account: { stars: ["a", "b"] } });
    await doc.load();
    await doc.change(() => ({ stars: 3 }) as unknown as Doc);
    expect(doc.get().error).toMatch(/cannot read/);
    expect(server.value("stars")).toEqual({ stars: ["a", "b"] });
    await doc.load();
    expect(doc.get()).toMatchObject({ readOnly: false, value: { stars: ["a", "b"] } });
  });

  it("re-applies a change over what another tab saved to the account", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: [] } });
    const other = openTab({ server, device });
    await Promise.all([doc.load(), other.load()]);
    await other.change(star("a"));
    await doc.change(star("b"));
    expect(server.value("stars")).toEqual({ stars: ["a", "b"] });
  });
});

describe("the hand-over at sign-in", () => {
  it("offers the device copy and does nothing else by itself", async () => {
    const { server, device, doc } = setup({ held: { stars: ["d"] } });
    await doc.load();
    server.signIn(ANN);
    server.write("stars", { stars: ["a"] });
    expect(await doc.load()).toEqual({ stars: ["a"] });
    expect(doc.get()).toMatchObject({ where: "account", deviceCopy: { stars: ["d"] } });
    await doc.change(star("b"));
    expect(server.value("stars")).toEqual({ stars: ["a", "b"] });
    expect(device.value()).toEqual({ stars: ["d"] });
    expect(doc.get().deviceCopy).toEqual({ stars: ["d"] });
  });

  it.each([
    ["is empty", { stars: [] }],
    ["is all in the account already", { stars: ["a"] }],
  ])("does not offer a copy that %s", async (_, held) => {
    const { device, doc } = setup({ user: ANN, account: { stars: ["a", "b"] }, held });
    await doc.load();
    expect(doc.get().deviceCopy).toBeUndefined();
    expect(device.value()).toEqual(held);
  });

  it("adopting merges in one save, and clears the device only once that is confirmed", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"] } });
    await doc.load();
    const put = holdPut(server);
    const adopted = doc.adoptDeviceCopy();
    expect(doc.adoptDeviceCopy()).toBe(adopted); // a double click
    await put.arrived;
    expect(doc.get()).toMatchObject({ saving: true, value: { stars: ["a", "d"] } });
    expect(device.value()).toEqual({ stars: ["d"] });
    put.release();
    expect(await adopted).toBe(true);
    expect(puts(server)).toHaveLength(1);
    expect(server.value("stars")).toEqual({ stars: ["a", "d"] });
    expect(device.entries.size).toBe(0);
    expect(doc.get()).toMatchObject({ saving: false, error: null });
    expect(doc.get().deviceCopy).toBeUndefined();
  });

  it("notices the save also when the page changed the document while it was on the wire", async () => {
    const { server, device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    const put = holdPut(server);
    const adopted = doc.adoptDeviceCopy();
    await put.arrived;
    const later = doc.change(star("e"));
    put.release();
    expect(await adopted).toBe(true);
    await later;
    expect(server.value("stars")).toEqual({ stars: ["d", "e"] });
    expect(device.entries.size).toBe(0);
  });

  it("a save that fails during adoption keeps the device copy, offered again", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"] } });
    await doc.load();
    server.fail(500);
    const adopted = doc.adoptDeviceCopy();
    const later = doc.change(star("b")); // its success must not pass for the adoption's
    expect(await adopted).toBe(false);
    await later;
    expect(server.value("stars")).toEqual({ stars: ["a", "b"] });
    expect(device.value()).toEqual({ stars: ["d"] });
    expect(doc.get().deviceCopy).toEqual({ stars: ["d"] });
    expect(await doc.adoptDeviceCopy()).toBe(true);
    expect(server.value("stars")).toEqual({ stars: ["a", "b", "d"] });
  });

  it("says why an adoption failed, also after a change queued behind it was saved", async () => {
    const { server, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    server.fail(413);
    const adopted = doc.adoptDeviceCopy();
    const later = doc.change(star("b"));
    expect(await adopted).toBe(false);
    await later;
    expect(server.value("stars")).toEqual({ stars: ["b"] });
    expect(doc.get().error).toMatch(/413/);
  });

  it.each<[string, PersonalDocOptions<Doc>["merge"]]>([
    ["throws", () => { throw new Error("bad merge"); }],
    ["gives a document the schema rejects", () => ({ stars: 1 }) as unknown as Doc],
  ])("a merge that %s saves nothing and loses nothing", async (_, merge) => {
    const { server, device } = setup({ user: ANN, held: { stars: ["d"] } });
    const doc = openTab({ server, device }, { merge });
    await doc.load();
    expect(await doc.adoptDeviceCopy()).toBe(false);
    expect(doc.get().error).toBeTruthy();
    expect(doc.get().deviceCopy).toEqual({ stars: ["d"] });
    expect(puts(server)).toHaveLength(0);
    expect(device.value()).toEqual({ stars: ["d"] });
  });

  it("an account changed in another tab during the adoption: merged with that newer copy", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"] } });
    await doc.load();
    server.write("stars", { stars: ["a", "b"] });
    expect(await doc.adoptDeviceCopy()).toBe(true);
    expect(server.value("stars")).toEqual({ stars: ["a", "b", "d"] });
    expect(device.entries.size).toBe(0);
  });

  it("ANOTHER account signed in in another tab during the adoption: nothing reaches it unasked", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"] } });
    await doc.load();
    server.signIn(BOB);
    server.write("stars", { stars: ["b"] });
    expect(await doc.adoptDeviceCopy()).toBe(false);
    expect(server.value("stars")).toEqual({ stars: ["b"] });
    expect(server.value("stars", { owner: ANN })).toEqual({ stars: ["a"] });
    expect(device.value()).toEqual({ stars: ["d"] });
    expect(doc.get()).toMatchObject({ where: "account", value: { stars: ["b"] }, deviceCopy: { stars: ["d"] } });
  });

  it("an account change while the save is on the wire: cleared if it was saved, and free to go on", async () => {
    const { server, device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    const client = createStoreClient({ app: "notes", fetch: server.fetch });
    let answer!: () => void;
    const late = openTab({ server, device }, {
      client: {
        ...client,
        async put(...args) {
          const etag = await client.put(...args); // saved, but the reply is slow
          await new Promise<void>((r) => (answer = r));
          return etag;
        },
      },
    });
    await late.load();
    const adopted = late.adoptDeviceCopy();
    await vi.waitFor(() => expect(answer).toBeDefined());
    server.signIn(BOB);
    await late.load({ reset: true });
    expect(late.get()).toMatchObject({ value: { stars: [] }, deviceCopy: { stars: ["d"] } }); // not stuck
    answer();
    expect(await adopted).toBe(true);
    expect(server.value("stars", { owner: ANN })).toEqual({ stars: ["d"] });
    expect(server.value("stars")).toBeUndefined();
    expect(device.entries.size).toBe(0);
    expect(late.get().deviceCopy).toBeUndefined();
  });

  it("a device copy changed by a signed-out tab meanwhile is kept, and offered", async () => {
    const { server, device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    const put = holdPut(server);
    const adopted = doc.adoptDeviceCopy();
    await put.arrived;
    device.put({ stars: ["d", "e"] });
    put.release();
    expect(await adopted).toBe(true);
    expect(device.value()).toEqual({ stars: ["d", "e"] });
    expect(doc.get().deviceCopy).toEqual({ stars: ["d", "e"] });
  });

  it("says so when the saved copy cannot be cleared from the device", async () => {
    const { device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    device.broken.remove = true;
    expect(await doc.adoptDeviceCopy()).toBe(true);
    expect(doc.get().error).toMatch(/still on this device/);
    expect(doc.get().deviceCopy).toBeUndefined();
  });

  it("two signed-in tabs: adopting in one withdraws the offer in the other", async () => {
    const { server, device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    const other = openTab({ server, device });
    await Promise.all([doc.load(), other.load()]);
    expect(other.get().deviceCopy).toEqual({ stars: ["d"] });
    await doc.adoptDeviceCopy();
    expect(other.get().deviceCopy).toBeUndefined();
    expect(await other.adoptDeviceCopy()).toBe(false);
  });

  it("dismissing leaves the account alone, keeps the copy, and does not ask again", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"], later: 1 } });
    await doc.load();
    doc.dismissDeviceCopy();
    expect(doc.get().deviceCopy).toBeUndefined();
    const next = openTab({ server, device }); // the next visit
    await next.load();
    expect(next.get().deviceCopy).toBeUndefined();
    expect(puts(server)).toHaveLength(0);
    expect(device.value()).toEqual({ stars: ["d"], later: 1 }); // fields this page does not know too
    expect(device.entries.get(KEY)).not.toContain(ANN);
  });

  it("a dismissal is one account's, for that copy: another account, or a newer copy, is asked", async () => {
    const { server, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    doc.dismissDeviceCopy();
    server.signIn(BOB);
    await doc.load({ reset: true });
    expect(doc.get().deviceCopy).toEqual({ stars: ["d"] });
    doc.dismissDeviceCopy();
    server.signIn(ANN);
    await doc.load({ reset: true });
    expect(doc.get().deviceCopy).toBeUndefined();
    server.signIn(null);
    await doc.load();
    await doc.change(star("e"));
    server.signIn(ANN);
    await doc.load();
    expect(doc.get().deviceCopy).toEqual({ stars: ["d", "e"] });
  });

  it("a slow answer about the previous account does not take the dismissal", async () => {
    const { server, device } = setup({ user: ANN, held: { stars: ["d"] } });
    let release: (() => void) | null = null;
    const doc = openTab({ server, device }, {
      fetch: async (input, init) => {
        const res = await server.fetch(input, init);
        if (release === null) await new Promise<void>((r) => (release = r)); // the first reply only
        return res;
      },
    });
    const slow = doc.load();
    await vi.waitFor(() => expect(release).not.toBeNull());
    server.signIn(BOB);
    await doc.load({ reset: true });
    release!();
    await slow;
    doc.dismissDeviceCopy();
    const next = openTab({ server, device });
    await next.load();
    expect(next.get().deviceCopy).toBeUndefined(); // it was Bob who declined
    server.signIn(ANN);
    await next.load({ reset: true });
    expect(next.get().deviceCopy).toEqual({ stars: ["d"] });
  });

  it("a dismissal the storage cannot keep holds for this page", async () => {
    const { device, doc } = setup({ user: ANN, held: { stars: ["d"] } });
    await doc.load();
    device.broken.write = true;
    doc.dismissDeviceCopy();
    expect(doc.get().deviceCopy).toBeUndefined();
    await doc.load();
    expect(doc.get().deviceCopy).toBeUndefined();
    expect(device.value()).toEqual({ stars: ["d"] });
  });
});

describe("fields written by a newer version of the page", () => {
  const Loose = z.looseObject({ stars: z.array(z.string()).default([]) });
  type LooseDoc = z.infer<typeof Loose>;
  const open = (server: FakeEnlace, device: Device) =>
    createPersonalDoc<LooseDoc>({
      app: "notes",
      key: "stars",
      schema: Loose,
      merge: (a, d) => ({ ...d, ...a, stars: [...new Set([...a.stars, ...d.stars])] }),
      storage: device.tab(),
      fetch: server.fetch,
    });

  it("survive a device change, an adoption and an account change with a loose schema", async () => {
    const { server, device } = setup({ held: { notes: { d: "v2" }, stars: ["d"] } });
    const doc = open(server, device);
    await doc.load();
    await doc.change((d) => ({ ...d, stars: [...d.stars, "x"] }));
    expect(device.value()).toEqual({ stars: ["d", "x"], notes: { d: "v2" } });

    server.signIn(ANN);
    server.write("stars", { stars: ["a"], colour: "v2 too" });
    await doc.load();
    expect(await doc.adoptDeviceCopy()).toBe(true);
    const all = { stars: ["a", "d", "x"], notes: { d: "v2" }, colour: "v2 too" };
    expect(server.value("stars")).toEqual(all);

    await doc.change((d) => ({ ...d, stars: [...d.stars, "y"] }));
    expect(server.value("stars")).toEqual({ ...all, stars: ["a", "d", "x", "y"] });
  });

  it("a merge that only reorders the fields is nothing new to offer", async () => {
    const { server, device } = setup({
      user: ANN,
      account: { stars: ["a"], p: 1, q: 2 },
      held: { stars: ["a"], q: 2, p: 1 },
    });
    const doc = open(server, device);
    await doc.load();
    expect(doc.get()).toMatchObject({ where: "account" });
    expect(doc.get().deviceCopy).toBeUndefined();
  });
});

describe("signing out", () => {
  it("is back on the device copy, with nothing of the account's on screen or on the device", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["private"] }, held: { stars: ["d"] } });
    await doc.load();
    await doc.change(star("private-2"));
    server.signIn(null);
    const left = doc.load({ reset: true });
    expect(doc.get()).toMatchObject({ value: null, where: null, loaded: false }); // at once
    expect(await left).toEqual({ stars: ["d"] });
    expect(doc.get()).toMatchObject({ where: "device", value: { stars: ["d"] }, error: null });
    expect(JSON.stringify([...device.entries])).not.toContain("private");
  });

  it("found by a save (signed out in another tab): the document leaves the screen, and the loss is said", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["private"] } });
    await doc.load();
    server.signIn(null);
    await Promise.all([doc.change(star("x")), doc.change(star("y"))]);
    expect(doc.get()).toMatchObject({ where: "device", value: { stars: [] }, saving: false });
    expect(doc.get().error).toMatch(/2 unsaved changes were not saved/);
    expect(device.entries.size).toBe(0);
    await doc.change(star("z"));
    expect(doc.get()).toMatchObject({ value: { stars: ["z"] }, error: null });
    await doc.load();
    expect(doc.get().error).toBeNull(); // said once, not at every refresh
  });

  it("the same loss twice is said twice", async () => {
    const { server, doc } = setup({ user: ANN, account: { stars: ["p"] } });
    await doc.load();
    const loseOne = async () => {
      server.signIn(null);
      await doc.change(star("x"));
      return doc.get().error;
    };
    const first = await loseOne();
    expect(first).toMatch(/one unsaved change was not saved/);
    await doc.change(star("v")); // on the device: the visitor has moved on
    expect(doc.get().error).toBeNull();
    server.signIn(ANN);
    await doc.load();
    expect(doc.get()).toMatchObject({ where: "account", error: null });
    expect(await loseOne()).toBe(first);
  });

  it("found by the adoption itself: the device copy is still there", async () => {
    const { server, device, doc } = setup({ user: ANN, account: { stars: ["a"] }, held: { stars: ["d"] } });
    await doc.load();
    server.signIn(null);
    expect(await doc.adoptDeviceCopy()).toBe(false);
    expect(device.value()).toEqual({ stars: ["d"] });
    expect(doc.get()).toMatchObject({ where: "device", value: { stars: ["d"] } });
  });
});
