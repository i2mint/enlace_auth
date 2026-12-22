/**
 * `createKeeper` against the in-memory server and device: one test for each way an app that
 * wrote this layer itself lost somebody's work, and a random run over all of them.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { createKeeper, deviceDocKey, type FetchLike, type Keeper, type KeeperOptions } from "../src/index";
import { type Device, fakeDevice } from "./fakeDevice";
import { type FakeEnlace, fakeEnlace } from "./fakeEnlace";

const Schema = z.object({ stars: z.array(z.string()).default([]), note: z.string().default("") });
type Doc = z.infer<typeof Schema>;
interface State extends Doc {
  /** Something the app keeps that is no part of the document. */
  tab: string;
}

const ANN = "ann@example.com";
const BOB = "bob@example.com";
const KEY = deviceDocKey("notes", "stars");
const doc = (stars: string[] = [], note = ""): Doc => ({ stars, note });
const merge = (a: Doc, b: Doc): Doc => ({
  ...a,
  stars: [...new Set([...a.stars, ...b.stars])],
  note: a.note || b.note,
});

/** A store with zustand's three methods. */
function stateStore(initial: Partial<State> = {}) {
  let state: State = { ...doc(), tab: "home", ...initial };
  const listeners = new Set<() => void>();
  return {
    getState: () => state,
    setState(partial: Partial<State>) {
      state = { ...state, ...partial };
      listeners.forEach((l) => l());
    },
    subscribe(l: () => void) {
      listeners.add(l);
      return () => listeners.delete(l);
    },
  };
}

function openTab(
  { server, device }: { server: FakeEnlace; device: Device },
  options: Partial<KeeperOptions<Doc, State>> = {},
) {
  const store = stateStore();
  const keeper = createKeeper<Doc, State>({
    app: "notes",
    key: "stars",
    schema: Schema,
    merge,
    store,
    read: ({ stars, note }) => ({ stars, note }),
    write: ({ stars, note }) => ({ stars, note }),
    storage: device.tab(),
    fetch: server.fetch,
    ...options,
  });
  opened.push(keeper);
  const star = (id: string) => store.setState({ stars: [...store.getState().stars, id] });
  const stars = () => store.getState().stars;
  return { store, keeper, star, stars };
}

let opened: Keeper<Doc>[] = [];

/** One tab, its document read. */
async function setup(
  { user = ANN as string | null, account = undefined as unknown, held = undefined as unknown } = {},
  options: Partial<KeeperOptions<Doc, State>> = {},
) {
  const server = fakeEnlace({ user });
  const device = fakeDevice(KEY);
  if (account !== undefined) server.write("stars", account, { owner: user ?? ANN });
  if (held !== undefined) device.put(held);
  const tab = openTab({ server, device }, options);
  await tab.keeper.open();
  return { server, device, ...tab };
}

const puts = (server: FakeEnlace) => server.requests.filter((r) => r.method === "PUT");
const held = (server: FakeEnlace, owner = ANN) => (server.value("stars", { owner }) as Doc | undefined)?.stars;
/** Let `ms` pass, and all that it starts. */
const pass = (ms = 0) => vi.advanceTimersByTimeAsync(ms);
const SAVE = 2_000;
const RETRY = 15_000;

/** Requests of `method` wait until `release()`; `arrived` resolves when the first is there. */
function holdNext(server: FakeEnlace, method: string) {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  server.holdWith(async (req) => {
    if (req.method !== method || req.url.startsWith("/auth")) return;
    server.holdWith(null);
    await gate;
  });
  return release;
}

let page: { visibilityState: string } & EventTarget;
beforeEach(() => {
  vi.useFakeTimers();
  const window = new EventTarget();
  page = Object.assign(new EventTarget(), { visibilityState: "visible" });
  vi.stubGlobal("addEventListener", window.addEventListener.bind(window));
  vi.stubGlobal("removeEventListener", window.removeEventListener.bind(window));
  vi.stubGlobal("dispatchEvent", window.dispatchEvent.bind(window));
  vi.stubGlobal("document", page);
  opened = [];
});
afterEach(async () => {
  opened.forEach((k) => k.close());
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});
const turn = (visibilityState: "hidden" | "visible") => {
  page.visibilityState = visibilityState;
  page.dispatchEvent(new Event("visibilitychange"));
};
const restored = () => dispatchEvent(Object.assign(new Event("pageshow"), { persisted: true }));

describe("createKeeper, saving", () => {
  it("shows the account's document, and saves an edit a while after the last one, once", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    expect(stars()).toEqual(["a"]);
    expect(keeper.get()).toEqual({
      where: "account", ready: true, saving: false, problem: null, reason: null,
      offer: false, canSignIn: true, visit: 0,
    });
    star("b");
    await pass(SAVE / 2);
    star("c");
    expect(keeper.get().saving).toBe(true);
    await pass(SAVE - 1);
    expect(puts(server)).toHaveLength(0);
    await pass(1);
    expect(held(server)).toEqual(["a", "b", "c"]);
    expect(keeper.get().saving).toBe(false);
    await pass(RETRY * 4);
    expect(puts(server)).toHaveLength(1);
  });

  it("saves in the end while edits keep coming", async () => {
    const { server, store } = await setup();
    for (let i = 0; i < 12; i++) {
      store.setState({ note: "x".repeat(i + 1) });
      await pass(SAVE / 2);
    }
    expect(puts(server)).toHaveLength(1);
  });

  it("keeps a visitor's on the device, for the next page", async () => {
    const { server, device, star } = await setup({ user: null });
    star("a");
    await pass(250);
    expect(device.value()).toEqual(doc(["a"]));
    const next = openTab({ server, device });
    await next.keeper.open();
    expect(next.stars()).toEqual(["a"]);
    expect(puts(server)).toHaveLength(0);
  });

  it("leaves the app's other state, and fields it does not know, alone", async () => {
    const { server, store, star } = await setup({ account: doc(["a"]) }, { schema: Schema.loose() as never });
    server.write("stars", { ...doc(["a"]), later: { x: 1 } }, { owner: ANN });
    store.setState({ tab: "settings" });
    await pass(SAVE);
    expect(puts(server)).toHaveLength(0);
    star("b");
    await pass(SAVE);
    expect(server.value("stars", { owner: ANN })).toEqual({ ...doc(["a", "b"]), later: { x: 1 } });
    expect(store.getState().tab).toBe("settings");
  });

  it("puts an edit onto what another device saved meanwhile, and shows both", async () => {
    const { server, store, star, stars } = await setup({ account: doc(["a", "b"]) });
    server.write("stars", doc(["a", "b", "theirs"], "their note"), { owner: ANN });
    store.setState({ stars: ["b"] });
    star("mine");
    await pass(SAVE);
    expect(server.value("stars", { owner: ANN })).toEqual(doc(["b", "theirs", "mine"], "their note"));
    expect(stars()).toEqual(["b", "theirs", "mine"]);
  });

  it("keeps what is typed while a save runs, and saves it next", async () => {
    const { server, store } = await setup();
    const release = holdNext(server, "PUT");
    store.setState({ note: "one" });
    await pass(SAVE);
    store.setState({ note: "one two" });
    release();
    await pass();
    expect(store.getState().note).toBe("one two");
    await pass(SAVE);
    expect(server.value("stars", { owner: ANN })).toEqual(doc([], "one two"));
  });

  it("keeps an edit that is undone while its save runs from coming back", async () => {
    const { server, store, stars } = await setup();
    const release = holdNext(server, "PUT");
    store.setState({ stars: ["a"] });
    await pass(SAVE);
    store.setState({ stars: [] });
    release();
    await pass(SAVE);
    expect(stars()).toEqual([]);
    expect(held(server)).toEqual([]);
  });
});

describe("createKeeper, before the document has been read", () => {
  it("holds what was added, and adds it to what was read", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"], "saved"));
    const release = holdNext(server, "GET");
    const { keeper, star, store, stars } = openTab({ server, device: fakeDevice(KEY) });
    const open = keeper.open();
    await pass();
    star("early");
    store.setState({ note: "typed early" });
    expect(keeper.get()).toMatchObject({ ready: false, visit: 0 });
    release();
    await open;
    expect(stars()).toEqual(["a", "early"]);
    expect(store.getState().note).toBe("saved"); // what was saved wins
    expect(server.value("stars", { owner: ANN })).toEqual(doc(["a", "early"], "saved"));
  });

  it("does not replay a reset, nor offer its undo", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a", "b"]));
    const release = holdNext(server, "GET");
    const { keeper, store, stars } = openTab({ server, device: fakeDevice(KEY) });
    const open = keeper.open();
    store.setState({ stars: ["x"] });
    store.setState({ stars: [] });
    expect(keeper.undoable(() => store.setState({ stars: ["never"] }))).toBeNull();
    release();
    await open;
    await pass(SAVE);
    expect(stars()).toEqual(["a", "b"]);
    expect(held(server)).toEqual(["a", "b"]);
  });

  it("keeps trying when the first read fails, holding what was added", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    server.fail(500);
    const { keeper, star, stars } = openTab({ server, device: fakeDevice(KEY) });
    await keeper.open();
    expect(keeper.get()).toMatchObject({ ready: false, where: null, problem: "failed" });
    star("early");
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ ready: true, problem: null });
    expect(stars()).toEqual(["a", "early"]);
    expect(held(server)).toEqual(["a", "early"]);
  });
});

describe("createKeeper, a save that fails", () => {
  it("keeps the edit on screen, says so, and tries again", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.fail(500);
    star("b");
    await pass(SAVE);
    expect(stars()).toEqual(["a", "b"]);
    expect(keeper.get()).toMatchObject({ problem: "failed" });
    expect(keeper.get().reason).toContain("500");
    await pass(RETRY);
    expect(held(server)).toEqual(["a", "b"]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("keeps it through a refresh that fails too", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.fail(500, 500);
    star("b");
    await pass(SAVE);
    await keeper.refresh();
    expect(stars()).toEqual(["a", "b"]);
    expect(keeper.get()).toMatchObject({ problem: "failed", visit: 0 });
    await pass(RETRY);
    expect(held(server)).toEqual(["a", "b"]);
  });

  it("tries again at the next edit too", async () => {
    const { server, star, keeper } = await setup();
    server.fail(500);
    star("a");
    await pass(SAVE);
    star("b");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "b"]);
    expect(keeper.get().problem).toBeNull();
  });

  it("gives up on one that never ends, and tries again", async () => {
    const { server, star, keeper } = await setup({}, { timeoutMs: 5_000 });
    holdNext(server, "PUT");
    star("a");
    await pass(SAVE + 5_000);
    expect(keeper.get()).toMatchObject({ problem: "failed" });
    await pass(RETRY);
    expect(held(server)).toEqual(["a"]);
  });

  it("does not send a document the account cannot hold, nor try it again until it is edited", async () => {
    const { server, store, keeper } = await setup({}, { maxBytes: 100 });
    store.setState({ note: "é".repeat(20) }); // 40 bytes sent, 120 counted
    await pass(SAVE + RETRY * 3);
    expect(puts(server)).toHaveLength(0);
    expect(keeper.get()).toMatchObject({ problem: "too-large", saving: false });
    expect(keeper.get().reason).toContain("at most 100");
    expect(store.getState().note).toHaveLength(20);
    store.setState({ note: "é" });
    await pass(SAVE);
    expect(server.value("stars", { owner: ANN })).toEqual(doc([], "é"));
    expect(keeper.get().problem).toBeNull();
  });

  it("does not try again what the server itself says is too large", async () => {
    const { server, star, store, keeper } = await setup();
    server.fail(413);
    star("a");
    await pass(SAVE + RETRY * 3);
    store.setState({ tab: "settings" }); // not an edit of the document
    await keeper.refresh();
    await pass(SAVE);
    expect(puts(server)).toHaveLength(1);
    expect(keeper.get()).toMatchObject({ problem: "too-large" });
  });

  it("tries again as soon as the network is back", async () => {
    const { server, star, keeper } = await setup();
    server.fail(500);
    star("a");
    await pass(SAVE);
    expect(keeper.get().problem).toBe("failed");
    dispatchEvent(new Event("online"));
    await pass();
    expect(held(server)).toEqual(["a"]);
    expect(keeper.get().problem).toBeNull();
  });

  it("says when the device refuses, and does not stop the app", async () => {
    const { device, star, stars, keeper } = await setup({ user: null });
    device.broken.write = true;
    star("a");
    await pass(250);
    expect(stars()).toEqual(["a"]);
    expect(keeper.get()).toMatchObject({ problem: "refused", saving: false });
    device.broken.write = false;
    star("b");
    await pass(250);
    expect(device.value()).toEqual(doc(["a", "b"]));
    expect(keeper.get().problem).toBeNull();
  });
});

describe("createKeeper, the page goes away", () => {
  it("saves at once when hidden, by a request that outlives the page", async () => {
    const { server, star } = await setup();
    star("a");
    turn("hidden");
    await pass();
    expect(held(server)).toEqual(["a"]);
    expect(puts(server)[0]!.keepalive).toBe(true);
    star("b"); // by a timer of the app, still hidden
    await pass();
    expect(held(server)).toEqual(["a", "b"]);
  });

  it("saves on pagehide", async () => {
    const { server, star } = await setup();
    star("a");
    dispatchEvent(new Event("pagehide"));
    await pass();
    expect(held(server)).toEqual(["a"]);
  });

  it("does not ask for what browsers refuse: more than 64 KB in such a request", async () => {
    const { server, store } = await setup();
    store.setState({ note: "é".repeat(40_000) });
    turn("hidden");
    await pass();
    expect(puts(server)[0]!.keepalive).toBeUndefined();
    expect(server.value("stars", { owner: ANN })).toBeDefined();
  });

  it("stops listening when closed, saving first", async () => {
    const { server, star, keeper } = await setup();
    star("a");
    keeper.close();
    await pass();
    expect(held(server)).toEqual(["a"]);
    star("b");
    dispatchEvent(new Event("pagehide"));
    await pass(RETRY);
    expect(held(server)).toEqual(["a"]);
  });
});

describe("createKeeper, the sign-in", () => {
  it("tells signed out from no platform", async () => {
    expect((await setup({ user: null })).keeper.get()).toMatchObject({ where: "device", canSignIn: true });
    const server = fakeEnlace();
    server.gone();
    const { keeper, star, stars } = openTab({ server, device: fakeDevice(KEY) });
    await keeper.open();
    star("a");
    expect(keeper.get()).toMatchObject({ where: "device", canSignIn: false, ready: true });
    expect(stars()).toEqual(["a"]);
  });

  it("does not say that nobody can sign in when the network is down", async () => {
    const offline: FetchLike = () => Promise.reject(new TypeError("Failed to fetch"));
    const { keeper } = openTab({ server: fakeEnlace(), device: fakeDevice(KEY) }, { fetch: offline });
    await keeper.open();
    expect(keeper.get().canSignIn).toBeNull();
  });

  it("ended under an edit: said once, the edit stays, and is saved when the person is back", async () => {
    const { server, device, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.signIn(null);
    star("b");
    await pass(SAVE);
    expect(stars()).toEqual(["a", "b"]);
    expect(keeper.get()).toMatchObject({ problem: "signed-out", saving: false, visit: 0, where: "account" });
    const tries = puts(server).length;
    await pass(RETRY * 3);
    expect(puts(server)).toHaveLength(tries);
    expect(device.value()).toBeUndefined(); // the device may be shared
    server.signIn(ANN);
    await keeper.refresh();
    expect(held(server)).toEqual(["a", "b"]);
    expect(keeper.get()).toMatchObject({ problem: null, visit: 0 });
  });

  it("ended under an edit, and somebody else signs in: nothing of the last person stays", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", doc(["bob's"]), { owner: BOB });
    server.signIn(null);
    star("b");
    await pass(SAVE);
    server.signIn(BOB);
    await pass(RETRY);
    dispatchEvent(new Event("focus"));
    await pass(SAVE);
    expect(stars()).toEqual(["bob's"]);
    expect(held(server, BOB)).toEqual(["bob's"]);
    expect(keeper.get()).toMatchObject({ problem: null, visit: 1 });
  });

  it("somebody else signed in before a save: it does not reach their store", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", doc(["bob's"]), { owner: BOB });
    server.signIn(BOB);
    star("mine");
    await pass(SAVE + RETRY);
    expect(held(server, BOB)).toEqual(["bob's"]);
    expect(stars()).toEqual(["bob's"]);
    expect(keeper.get()).toMatchObject({ visit: 1, problem: null });
  });

  it("somebody else signed in, and their document cannot be read yet: the last person's goes", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", doc(["bob's"]), { owner: BOB });
    server.signIn(BOB);
    server.holdWith(({ method }) => {
      if (method !== "GET") return;
      server.holdWith(null);
      server.fail(500);
    });
    star("mine");
    await pass(SAVE);
    expect(stars()).toEqual([]);
    expect(keeper.get()).toMatchObject({ problem: "failed", visit: 1, ready: false });
    await pass(RETRY);
    expect(stars()).toEqual(["bob's"]);
    expect(held(server, BOB)).toEqual(["bob's"]);
  });

  it("a save that never ends does not keep the next person waiting", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) }, { timeoutMs: 1e9 });
    server.write("stars", doc(["bob's"]), { owner: BOB });
    holdNext(server, "PUT");
    star("ann's last");
    await pass(SAVE);
    server.signIn(BOB);
    await pass(10_000);
    dispatchEvent(new Event("focus"));
    await pass();
    expect(stars()).toEqual(["bob's"]);
    star("bob's new");
    await pass(SAVE);
    expect(held(server, BOB)).toEqual(["bob's", "bob's new"]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false, visit: 1 });
  });

  it("a page brought back after a sign-out elsewhere shows nothing of the last person", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.fail(500);
    star("unsaved");
    await pass(SAVE);
    server.signIn(null);
    restored();
    await pass();
    expect(stars()).toEqual([]);
    expect(keeper.get()).toMatchObject({ where: "device", problem: null, visit: 1 });
  });

  it("reads again when looked at, not each time", async () => {
    const { server, stars } = await setup({ account: doc(["a"]) });
    server.write("stars", doc(["a", "from the phone"]), { owner: ANN });
    dispatchEvent(new Event("focus"));
    await pass();
    expect(stars()).toEqual(["a"]);
    await pass(10_000);
    dispatchEvent(new Event("focus"));
    turn("visible");
    await pass();
    expect(stars()).toEqual(["a", "from the phone"]);
    expect(server.calls()).toHaveLength(2);
  });

  it("a visitor's last edit is on the device before the account comes on screen", async () => {
    const { server, device, star, stars, keeper } = await setup({ user: null });
    server.write("stars", doc(["account"]), { owner: ANN });
    star("visitor's");
    server.signIn(ANN);
    await keeper.refresh();
    expect(stars()).toEqual(["account"]);
    expect(device.value()).toEqual(doc(["visitor's"]));
    expect(keeper.get()).toMatchObject({ offer: true, visit: 1 });
    expect(keeper.deviceCopy()).toEqual(doc(["visitor's"]));
  });
});

describe("createKeeper, signOut", () => {
  it("saves first, signs out, and takes the document off the screen", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    star("b");
    const out = keeper.signOut();
    await pass();
    expect(await out).toBe("done");
    expect(held(server)).toEqual(["a", "b"]);
    expect(server.calls().at(-2)).toBe("POST /auth/logout");
    expect(stars()).toEqual([]);
    expect(keeper.get()).toMatchObject({ where: "device", problem: null, visit: 1 });
  });

  it("does nothing when that would lose an edit, unless told to", async () => {
    const { server, star, stars, keeper } = await setup();
    server.fail(500, 500, 500);
    star("b");
    const out = keeper.signOut();
    await pass();
    expect(await out).toBe("unsaved");
    expect(stars()).toEqual(["b"]);
    expect(server.calls()).not.toContain("POST /auth/logout");
    const forced = keeper.signOut({ force: true });
    await pass();
    expect(await forced).toBe("done");
    expect(stars()).toEqual([]);
    expect(keeper.get()).toMatchObject({ problem: null });
  });

  it("drops, when told to, what the account cannot hold", async () => {
    const { store, keeper } = await setup({}, { maxBytes: 50 });
    store.setState({ note: "x".repeat(50) });
    expect(await keeper.signOut()).toBe("unsaved");
    expect(store.getState().note).toHaveLength(50);
    expect(await keeper.signOut({ force: true })).toBe("done");
    expect(store.getState().note).toBe("");
    expect(keeper.get()).toMatchObject({ where: "device", problem: null, visit: 1 });
  });

  it("takes the document off the screen even when the next read fails", async () => {
    const { server, stars, keeper } = await setup({ account: doc(["a"]) });
    server.fail(500);
    expect(await keeper.signOut()).toBe("done");
    expect(stars()).toEqual([]);
    expect(keeper.get()).toMatchObject({ visit: 1, problem: "failed" });
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ where: "device", visit: 1, problem: null });
  });

  it("does not wait for ever, and says when it did not work", async () => {
    const { server, star, stars, keeper } = await setup();
    holdNext(server, "PUT");
    star("b");
    const out = keeper.signOut();
    await pass(5_000);
    expect(await out).toBe("unsaved");
    server.gone();
    const forced = keeper.signOut({ force: true });
    await pass(5_000);
    expect(await forced).toBe("failed");
    expect(stars()).toEqual(["b"]);
  });
});

describe("createKeeper, an edit that takes away", () => {
  it("can be undone: what it removed comes back, and what came since stays", async () => {
    const { server, store, star, stars, keeper } = await setup({ account: doc(["a", "b"], "text") });
    const undo = keeper.undoable(() => store.setState(doc()))!;
    await pass(SAVE);
    expect(server.value("stars", { owner: ANN })).toEqual(doc());
    server.write("stars", doc(["other tab"]), { owner: ANN });
    star("since");
    await pass(SAVE);
    expect(undo()).toBe(true);
    expect(stars()).toEqual(["other tab", "since", "a", "b"]);
    expect(store.getState().note).toBe("text");
    await pass(SAVE);
    expect(held(server)).toEqual(["other tab", "since", "a", "b"]);
  });

  it("cannot be undone onto another person's document", async () => {
    const { server, store, stars, keeper } = await setup({ account: doc(["a"]) });
    const undo = keeper.undoable(() => store.setState(doc()))!;
    await pass(SAVE);
    server.signIn(BOB);
    await keeper.refresh();
    expect(undo()).toBe(false);
    expect(stars()).toEqual([]);
  });
});

describe("createKeeper, the copy on this device", () => {
  it("is added to the account when asked, or left there", async () => {
    const one = await setup({ account: doc(["a"]), held: doc(["d"]) });
    expect(one.keeper.get().offer).toBe(true);
    expect(await one.keeper.addDeviceCopy()).toBe("added");
    expect(one.stars()).toEqual(["a", "d"]);
    expect(held(one.server)).toEqual(["a", "d"]);
    expect(one.keeper.get().offer).toBe(false);
    const two = await setup({ account: doc(["a"]), held: doc(["d"]) });
    two.keeper.dismissDeviceCopy();
    expect(two.keeper.get().offer).toBe(false);
    expect(two.device.value()).toEqual(doc(["d"]));
  });

  it("stays when the two together are more than the account holds", async () => {
    const { server, device, keeper } = await setup(
      { account: doc(["a".repeat(50)]), held: doc(["d".repeat(50)]) },
      { maxBytes: 120 },
    );
    expect(await keeper.addDeviceCopy()).toBe("too-large");
    expect(puts(server)).toHaveLength(0);
    expect(device.value()).toEqual(doc(["d".repeat(50)]));
    expect(keeper.get()).toMatchObject({ offer: true });
  });

  it("damaged, is not written over; starting again gives back its text", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const { device, star, stars, keeper } = await setup({ user: null, held: { stars: 5 } });
    const text = device.entries.get(KEY);
    expect(keeper.get()).toMatchObject({ problem: "damaged", ready: false });
    star("a");
    await pass(RETRY);
    expect(device.entries.get(KEY)).toBe(text);
    await keeper.refresh();
    expect(stars()).toEqual(["a"]); // what is typed meanwhile stays
    expect(keeper.startAgain()).toBe(text);
    expect(keeper.get()).toMatchObject({ problem: null, ready: true });
    await pass(250);
    expect(stars()).toEqual(["a"]);
    expect(device.value()).toEqual(doc(["a"]));
  });

  it("a next person's that cannot be read takes the last one's off the screen, once", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", { stars: 5 }, { owner: BOB });
    server.signIn(BOB);
    await keeper.refresh();
    expect(stars()).toEqual([]);
    star("bob's");
    await keeper.refresh();
    expect(stars()).toEqual(["bob's"]);
    expect(keeper.get()).toMatchObject({ problem: "outdated", visit: 1 });
    server.write("stars", doc(["readable"]), { owner: BOB });
    await keeper.refresh();
    expect(held(server, BOB)).toEqual(["readable", "bob's"]);
  });

  it("an account's document from a newer version is not written over", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const { server, star, keeper } = await setup({ account: { stars: { v2: true } } });
    star("a");
    await pass(RETRY);
    expect(puts(server)).toHaveLength(0);
    expect(keeper.get()).toMatchObject({ problem: "outdated", ready: false, saving: false });
  });
});

describe("createKeeper, carryOver", () => {
  const carryOver = { key: "old-stars", read: (text: string) => doc(JSON.parse(text) as string[]) };

  it("brings an old entry over once, with what is there, and leaves it", async () => {
    const server = fakeEnlace({ user: null });
    const device = fakeDevice(KEY);
    device.entries.set("old-stars", '["old"]');
    device.put(doc(["new"]));
    const one = openTab({ server, device }, { carryOver });
    await one.keeper.open();
    expect(one.stars()).toEqual(["new", "old"]);
    one.store.setState({ stars: ["new"] });
    await pass(250);
    const two = openTab({ server, device }, { carryOver });
    await two.keeper.open();
    expect(two.stars()).toEqual(["new"]); // taken out by hand: it does not come back
    expect(device.entries.get("old-stars")).toBe('["old"]');
  });

  it("does not stop the app over an entry nobody can read, nor touches a damaged copy", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const server = fakeEnlace({ user: null });
    const device = fakeDevice(KEY);
    device.entries.set("old-stars", "{nonsense");
    const one = openTab({ server, device }, { carryOver });
    await one.keeper.open();
    expect(one.keeper.get().ready).toBe(true);
    device.entries.set("old-stars", '["old"]');
    device.entries.set(KEY, "{damaged");
    const two = openTab({ server, device }, { carryOver });
    await two.keeper.open();
    expect(device.entries.get(KEY)).toBe("{damaged");
    expect(two.keeper.get().problem).toBe("damaged");
    two.keeper.startAgain();
    const three = openTab({ server, device }, { carryOver });
    await three.keeper.open();
    expect(three.stars()).toEqual(["old"]);
    device.entries.clear();
    device.entries.set("old-stars", '["old"]');
    device.put({ stars: 5 });
    const four = openTab({ server, device }, { carryOver, merge: (_, b) => b });
    await four.keeper.open();
    expect(device.value()).toEqual({ stars: 5 });
  });
});

describe("createKeeper, anything in any order", () => {
  const random = (seed: number) => () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 2 ** 32;
  };
  const wait = (ms: number) => new Promise((done) => setTimeout(done, ms));

  /** A network that is slow, and now and then swallows a request, or only its answer. */
  function badNetwork(http: FetchLike, next: () => number, state: { good: boolean }): FetchLike {
    return async (url, init) => {
      if (state.good) return http(url, init);
      const luck = next();
      if (luck < 0.03) return new Promise(() => {});
      if (luck < 0.08) throw new TypeError("Failed to fetch");
      await wait(next() * 3_000);
      const answer = await http(url, init);
      await wait(next() * 1_000);
      if (luck > 0.94) throw new TypeError("The answer was lost");
      return answer;
    };
  }

  // Every document says whose it is in its note, so the screen says for whom an edit is made.
  it.each(Array.from({ length: 60 }, (_, i) => i))("loses nothing and mixes nobody up (run %i)", async (seed) => {
    const next = random(seed * 7919 + 1);
    const pick = <X>(xs: X[]) => xs[Math.floor(next() * xs.length)]!;
    const server = fakeEnlace({ user: ANN });
    for (const who of [ANN, BOB]) server.write("stars", doc([], who), { owner: who });
    const device = fakeDevice(KEY);
    device.put(doc([], "visitor"));
    const network = { good: false };
    const tabs = [0, 1].map(() => openTab({ server, device }, { fetch: badNetwork(server.fetch, next, network) }));
    tabs.forEach((t) => void t.keeper.open());
    let n = 0;
    const edits: { id: string; who: string; tab: number; visit: number; gone?: boolean }[] = [];
    for (let step = 0; step < 60; step++) {
      const tab = pick([0, 1]);
      const { keeper, star, store } = tabs[tab]!;
      const { visit, ready } = keeper.get();
      const act = next();
      if (act < 0.4) {
        const who = store.getState().note || "nobody yet";
        const id = `${who}#${n++}`;
        edits.push({ id, who, tab, visit });
        star(id);
      } else if (act < 0.45 && ready) {
        const id = pick([...store.getState().stars, ""]);
        store.setState({ stars: store.getState().stars.filter((s) => s !== id) });
        edits.filter((e) => e.id === id).forEach((e) => (e.gone = true));
      } else if (act < 0.5) {
        keeper.undoable(() => store.setState({ stars: [] }))?.();
      } else if (act < 0.55) server.fail(...pick([[500], [500, 500], [413], [403]]));
      else if (act < 0.62) server.signIn(pick([ANN, BOB, null]));
      else if (act < 0.67) void keeper.refresh();
      else if (act < 0.7) dispatchEvent(new Event("focus"));
      else if (act < 0.73) (turn("hidden"), turn("visible"));
      else if (act < 0.75) server.rotateCsrf();
      else await pass(pick([1, 300, 2_000, 20_000]));
    }
    network.good = true;
    server.fail();
    // Said to be too large, a document is tried again when it is edited.
    for (const { star, store } of tabs) star(`${store.getState().note || "nobody yet"}#last${n++}`);
    for (let round = 0; round < 4; round++) {
      for (const t of tabs) await Promise.all([t.keeper.refresh(), pass(25_000)]);
    }
    const stored: Record<string, string[]> = {
      [ANN]: held(server, ANN)!,
      [BOB]: held(server, BOB)!,
      visitor: (device.value() as Doc).stars,
    };
    for (const [who, stars] of Object.entries(stored)) {
      expect(stars.filter((s) => !s.startsWith(who) && !s.startsWith("nobody yet"))).toEqual([]);
      expect(new Set(stars).size).toBe(stars.length);
    }
    for (const { keeper, store } of tabs) {
      const { visit, problem } = keeper.get();
      const who = store.getState().note;
      if (problem === "signed-out") continue;
      expect({ problem, stars: [...store.getState().stars].sort() }).toEqual({
        problem: null,
        stars: [...stored[who]!].sort(),
      });
      // What was done for the person who is still there is saved.
      const due = edits.filter((e) => tabs[e.tab]!.keeper === keeper && e.visit === visit && e.who === who && !e.gone);
      expect(due.map((e) => e.id).filter((id) => !stored[who]!.includes(id))).toEqual([]);
    }
  });
});
