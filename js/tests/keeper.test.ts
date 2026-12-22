/**
 * `createKeeper` against the in-memory server and device: one test for each way an app that
 * wrote this layer itself lost somebody's work, and a random run over all of them.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { deviceDocKey, type FetchLike, type Keeper, type KeeperOptions } from "../src/index";
import { type Device, fakeDevice } from "./fakeDevice";
import { type FakeEnlace, type FakeEnlaceOptions, fakeEnlace as makeFakeEnlace } from "./fakeEnlace";

const Schema = z.object({ stars: z.array(z.string()).default([]), note: z.string().default("") });
type Doc = z.infer<typeof Schema>;
interface State extends Doc {
  /** Something the app keeps that is no part of the document. */
  tab: string;
}

/** Whether the server lists the ids of the last saves; an older one does not. */
let ids = true;
const fakeEnlace = (options: FakeEnlaceOptions = {}) => makeFakeEnlace({ ids, ...options });
/** The tests of `run`, against a server that lists the saves and against an older one. */
function withAndWithoutIds(name: string, run: () => void) {
  describe.each([["", true], [", an older server", false]])(`${name}%s`, (_, listed) => {
    beforeEach(() => void (ids = listed));
    afterEach(() => void (ids = true));
    run();
  });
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
let { createKeeper, createStoreClient } = {} as typeof import("../src/index");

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

const random = (seed: number) => () => {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 2 ** 32;
};
const wait = (ms: number) => new Promise<void>((done) => setTimeout(done, ms));

let page: { visibilityState: string } & EventTarget;
beforeEach(async () => {
  // Each test is a page of its own: the keepers of the last one are not on it.
  vi.resetModules();
  ({ createKeeper, createStoreClient } = await import("../src/index"));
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
  await pass(60_000); // the last saves end, or are given up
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

  it("adds what was added, not what the app starts with", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const store = stateStore({ stars: ["welcome"] });
    const { keeper } = openTab({ server, device: fakeDevice(KEY) }, { store });
    const read = keeper.open();
    store.setState({ stars: ["welcome", "x"] });
    await read;
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]);
  });

  it("keeps a visitor's edit made while the sign-in is being read", async () => {
    const { server, star, keeper, device } = await setup({ user: null });
    server.signIn(ANN);
    const release = holdNext(server, "GET");
    const read = keeper.refresh();
    await pass(1);
    star("x");
    release();
    await read;
    expect(keeper.get()).toMatchObject({ where: "account", offer: true });
    expect(device.value()).toEqual(doc(["x"]));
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

  it("says no more of it once it is taken back", async () => {
    const { store, keeper } = await setup({ account: doc(["a"]) }, { maxBytes: 200 });
    store.setState({ note: "x".repeat(500) });
    await pass(SAVE);
    expect(keeper.get().problem).toBe("too-large");
    store.setState({ note: "" });
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("takes 0 for no limit, as the server does", async () => {
    const { server, star } = await setup({}, { maxBytes: 0 });
    star("a");
    await pass(SAVE);
    expect(held(server)).toEqual(["a"]);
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

  it("goes on saying that it could not read, whatever is typed and taken back", async () => {
    const { server, store, keeper } = await setup({ account: doc(["a"]) });
    server.fail(500);
    await keeper.refresh();
    store.setState({ note: "x" });
    store.setState({ note: "" });
    expect(keeper.get()).toMatchObject({ problem: "failed", saving: false });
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

/** The server does as it is told, but its answers to the next `n` saves are lost. */
function losing(server: FakeEnlace, n = 1): FetchLike {
  return async (url, init) => {
    const answer = await server.fetch(url, init);
    if (init?.method === "PUT" && n-- > 0) throw new TypeError("The answer was lost");
    return answer;
  };
}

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

withAndWithoutIds("createKeeper, a save that was stored though its answer never came", () => {
  async function lost(account: Doc, n = 1) {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", account);
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch: losing(server, n) });
    await tab.keeper.open();
    return { server, ...tab };
  }

  it("an item added, then taken out, stays out", async () => {
    const { server, star, stars, store, keeper } = await lost(doc(["a"]));
    star("x");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]);
    expect(keeper.get().problem).toBe("failed");
    store.setState({ stars: ["a"] });
    await pass(RETRY);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("a text put back stays back", async () => {
    const { server, store } = await lost(doc([], "one"));
    store.setState({ note: "two" });
    await pass(SAVE);
    store.setState({ note: "one" });
    await pass(RETRY);
    expect([store.getState().note, server.value("stars")]).toEqual(["one", doc([], "one")]);
  });

  it("a reset that is undone is undone there too", async () => {
    const { server, stars, store, keeper } = await lost(doc(["a", "b"]));
    const undo = keeper.undoable(() => store.setState({ stars: [] }))!;
    await pass(SAVE);
    expect(held(server)).toEqual([]);
    expect(undo()).toBe(true);
    await pass(RETRY);
    expect([stars(), held(server)]).toEqual([["a", "b"], ["a", "b"]]);
  });

  it("two of them in a row, and another device saves between", async () => {
    const { server, star, stars, store } = await lost(doc(["a"]), 2);
    star("x");
    await pass(SAVE);
    star("y");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]); // the second was refused: the document had changed
    server.write("stars", doc(["a", "x", "phone"]));
    store.setState({ stars: ["a", "y"] });
    await pass(2 * RETRY);
    expect(stars()).toEqual(["a", "phone", "y"]);
    expect(held(server)).toEqual(["a", "phone", "y"]);
  });

  it("a counter counts once", async () => {
    const Counter = z.object({ n: z.number().default(0) });
    type Count = z.infer<typeof Counter>;
    const server = fakeEnlace({ user: ANN });
    let state = { n: 0 };
    let tell = () => {};
    const setState = (next: Partial<Count>) => ((state = { ...state, ...next }), tell());
    const keeper = createKeeper<Count, Count>({
      app: "notes",
      key: "stars",
      schema: Counter,
      merge: (a) => a,
      store: { getState: () => state, setState, subscribe: (l) => ((tell = l), () => {}) },
      read: ({ n }) => ({ n }),
      write: ({ n }) => ({ n }),
      rebase: (h, from, to) => ({ ...h, n: h.n + to.n - from.n }),
      storage: fakeDevice(KEY).tab(),
      fetch: losing(server),
    });
    await keeper.open();
    setState({ n: 1 });
    await pass(RETRY + SAVE);
    expect([state, server.value("stars")]).toEqual([{ n: 1 }, { n: 1 }]);
    keeper.close();
  });

  it("nor does one come back when the next save fails for good", async () => {
    const { server, star, stars, store } = await lost(doc(["a"]));
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a", "y"] });
    server.fail(0, 500); // refused as out of date, read again, then no luck
    await pass(SAVE);
    expect(stars()).toEqual(["a", "y"]);
    await pass(RETRY);
    expect([stars(), held(server)]).toEqual([["a", "y"], ["a", "y"]]);
  });

  /**
   * The save of "x" is under way when the sign-in ends, and is back by the next read. That
   * read is served before the save is stored; which of the two is answered first is `first`.
   */
  async function overtaken(first: "save" | "read", again: string | null | "unavailable" = ANN, before?: (tab: Tab) => Promise<void>) {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const [stored, isStored, saveSaid, readSaid] = [gate(), gate(), gate(), gate()];
    let step = "before";
    const tab = openTab({ server, device: fakeDevice(KEY) }, {
      fetch: async (url, init) => {
        if (init?.method === "PUT" && step === "down") throw new TypeError("no network");
        if (init?.method === "PUT" && step === "before") {
          step = "saving";
          await stored.opened;
          const answer = await server.fetch(url, init);
          isStored.open();
          await saveSaid.opened;
          return answer;
        }
        if (url.startsWith("/auth") || step !== "asked") {
          if (step === "saving" && !url.startsWith("/auth")) step = "asked"; // who is there: nobody
          return server.fetch(url, init);
        }
        step = "read";
        server.signIn(ANN);
        const older = await server.fetch(url, init);
        stored.open();
        await isStored.opened;
        server.signIn(again === "unavailable" ? ANN : again);
        const answer = again === null ? await server.fetch(url, init)
          : again === ANN ? older : new Response("{}", { status: 503 });
        await readSaid.opened;
        return answer;
      },
    });
    await tab.keeper.open();
    if (before) {
      step = "down";
      await before(tab);
      step = "before";
    }
    tab.star("x");
    await pass(SAVE);
    server.signIn(null);
    const seen: string[][] = [];
    tab.store.subscribe(() => void seen.push(tab.stars()));
    void tab.keeper.refresh();
    await pass(10);
    expect([step, held(server)]).toEqual(["read", ["a", "x"]]);
    return {
      server, seen, ...tab,
      async answer(between: () => unknown = () => {}) {
        (first === "save" ? saveSaid : readSaid).open();
        await pass(10);
        if (again !== "unavailable") expect(tab.keeper.get().problem).toBeNull();
        await between();
        (first === "save" ? readSaid : saveSaid).open();
        await pass(10);
      },
    };
  }
  type Tab = ReturnType<typeof openTab>;
  function gate() {
    let open!: () => void;
    const opened = new Promise<void>((done) => (open = done));
    return { open, opened };
  }

  it.each(["save", "read"] as const)("nor does it leave the screen when an older read comes, the %s answered first", async (first) => {
    const { server, seen, stars, keeper, answer } = await overtaken(first);
    await answer();
    expect(stars()).toEqual(["a", "x"]);
    expect(keeper.get().problem).toBeNull();
    await pass(SAVE + RETRY);
    expect([stars(), held(server)]).toEqual([["a", "x"], ["a", "x"]]);
    expect(seen.every((shown) => shown.includes("x"))).toBe(true);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false, where: "account" });
  });

  it.each(["save", "read"] as const)("nor does one taken back by then return, the %s answered first", async (first) => {
    const { server, store, stars, answer } = await overtaken(first);
    store.setState({ stars: ["a", "y"] });
    await answer();
    expect(stars()).toEqual(["a", "y"]);
    await pass(SAVE + RETRY);
    expect([stars(), held(server)]).toEqual([["a", "y"], ["a", "y"]]);
  });

  it.each(["save", "read"] as const)("nor when that read was the last thing to happen, the %s answered first", async (first) => {
    const { server, store, stars, answer } = await overtaken(first);
    store.setState({ stars: ["a"] }); // only taken back: there is nothing to save
    await answer();
    await pass(SAVE + RETRY + 60_000);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
  });

  it.each(["save", "read"] as const)("nor is a sign-out done before it is out of the account, the %s answered first", async (first) => {
    const { server, store, keeper, answer } = await overtaken(first);
    store.setState({ stars: ["a"] });
    await answer();
    let said: string | null = null;
    void keeper.signOut().then((how) => (said = how));
    await pass(60_000);
    expect([said, server.value("stars", { owner: ANN })]).toEqual(["done", doc(["a"])]);
  });

  it("nor when saves that shut out an earlier one had been given up", async () => {
    const { server, store, stars, answer } = await overtaken("read", ANN, async (tab) => {
      tab.star("w");
      await pass(SAVE);
      tab.store.setState({ stars: ["a"] });
      await pass(100 * RETRY);
    });
    store.setState({ stars: ["a"] });
    await answer();
    await pass(SAVE + RETRY + 60_000);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
  });

  it.each(["save", "read"] as const)("a read that failed is no older than the next, the %s answered first: what others did since stays", async (first) => {
    const elsewhere = [
      (server: FakeEnlace) => server.write("stars", doc(["a"]), { owner: ANN }),
      (server: FakeEnlace) => server.writeBeside("stars", doc(["a"]), { owner: ANN }),
      (server: FakeEnlace) => server.remove("stars", { owner: ANN }),
    ];
    for (const change of elsewhere) {
      const { server, stars, answer } = await overtaken(first, "unavailable");
      await answer();
      change(server);
      const then = server.value("stars", { owner: ANN });
      await pass(3 * RETRY);
      expect(server.value("stars", { owner: ANN })).toEqual(then);
      expect(stars()).toEqual(then ? ["a"] : []);
    }
  });

  it("nor older than the one after it, though that is asked before the save is answered", async () => {
    const { server, stars, answer } = await overtaken("read", "unavailable");
    await answer(async () => {
      server.write("stars", doc(["a"]), { owner: ANN });
      await pass(RETRY + 10);
    });
    await pass(SAVE + RETRY);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
  });

  it("nor does it leave the screen when the read after a failed one is the older one", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const [stored, saveSaid, readSaid] = [gate(), gate(), gate()];
    let step = "before";
    const { star, stars, keeper } = openTab({ server, device: fakeDevice(KEY) }, {
      fetch: async (url, init) => {
        if (init?.method === "PUT" && step === "before") {
          step = "saving";
          await stored.opened;
          const answer = await server.fetch(url, init);
          await saveSaid.opened;
          return answer;
        }
        if (url.startsWith("/auth") || init?.method === "PUT") return server.fetch(url, init);
        const next = { saving: "nobody", nobody: "failed", failed: "ann", ann: "read" }[step];
        if (next) step = next;
        if (next === "failed") {
          server.signIn(ANN);
          return new Response("{}", { status: 503 });
        }
        const answer = await server.fetch(url, init);
        if (next === "read") await readSaid.opened;
        return answer;
      },
    });
    await keeper.open();
    star("x");
    await pass(SAVE);
    server.signIn(null);
    void keeper.refresh();
    await pass(10);
    void keeper.refresh(); // online again, say
    await pass(10);
    expect(step).toBe("read");
    for (const { open } of [stored, saveSaid, readSaid]) {
      open();
      await pass(10);
    }
    if (ids) expect(stars()).toEqual(["a", "x"]);
    await pass(SAVE + RETRY);
    expect(held(server)).toEqual(["a", "x"]);
  });

  it.each(["before", "after"] as const)("nor is a sign-out refused for one taken back, pressed %s its save failed", async (when) => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const failed = gate();
    let [puts, slow] = [0, false];
    const { star, store, stars, keeper } = openTab({ server, device: fakeDevice(KEY) }, {
      fetch: async (url, init) => {
        if (init?.method === "PUT" && ++puts === 1) {
          await failed.opened;
          throw new TypeError("no network");
        }
        const answer = await server.fetch(url, init);
        if (slow && !url.startsWith("/auth") && init?.method !== "PUT") await wait(1_500);
        return answer;
      },
    });
    await keeper.open();
    await pass(6_000);
    star("x");
    await pass(SAVE);
    void keeper.refresh(); // the tab is looked at again: its read waits for the save
    await pass(100);
    store.setState({ stars: ["a"] });
    slow = true;
    let said: string | null = null;
    const signOut = () => void keeper.signOut().then((how) => (said = how));
    if (when === "before") signOut();
    failed.open();
    await pass(100);
    if (when === "after") signOut();
    await pass(4_500);
    expect([said, held(server), stars()]).toEqual(["done", ["a"], []]);
  });

  it("nor is one that found nobody, however much was typed meanwhile", async () => {
    const { server, star, stars, keeper, answer } = await overtaken("save", null);
    await answer(() => star("y"));
    expect(keeper.get().problem).toBe("signed-out");
    server.write("stars", doc(["a"]), { owner: ANN }); // another device takes "x" out
    await pass(3_600_000);
    server.signIn(ANN);
    await keeper.refresh();
    await pass(SAVE);
    expect([stars(), held(server)]).toEqual([["a", "y"], ["a", "y"]]);
  });

  it("a save refused as out of date and sent again can be stored, though nobody says so", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let puts = 0;
    const { star, stars, store, keeper } = openTab({ server, device: fakeDevice(KEY) }, {
      fetch: async (url, init) => {
        if (init?.method === "PUT" && ++puts === 1) server.write("stars", doc(["a", "b"])); // so it is refused
        const answer = await server.fetch(url, init);
        return init?.method === "PUT" && puts === 2 ? new Promise(() => {}) : answer;
      },
    });
    await keeper.open();
    star("x");
    await pass(SAVE);
    expect([puts, held(server)]).toEqual([2, ["a", "b", "x"]]);
    server.signIn(null);
    await keeper.refresh();
    expect(keeper.get().problem).toBe("signed-out");
    store.setState({ stars: ["a"] });
    await pass(3_600_000);
    server.signIn(ANN);
    await keeper.refresh();
    await pass(SAVE);
    expect([stars(), held(server)]).toEqual([["a", "b"], ["a", "b"]]);
  });

  it("nor is it held as unsaved when nobody is signed in any more", async () => {
    const { server, stars, keeper, answer } = await overtaken("save", null);
    await answer();
    expect(keeper.get()).toMatchObject({ where: "device", problem: null });
    expect([stars(), held(server)]).toEqual([[], ["a", "x"]]);
    server.signIn(ANN);
    await keeper.refresh();
    expect(stars()).toEqual(["a", "x"]);
  });

  it("nor when the sign-in ends before the answer", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let slow = true;
    const { star, stars, store, keeper } = openTab(
      { server, device: fakeDevice(KEY) },
      {
        fetch: async (url, init) => {
          const answer = await server.fetch(url, init);
          if (init?.method !== "PUT" || !slow) return answer;
          slow = false;
          return new Promise(() => {}); // stored, and nobody says so
        },
      },
    );
    await keeper.open();
    star("x");
    await pass(SAVE);
    server.signIn(null);
    await keeper.refresh();
    expect(keeper.get().problem).toBe("signed-out");
    store.setState({ stars: ["a"] });
    await pass(3_600_000); // however long they are away
    server.signIn(ANN);
    await keeper.refresh();
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
  });

  it("once known to be stored, it is that no more: what others do after stays", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"], "one"));
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch: losing(server) });
    await tab.keeper.open();
    tab.star("x");
    await pass(SAVE + RETRY);
    expect(tab.keeper.get()).toMatchObject({ problem: null, saving: false });
    for (const [stars, note] of [[["a", "x", "z"], "two"], [["a", "x"], "three"]] as const) {
      server.write("stars", doc([...stars], note));
      await tab.keeper.refresh();
      await pass(SAVE);
      expect([server.value("stars"), tab.stars()]).toEqual([doc([...stars], note), stars]);
    }
  });

  it("known not to be stored, it is nothing: another device's same edit is that device's", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let down = false;
    const fetch: FetchLike = (u, i) => (down ? Promise.reject(new TypeError("no network")) : server.fetch(u, i));
    const { keeper, store, star } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    down = true;
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    down = false;
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
    await pass(3_600_000);
    server.write("stars", doc(["a", "x"]));
    await keeper.refresh();
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]);
  });

  it("a removal in doubt that was undone stays undone, however late it arrives", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let sent = 0;
    const fetch: FetchLike = async (u, i) => {
      if (i?.method !== "PUT" || ++sent > 2) return server.fetch(u, i);
      if (sent === 1) await server.fetch(u, i); // stored, its answer lost
      else setTimeout(() => void server.fetch(u, i), 3_000); // given up, and stored later
      throw new TypeError("lost");
    };
    const { keeper, store, star, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(SAVE);
    const undo = keeper.undoable(() => store.setState({ stars: ["a"] }))!;
    await pass(SAVE);
    undo();
    await pass(60_000);
    expect([stars(), held(server)]).toEqual([["a", "x"], ["a", "x"]]);
  });

  it("a request that arrives after a read is still known for what it is", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let late: (() => Promise<unknown>) | null = null;
    const fetch: FetchLike = async (u, i) => {
      if (i?.method !== "PUT" || late) return server.fetch(u, i);
      late = () => server.fetch(u, i);
      throw new TypeError("cut off");
    };
    const { keeper, store, star } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    await pass(RETRY);
    await late!(); // only now
    expect(held(server)).toEqual(ids ? ["a"] : ["a", "x"]); // refused, or put right after
    await keeper.refresh();
    await pass(SAVE);
    expect(held(server)).toEqual(["a"]);
  });

  // [how long after the page gave up it arrives, when the page is looked at again]
  it.each([[10_000, 60_000], [16_000, 1_000], [16_000, 60_000], [19_000, 60_000]])(
    "a request that arrives %i ms after it was given up does not bring back what was taken away (seen %i ms later)",
    async (arrives, seen) => {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a"]));
      let cut = false;
      const fetch: FetchLike = async (u, i) => {
        if (i?.method !== "PUT" || cut) return server.fetch(u, i);
        cut = true;
        setTimeout(() => void server.fetch(u, i), arrives);
        throw new TypeError("cut off");
      };
      const { keeper, store, star, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
      await keeper.open();
      star("x");
      await pass(SAVE);
      store.setState({ stars: ["a"] });
      await pass(arrives + seen);
      await keeper.refresh();
      await pass(SAVE);
      expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
      const reads = () => server.requests.filter((r) => r.method === "GET").length;
      const before = reads();
      await pass(3_600_000);
      expect(reads()).toBe(before); // it does not go on asking
    },
  );

  describe.each([[false], [true]])("one dropped connection, then two saves in doubt (another device saved: %s)", (other) => {
    it.each([
      ["an item taken out", doc(["a", "k", "x"], "one"), doc(["a", "k"], "one")],
      ["a text put back", doc(["a", "k"], "two"), doc(["a", "k"], "one")],
    ])("%s stays so", async (_, first, second) => {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a"], "one"));
      let [lost, down] = [false, false];
      const fetch: FetchLike = async (u, i) => {
        if (down) throw new TypeError("Failed to fetch");
        const answer = await server.fetch(u, i);
        if (i?.method !== "PUT" || lost) return answer;
        lost = down = true;
        throw new TypeError("connection lost");
      };
      const { keeper, store } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
      await keeper.open();
      store.setState(first);
      await pass(SAVE); // stored, and nobody said so
      store.setState(second);
      await pass(3_000); // never sent
      down = false;
      if (other) server.write("stars", { ...first, stars: [...first.stars, "phone"] });
      await pass(40_000);
      const want = other ? { ...second, stars: [...second.stars, "phone"] } : second;
      expect([store.getState(), server.value("stars", { owner: ANN })]).toEqual([expect.objectContaining(want), want]);
      expect(keeper.get().problem).toBeNull();
    });
  });

  it("of many that nobody knows the end of, the first and the last are remembered", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"], "0"));
    let stored = 0;
    const fetch: FetchLike = async (u, i) => {
      if (i?.method !== "PUT") {
        if (stored > 0 && stored < 40) throw new TypeError("no network");
        return server.fetch(u, i);
      }
      if (stored++ === 0) await server.fetch(u, i); // the first one is stored, the others are not
      throw new TypeError("lost");
    };
    const { keeper, store } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    for (let n = 1; stored < 40; n++) {
      store.setState({ note: String(n) });
      await pass(SAVE);
    }
    store.setState({ note: "0" }); // back to where it started
    await keeper.refresh();
    expect(server.value("stars")).toEqual(doc(["a"], "1")); // none gets through still
    expect(store.getState().note).toBe("0"); // and the first one is known: "1" is no other device's
  });

  it("signing out finds out first, and takes back there what was taken back here", async () => {
    const { server, star, store, keeper } = await lost(doc(["a"]));
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    expect(await keeper.signOut()).toBe("done");
    expect(held(server)).toEqual(["a"]);
  });

  it("signing out is done once it is known that it was not stored", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let down = false;
    const http: FetchLike = (url, init) => (down ? Promise.reject(new TypeError("no")) : server.fetch(url, init));
    const { star, store, keeper } = openTab({ server, device: fakeDevice(KEY) }, { fetch: http });
    await keeper.open();
    down = true;
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    down = false;
    expect(await keeper.signOut()).toBe("done");
    expect(held(server)).toEqual(["a"]);
  });

  it("signing out waits for what is not known, and does not call it done", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let down = false;
    const { star, store, keeper } = openTab(
      { server, device: fakeDevice(KEY) },
      {
        fetch: async (url, init) => {
          const answer = await server.fetch(url, init);
          if (init?.method === "PUT") down = true;
          if (down) throw new TypeError("Failed to fetch");
          return answer;
        },
      },
    );
    await keeper.open();
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] }); // as before, on this page; the server has "x"
    const out = keeper.signOut();
    await pass(6_000);
    expect(await out).toBe("unsaved");
  });
});

describe("createKeeper, a save known by its id", () => {
  /** A tab whose first save is cut off: never sent on, until the test says so. */
  async function cutOff(account: Doc, options: Partial<KeeperOptions<Doc, State>> = {}) {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", account);
    const net = { cut: 1, arrive: [] as (() => Promise<Response>)[] };
    const fetch: FetchLike = async (u, i) => {
      if (i?.method !== "PUT" || net.cut-- <= 0) return server.fetch(u, i);
      net.arrive.push(() => server.fetch(u, i));
      throw new TypeError("cut off");
    };
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch, ...options });
    await tab.keeper.open();
    return { server, net, ...tab };
  }
  /** Nothing is waiting, and nothing more is asked or sent however long it is left alone. */
  async function atRest({ server, keeper }: { server: FakeEnlace; keeper: Keeper<Doc> }) {
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
    const before = server.requests.length;
    await pass(3_600_000);
    expect(server.requests.length).toBe(before);
  }

  it("a request that arrives after later saves, the document back as it was, is refused", async () => {
    const tab = await cutOff(doc(["a"]));
    const { server, net, star, stars, store, keeper } = tab;
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a", "y"] });
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    await pass(SAVE);
    expect(held(server)).toEqual(["a"]); // the very content the lost request asks for
    expect((await net.arrive[0]!()).status).toBe(412);
    await keeper.refresh();
    await pass(SAVE);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
    await atRest(tab);
  });

  it("nor can it come once the page has nothing to save, however late, and that costs one save", async () => {
    const tab = await cutOff(doc(["a"]));
    const { server, net, star, stars, store } = tab;
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    await pass(RETRY);
    expect(puts(server)).toHaveLength(1);
    await atRest(tab);
    expect((await net.arrive[0]!()).status).toBe(412);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
  });

  it("also when the page was away until long after", async () => {
    const tab = await cutOff(doc(["a"]));
    const { server, net, star, stars, store, keeper } = tab;
    star("x");
    await pass(SAVE);
    server.signIn(null);
    await keeper.refresh();
    expect(keeper.get().problem).toBe("signed-out");
    store.setState({ stars: ["a"] });
    await pass(3_600_000);
    server.signIn(ANN);
    await keeper.refresh();
    await pass(SAVE);
    expect((await net.arrive[0]!()).status).toBe(412);
    expect([stars(), held(server)]).toEqual([["a"], ["a"]]);
    await atRest(tab);
  });

  it("the same edit made on another device is that device's, whatever is undone here", async () => {
    const tab = await cutOff(doc(["a"], "one"));
    const { server, star, stars, store, keeper } = tab;
    star("x");
    store.setState({ note: "two" });
    await pass(SAVE);
    server.write("stars", doc(["a", "x"], "two")); // the phone does the very same
    store.setState({ stars: ["a"], note: "one" }); // and here it is undone
    await keeper.refresh();
    await pass(RETRY);
    expect([stars(), server.value("stars")]).toEqual([["a", "x"], doc(["a", "x"], "two")]);
    expect(store.getState().note).toBe("two");
    await atRest(tab);
  });

  it("one that was stored is counted, though another device has undone a part of it", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"], "one"));
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch: losing(server) });
    await tab.keeper.open();
    tab.store.setState({ stars: ["a", "x", "y"], note: "two" });
    await pass(SAVE);
    server.write("stars", doc(["a", "y"], "two")); // the phone took "x" out again
    await pass(RETRY);
    expect([tab.stars(), held(server)]).toEqual([["a", "y"], ["a", "y"]]);
    await atRest({ server, ...tab });
  });

  it("a later edit that is too large does not keep it from being asked about", async () => {
    const { server, net, star, store, keeper } = await cutOff(doc(["a"]), { maxBytes: 200 });
    star("x");
    await pass(SAVE);
    const reads = () => server.requests.filter((r) => r.method === "GET" && r.url.includes("/store")).length;
    store.setState({ stars: ["a"], note: "n".repeat(300) });
    await pass(SAVE);
    expect(keeper.get().problem).toBe("too-large");
    const before = reads();
    await pass(25_000);
    expect(reads()).toBeGreaterThan(before);
    store.setState({ note: "" });
    await pass(3 * RETRY);
    expect((await net.arrive[0]!()).status).toBe(412);
    expect(held(server)).toEqual(["a"]);
    await atRest({ server, keeper });
  });

  it("a request that was sent twice is saved once, and is a save that worked", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const twice: FetchLike = async (u, i) => {
      if (i?.method === "PUT") await server.fetch(u, i);
      return server.fetch(u, i);
    };
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch: twice });
    await tab.keeper.open();
    tab.star("x");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]);
    await atRest({ server, ...tab });
  });

  it("what the app's own backend writes is not known by an id, and the document says it all the same", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch: losing(server) });
    await tab.keeper.open();
    tab.star("x");
    await pass(SAVE); // stored, its answer lost
    server.writeBeside("stars", doc(["a", "x", "import"]));
    tab.store.setState({ stars: ["a"] });
    await pass(RETRY + SAVE);
    expect([tab.stars(), held(server)]).toEqual([["a", "import"], ["a", "import"]]);
    tab.star("z");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "import", "z"]);
    await atRest({ server, ...tab });
  });

  // Requests that reach the server up to two minutes after the page gave them up, while
  // both devices go on editing the same few things and putting them back.
  let [late, stored] = [0, 0];
  afterAll(() => {
    expect(late).toBeGreaterThan(100); // the runs are about something
    expect(stored).toBeGreaterThan(0); // and some come before anything else was saved
  });
  it.each(Array.from({ length: 60 }, (_, i) => i))("two devices, with requests that come late (run %i)", async (seed) => {
    const next = random(seed * 7919 + 3);
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc([], ""));
    let good = true;
    const slow: FetchLike = async (u, i) => {
      const luck = good ? 0.5 : next();
      if (luck < 0.25 && i?.method === "PUT") {
        late += 1;
        setTimeout(async () => (stored += (await server.fetch(u, i)).ok ? 1 : 0), next() * 120_000);
        throw new TypeError("cut off");
      }
      if (!good) await wait(next() * 3_000);
      const answer = await server.fetch(u, i);
      if (luck > 0.9) throw new TypeError("The answer was lost");
      return answer;
    };
    const tabs = [0, 1].map(() => openTab({ server, device: fakeDevice(KEY) }, { fetch: slow }));
    for (const t of tabs) await Promise.all([t.keeper.open(), pass(10)]);
    good = false;
    const want = [new Set<string>(), new Set<string>()];
    for (let step = 0; step < 60; step++) {
      const which = next() < 0.5 ? 0 : 1;
      const { store, stars, keeper } = tabs[which]!;
      const id = `${which}-${Math.floor(next() * 3)}`; // the same few, so that contents come back
      const act = next();
      if (act < 0.45) {
        const there = stars().includes(id);
        store.setState({ stars: there ? stars().filter((s) => s !== id) : [...stars(), id] });
        want[which]![there ? "delete" : "add"](id);
      } else if (act < 0.5) void keeper.refresh();
      else await pass([300, 2_000, 5_000, 20_000][Math.floor(next() * 4)]!);
    }
    good = true;
    await pass(130_000); // the last late one has come
    for (let round = 0; round < 3; round++) {
      for (const t of tabs) await Promise.all([t.keeper.refresh(), pass(5_000)]);
    }
    const all = [...want[0]!, ...want[1]!].sort();
    expect([held(server), ...tabs.map((t) => t.stars())].map((x) => [...x!].sort())).toEqual([all, all, all]);
  });
});

withAndWithoutIds("createKeeper, a list of things with an id", () => {
  const Todos = z.object({ todos: z.array(z.object({ id: z.string(), title: z.string() })).default([]) });
  type Todo = z.infer<typeof Todos>["todos"][number];

  function openList(server: FakeEnlace, fetch: FetchLike = server.fetch) {
    let state = { todos: [] as Todo[] };
    const listeners = new Set<() => void>();
    const setState = (next: Partial<typeof state>) => ((state = { ...state, ...next }), listeners.forEach((l) => l()));
    const keeper = createKeeper<typeof state, typeof state>({
      app: "notes",
      key: "stars",
      schema: Todos,
      merge: (a, b) => ({ todos: [...a.todos, ...b.todos.filter((t) => !a.todos.some((u) => u.id === t.id))] }),
      store: { getState: () => state, setState, subscribe: (l) => (listeners.add(l), () => listeners.delete(l)) },
      read: ({ todos }) => ({ todos }),
      write: ({ todos }) => ({ todos }),
      storage: fakeDevice(KEY).tab(),
      fetch,
    });
    opened.push(keeper as unknown as Keeper<Doc>);
    const rename = (id: string, title: string) =>
      setState({ todos: state.todos.map((t) => (t.id === id ? { ...t, title } : t)) });
    const put = (id: string, title: string) => setState({ todos: [...state.todos, { id, title }] });
    const drop = (id: string) => setState({ todos: state.todos.filter((t) => t.id !== id) });
    const get = () => state.todos.map((t) => `${t.id}:${t.title}`);
    return { keeper, rename, put, drop, get };
  }
  const stored = (server: FakeEnlace) =>
    (server.value("stars", { owner: ANN }) as { todos: Todo[] }).todos.map((t) => `${t.id}:${t.title}`);

  it("two devices rename the same one: it is there once", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", { todos: [{ id: "1", title: "Buy" }, { id: "2", title: "Call" }] });
    const [phone, desk] = [openList(server), openList(server)];
    await Promise.all([phone.keeper.open(), desk.keeper.open()]);
    phone.rename("1", "Buy milk");
    desk.rename("1", "Buy bread");
    desk.rename("2", "Call Ann");
    await pass(3 * SAVE);
    expect(stored(server)).toEqual([expect.stringMatching(/^1:Buy (milk|bread)$/), "2:Call Ann"]);
  });

  // One page, one person, a network that loses answers: at the end the account holds what
  // they last left on screen, no more, no less, each thing once.
  it.each(Array.from({ length: 40 }, (_, i) => i))("ends as the person left it, on a bad network (run %i)", async (seed) => {
    const next = random(seed * 7919 + 1);
    const server = fakeEnlace({ user: ANN });
    server.write("stars", { todos: [{ id: "a", title: "0" }, { id: "b", title: "0" }] });
    let good = true;
    const list = openList(server, async (url, init) => {
      const luck = good ? 0.5 : next();
      if (luck < 0.05) throw new TypeError("Failed to fetch");
      if (!good) await wait(next() * 3_000);
      const answer = await server.fetch(url, init);
      if (luck > 0.8) throw new TypeError("The answer was lost");
      return answer;
    });
    await list.keeper.open();
    good = false;
    let n = 0;
    for (let step = 0; step < 40; step++) {
      const act = next();
      const any = list.get()[Math.floor(next() * list.get().length)]?.split(":")[0];
      if (act < 0.2) list.put(`x${n++}`, "0");
      else if (act < 0.45 && any) list.rename(any, String(n++));
      else if (act < 0.55 && any) list.drop(any);
      else if (act < 0.6) list.keeper.undoable(() => list.get().forEach((t) => list.drop(t.split(":")[0]!)))?.();
      else if (act < 0.65) void list.keeper.refresh();
      else await pass([1, 300, 2_000, 5_000, 20_000][Math.floor(next() * 5)]!);
    }
    const want = list.get().sort();
    good = true;
    await pass(5 * RETRY);
    expect(stored(server).sort()).toEqual(want);
    expect(list.get().sort()).toEqual(want);
    expect(list.keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it.each(Array.from({ length: 40 }, (_, i) => i))("two devices, each its own items, on a bad network (run %i)", async (seed) => {
    const next = random(seed * 7919 + 1);
    const server = fakeEnlace({ user: ANN });
    server.write("stars", { todos: [] });
    const network = { good: true };
    const devices = [0, 1].map(() => openList(server, badNetwork(server.fetch, next, network)));
    await Promise.all(devices.map((d) => d.keeper.open()));
    network.good = false;
    const want = new Map<string, string>();
    let n = 0;
    for (let step = 0; step < 50; step++) {
      const which = next() < 0.5 ? 0 : 1;
      const device = devices[which]!;
      const mine = [...want.keys()].filter((id) => id.startsWith(`${which}-`));
      const id = mine[Math.floor(next() * mine.length)];
      const act = next();
      if (act < 0.2) {
        const made = `${which}-${n++}`;
        device.put(made, "new");
        want.set(made, "new");
      } else if (act < 0.35 && id) {
        device.rename(id, `edit ${n}`);
        want.set(id, `edit ${n++}`);
      } else if (act < 0.45 && id) {
        device.drop(id);
        want.delete(id);
      } else if (act < 0.55) void device.keeper.refresh();
      else await pass([300, 2_000, 5_000, 20_000][Math.floor(next() * 4)]!);
    }
    network.good = true;
    await pass(100_000);
    for (let round = 0; round < 3; round++) {
      for (const d of devices) await Promise.all([d.keeper.refresh(), pass(5_000)]);
    }
    const all = [...want].map(([id, title]) => `${id}:${title}`).sort();
    expect([stored(server).sort(), ...devices.map((d) => d.get().sort())]).toEqual([all, all, all]);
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

  it("counts what every keeper on the page is sending", async () => {
    const server = fakeEnlace({ user: ANN });
    const device = fakeDevice(KEY);
    const [one, two] = [openTab({ server, device }), openTab({ server, device }, { key: "other" })];
    await Promise.all([one.keeper.open(), two.keeper.open()]);
    server.holdWith(() => new Promise(() => {}));
    for (const { store } of [one, two]) store.setState({ note: "x".repeat(40_000) });
    dispatchEvent(new Event("pagehide"));
    await pass(1);
    expect(puts(server).map((r) => r.keepalive ?? false)).toEqual([true, false]);
  });

  it("closed under a save, it still saves what was typed since", async () => {
    const { server, star, keeper } = await setup({ account: doc(["a"]) });
    const release = holdNext(server, "PUT");
    star("x");
    await pass(SAVE);
    star("y");
    keeper.close();
    release();
    await pass();
    expect(held(server)).toEqual(["a", "x", "y"]);
  });

  it.each([
    ["emptied", doc()],
    ["filled with something else", doc(["other"], "text")],
  ])("closed, its part of the state is the app's: %s, none of it is saved, and the document comes back", async (_, put) => {
    for (const how of ["opened again", "signed out"]) {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a", "b"], "a long text"));
      const device = fakeDevice(KEY);
      const [route, bar] = [openTab({ server, device }), openTab({ server, device }, { key: "other" })];
      await Promise.all([route.keeper.open(), bar.keeper.open()]);
      route.star("last");
      route.keeper.close();
      route.store.setState(put);
      await pass(RETRY);
      const all = doc(["a", "b", "last"], "a long text");
      if (how === "signed out") {
        expect(await bar.keeper.signOut()).toBe("done");
        expect(route.stars()).toEqual([]);
      } else {
        await route.keeper.open();
        expect(route.store.getState()).toMatchObject(all);
      }
      await pass(RETRY);
      expect([server.value("stars", { owner: ANN }), device.value()]).toEqual([all, undefined]);
    }
  });

  it.each(["left alone", "emptied"])("an undo tapped after the page was left is kept, the app's part %s", async (what) => {
    const { server, store, stars, keeper } = await setup({ account: doc(["a", "b"]) });
    const undo = keeper.undoable(() => store.setState({ stars: [] }))!;
    keeper.close();
    if (what === "emptied") store.setState(doc());
    await pass(RETRY);
    expect(held(server)).toEqual([]);
    expect(undo()).toBe(true);
    await pass(RETRY);
    expect(held(server)).toEqual(["a", "b"]);
    expect(keeper.undoable(() => expect.fail("nothing keeps it"))).toBe(null);
    await keeper.open();
    expect(stars()).toEqual(["a", "b"]);
  });

  it("closed for a visitor, it takes nothing to the device that came after somebody signed in", async () => {
    const { server, device, star, keeper } = await setup({ user: null });
    const bar = openTab({ server, device }, { key: "other" });
    await bar.keeper.open();
    star("visitor's");
    keeper.close();
    server.signIn(ANN);
    await bar.keeper.refresh();
    star("late");
    expect(await bar.keeper.signOut()).toBe("done");
    await pass(RETRY);
    expect((device.value() as Doc).stars).toEqual(["visitor's"]);
  });

  it("closed and opened again, it keeps edits", async () => {
    const { server, star, keeper } = await setup({ account: doc(["a"]) });
    keeper.close();
    await pass(RETRY);
    void keeper.open();
    star("x");
    keeper.close();
    await keeper.open();
    star("y");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x", "y"]);
    dispatchEvent(new Event("focus"));
    expect(server.requests.filter((r) => r.method === "GET" && r.url.includes("/store/"))).toHaveLength(2);
  });

  it.each([["nobody", null], ["somebody else", BOB]])(
    "closed under an edit, and %s is signed in: the edit reaches nobody else",
    async (_, user) => {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a"]));
      server.write("stars", doc(["b"]), { owner: BOB });
      const device = fakeDevice(KEY);
      let slow = false;
      const fetch: FetchLike = async (u, i) => {
        if (slow && i?.method !== "PUT") await wait(3_000);
        return server.fetch(u, i);
      };
      const { keeper, star } = openTab({ server, device }, { fetch });
      await keeper.open();
      star("anns");
      server.signIn(user);
      keeper.close();
      await pass(100);
      void keeper.save();
      await pass(100);
      slow = true;
      void keeper.open();
      await pass(10);
      turn("hidden");
      await pass(RETRY);
      expect([device.value(), held(server, BOB), held(server)]).toEqual([undefined, ["b"], ["a"]]);
    },
  );

  it.each([["nobody", null], ["somebody else", BOB]])(
    "closed while a read is on its way that finds %s: a later edit reaches nobody else",
    async (_, user) => {
      const { server, device, star, keeper } = await setup({ account: doc(["a"]) });
      server.write("stars", doc(["b"]), { owner: BOB });
      server.signIn(user);
      const release = holdNext(server, "GET");
      void keeper.refresh();
      await pass(10);
      keeper.close();
      star("anns");
      release();
      await pass(RETRY);
      void keeper.save();
      await pass(RETRY);
      expect([device.value(), held(server, BOB)]).toEqual([undefined, ["b"]]);
    },
  );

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

  it("so does it when the first read after that fails, and not when the page was only loaded", async () => {
    const { server, star, stars } = await setup({ account: doc(["a"]) });
    server.signIn(null);
    server.fail(500);
    star("x");
    dispatchEvent(Object.assign(new Event("pageshow"), { persisted: false }));
    await pass();
    expect(server.requests.filter((r) => r.method === "GET" && r.url.includes("/store/"))).toHaveLength(1);
    restored();
    await pass(RETRY);
    expect(stars()).toEqual([]);
  });

  it("after that, a sign-in that ends under an edit leaves it on screen as before", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    restored();
    await pass();
    star("x");
    server.signIn(null);
    await keeper.refresh();
    expect(keeper.get().problem).toBe("signed-out");
    expect(stars()).toEqual(["a", "x"]);
  });

  it("reads again when looked at, not each time", async () => {
    const { server, stars } = await setup({ account: doc(["a"]) });
    server.write("stars", doc(["a", "from the phone"]), { owner: ANN });
    dispatchEvent(new Event("focus"));
    await pass();
    turn("visible");
    await pass(1_000);
    expect(server.calls()).toHaveLength(1); // the first read was just now
    await pass(4_000);
    expect(stars()).toEqual(["a", "from the phone"]); // so it waits, and is not forgotten
    await pass(60_000);
    expect(server.calls()).toHaveLength(2);
    dispatchEvent(new Event("focus"));
    await pass();
    expect(server.calls()).toHaveLength(3);
  });

  it("a page looked at just after it was read still finds out that the person signed out", async () => {
    const { server, stars, keeper } = await setup({ account: doc(["a"]) });
    server.signIn(null);
    dispatchEvent(new Event("focus"));
    await pass(5_000);
    expect([stars(), keeper.get().where]).toEqual([[], "device"]);
  });

  it("the same person again, or nobody can tell: what was held goes only to the same one", async () => {
    let mute = false;
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    server.write("stars", doc(["b"]), { owner: BOB });
    const fetch: FetchLike = async (u, i) => {
      const answer = await server.fetch(u, i);
      if (!mute) return answer;
      const headers = new Headers(answer.headers);
      headers.delete("X-Store-Owner"); // an older server does not say
      return new Response(await answer.text(), { status: answer.status, headers });
    };
    const { keeper, star, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    mute = true;
    await keeper.open();
    star("anns");
    server.signIn(null);
    await keeper.refresh();
    expect(keeper.get().problem).toBe("signed-out");
    server.signIn(BOB);
    await keeper.refresh();
    await pass(RETRY);
    expect([stars(), held(server, BOB)]).toEqual([["b"], ["b"]]);
  });

  it("offers nothing of this device's while an edit waits for its person", async () => {
    const { server, star, keeper } = await setup({ account: doc(["a"]), held: doc(["d"]) });
    expect(keeper.get().offer).toBe(true);
    server.signIn(null);
    star("b");
    await pass(SAVE);
    expect(keeper.get()).toMatchObject({ problem: "signed-out", offer: false });
    expect(keeper.deviceCopy()).toBeUndefined();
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

describe("createKeeper, nobody answers", () => {
  it("at the first read: works on the device, says so, and asks again by itself", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const device = fakeDevice(KEY);
    let down = true;
    const { keeper, star, stars } = openTab(
      { server, device },
      { fetch: async (url, init) => (down ? Promise.reject(new TypeError("Failed to fetch")) : server.fetch(url, init)) },
    );
    await keeper.open();
    expect(keeper.get()).toMatchObject({ where: "device", ready: true, problem: "unreachable" });
    expect(keeper.get().reason).toMatch(/could not be reached: Failed to fetch/);
    star("mine");
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ problem: "unreachable", saving: false });
    down = false;
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ where: "account", problem: null, offer: true });
    expect(stars()).toEqual(["a"]);
    expect(await keeper.addDeviceCopy()).toBe("added");
    expect(held(server)).toEqual(["a", "mine"]);
  });

  it("asks again when looked at, too, and not once a visitor was answered", async () => {
    const { server, keeper } = await setup({ user: null });
    server.requests.length = 0;
    dispatchEvent(new Event("focus"));
    await pass(5 * RETRY);
    expect(server.requests).toHaveLength(0);
    expect(keeper.get().problem).toBeNull();
    let down = true;
    const other = openTab(
      { server, device: fakeDevice(KEY) },
      { fetch: async (url, init) => (down ? Promise.reject(new TypeError("no")) : server.fetch(url, init)) },
    );
    await other.keeper.open();
    down = false;
    await pass(6_000);
    dispatchEvent(new Event("focus"));
    await pass();
    expect(other.keeper.get().problem).toBeNull();
  });

  it("gives up on an answer that starts and never ends", async () => {
    const server = fakeEnlace({ user: ANN });
    let endless = true;
    const { keeper, star } = openTab(
      { server, device: fakeDevice(KEY) },
      {
        fetch: async (url, init) => {
          const answer = await server.fetch(url, init);
          if (!endless || init?.method !== "PUT") return answer;
          endless = false;
          return new Response(new ReadableStream({}), { status: 200, headers: answer.headers });
        },
      },
    );
    await keeper.open();
    star("x");
    await pass(SAVE + 20_000);
    expect(keeper.get()).toMatchObject({ problem: "failed", reason: "No answer within 20 s" });
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("gives up with a client of the app's own too", async () => {
    const server = fakeEnlace({ user: ANN });
    const client = createStoreClient({ app: "notes", fetch: server.fetch });
    const { keeper, star } = openTab({ server, device: fakeDevice(KEY) }, { client });
    await keeper.open();
    server.holdWith((r) => (r.method === "PUT" ? new Promise(() => {}) : undefined));
    star("x");
    await pass(SAVE + 20_000);
    expect(keeper.get()).toMatchObject({ problem: "failed", saving: false });
    server.holdWith(null);
    await pass(RETRY);
    expect(held(server)).toEqual(["x"]);
  });

  it("calls off the request it gave up on", async () => {
    const server = fakeEnlace({ user: ANN });
    const signals: AbortSignal[] = [];
    const { keeper } = openTab(
      { server, device: fakeDevice(KEY) },
      { fetch: (_, init) => (signals.push(init!.signal!), new Promise(() => {})) },
    );
    void keeper.open();
    await pass(19_999);
    expect(signals[0]!.aborted).toBe(false);
    await pass(1);
    expect(signals[0]!.aborted).toBe(true);
  });
});

describe("createKeeper, signOut", () => {
  it("is for the whole page: every keeper saves first, and shows nothing of the account after", async () => {
    const server = fakeEnlace({ user: ANN });
    const device = fakeDevice(KEY);
    const [one, two] = [openTab({ server, device }), openTab({ server, device }, { key: "other" })];
    await Promise.all([one.keeper.open(), two.keeper.open()]);
    one.star("a");
    two.star("b");
    server.fail(413, 413, 413, 413);
    expect(await one.keeper.signOut()).toBe("unsaved"); // whichever could not save, nobody signs out
    server.fail();
    two.star("c");
    one.star("d");
    expect(await one.keeper.signOut()).toBe("done");
    expect(held(server)).toEqual(["a", "d"]);
    expect(server.value("other", { owner: ANN })).toMatchObject({ stars: ["b", "c"] });
    expect([one.stars(), two.stars()]).toEqual([[], []]);
    expect([one.keeper.get().visit, two.keeper.get().visit]).toEqual([1, 1]);
  });

  it("empties a keeper that was opened while it ran", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const device = fakeDevice(KEY);
    const fetch: FetchLike = async (u, i) => {
      if (u.includes("logout")) await wait(500);
      return server.fetch(u, i);
    };
    const first = openTab({ server, device }, { fetch });
    await first.keeper.open();
    const out = first.keeper.signOut();
    await pass(100);
    const late = openTab({ server, device });
    await late.keeper.open();
    expect(late.stars()).toEqual(["a"]);
    await pass(1_000);
    expect([await out, first.stars(), late.stars()]).toEqual(["done", [], []]);
  });

  it("empties one that is closed: opened again, it shows nothing of the account", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const device = fakeDevice(KEY);
    const [route, bar] = [openTab({ server, device }), openTab({ server, device })];
    await Promise.all([route.keeper.open(), bar.keeper.open()]);
    route.star("last");
    const release = holdNext(server, "PUT");
    route.keeper.close();
    const out = bar.keeper.signOut();
    await pass(100);
    release(); // its last save is waited for
    expect(await out).toBe("done");
    expect([route.stars(), held(server)]).toEqual([[], ["a", "last"]]);
    server.signIn(BOB);
    server.holdWith(() => wait(3_000));
    void route.keeper.open();
    await pass(1_000);
    expect(route.stars()).toEqual([]);
  });

  describe.each([["plain", {}], ["forced", { force: true }]])("%s, over an edit of a keeper that is closed", (_, how) => {
    async function two() {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a"]));
      const device = fakeDevice(KEY);
      const net = { down: false, hangs: false, slow: 0 };
      const fetch: FetchLike = async (u, i) => {
        if (net.down) throw new TypeError("no network");
        if (net.hangs && i?.method === "PUT") return new Promise(() => {});
        if (net.slow && u.includes("/store")) await wait(net.slow);
        return server.fetch(u, i);
      };
      const route = openTab({ server, device }, { fetch });
      const bar = openTab({ server, device }, { fetch, key: "other" });
      await bar.keeper.open();
      const signOut = async () => {
        const said = bar.keeper.signOut(how);
        await pass(30_000);
        return said;
      };
      return { server, net, route, signOut };
    }

    it("saves it, when its last save had failed", async () => {
      const { server, net, route, signOut } = await two();
      await route.keeper.open();
      route.star("mine");
      net.down = true;
      route.keeper.close();
      await pass(1_000);
      net.down = false;
      expect([await signOut(), held(server), route.stars()]).toEqual(["done", ["a", "mine"], []]);
    });

    it("saves it, when it was typed before a first read that failed", async () => {
      const { server, route, signOut } = await two();
      server.fail(500, 500, 500);
      void route.keeper.open();
      route.star("mine");
      await pass(100);
      route.keeper.close();
      server.fail();
      expect([await signOut(), held(server)]).toEqual(["done", ["a", "mine"]]);
    });

    it("saves it, when it was typed before the first read, or under a save", async () => {
      for (const readFirst of [false, true]) {
        const { server, net, route, signOut } = await two();
        if (readFirst) await route.keeper.open();
        net.slow = 1_000;
        void (readFirst ? route.star("one") : route.keeper.open());
        void route.keeper.save();
        await pass(10);
        route.star("two");
        route.keeper.close();
        const all = readFirst ? ["a", "one", "two"] : ["a", "two"];
        expect([await signOut(), held(server), route.stars()]).toEqual(["done", all, []]);
      }
    });
  });

  it("does not lose the edit of a closed keeper whose save hangs, however often it is asked", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let hangs = true;
    const fetch: FetchLike = (u, i) => (hangs && i?.method === "PUT" ? new Promise(() => {}) : server.fetch(u, i));
    const [route, bar] = [{}, { key: "other" }].map((o) => openTab({ server, device: fakeDevice(KEY) }, { fetch, ...o }));
    await Promise.all([route!.keeper.open(), bar!.keeper.open()]);
    route!.star("mine");
    route!.keeper.close();
    const ask = async () => {
      const said = bar!.keeper.signOut();
      await pass(25_000);
      return said;
    };
    expect([await ask(), await ask(), held(server)]).toEqual(["unsaved", "unsaved", ["a"]]);
    hangs = false;
    await pass(25_000);
    expect([await ask(), held(server)]).toEqual(["done", ["a", "mine"]]);
  });

  it("is not held up by a closed keeper with an edit of somebody who has left", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    server.write("stars", doc(["b"]), { owner: BOB });
    const device = fakeDevice(KEY);
    const [route, bar] = [openTab({ server, device }), openTab({ server, device }, { key: "other" })];
    await Promise.all([route.keeper.open(), bar.keeper.open()]);
    route.star("anns");
    server.signIn(null);
    route.keeper.close();
    await pass(1_000);
    server.signIn(BOB);
    await bar.keeper.refresh();
    expect(await bar.keeper.signOut()).toBe("done");
    expect([held(server, BOB), held(server), device.value(), route.stars()]).toEqual([["b"], ["a"], undefined, []]);
  });

  it("ends when the app's own CSRF source never answers", async () => {
    const { keeper } = await setup({}, { csrf: () => new Promise(() => {}) });
    const out = keeper.signOut();
    await pass(30_000);
    expect(await out).toBe("failed");
  });

  it("is done when only its answer was lost, and not when nobody can tell", async () => {
    for (const [after, answer, left] of [["online", "done", []], ["offline", "failed", ["a"]]] as const) {
      const server = fakeEnlace({ user: ANN });
      server.write("stars", doc(["a"]));
      let down = false;
      const fetch: FetchLike = async (u, i) => {
        if (down) throw new TypeError("no network");
        const reply = await server.fetch(u, i);
        if (!u.includes("logout")) return reply;
        down = after === "offline";
        throw new TypeError("lost");
      };
      const { keeper, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
      await keeper.open();
      expect([await keeper.signOut(), stars()]).toEqual([answer, left]);
    }
  });

  it("does not say it is done over an edit made before the first read, or on a document it cannot read", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const server = fakeEnlace({ user: ANN });
    server.fail(500, 500, 500);
    const early = openTab({ server, device: fakeDevice(KEY) });
    await early.keeper.open();
    early.star("x");
    expect(await early.keeper.signOut()).toBe("unsaved");
    early.keeper.close();
    const { keeper, star, stars } = await setup({ account: { stars: { v2: true } } });
    star("typed");
    expect(await keeper.signOut()).toBe("unsaved");
    expect(await keeper.signOut({ force: true })).toBe("done");
    expect(stars()).toEqual([]);
  });

  it("keeps what a visitor adds before the page knows who is there", async () => {
    const { server, star, stars, keeper, device } = await setup({ account: doc(["a"]) });
    server.holdWith((r) => (r.url.includes("/store") ? wait(3_000) : undefined));
    const out = keeper.signOut();
    await pass(1_000);
    expect([stars(), keeper.get().ready]).toEqual([[], false]);
    star("visitor's");
    await pass(3_000);
    expect(await out).toBe("done");
    await pass(250);
    expect([stars(), device.value()]).toEqual([["visitor's"], doc(["visitor's"])]);
  });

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

  it("is offered until it is known to be added", async () => {
    const { server, keeper } = await setup({ account: doc(["a"]), held: doc(["d"]) });
    const seen: boolean[] = [];
    keeper.subscribe(() => seen.push(keeper.get().offer));
    const release = holdNext(server, "PUT");
    const added = keeper.addDeviceCopy();
    await pass(100);
    expect(keeper.get().offer).toBe(true);
    release();
    expect(await added).toBe("added");
    expect([seen.indexOf(false), keeper.get().offer]).toEqual([seen.length - 1, false]); // once, at the end
  });

  it("is added once, though the request came twice and another device saved in between", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const device = fakeDevice(KEY);
    device.put(doc(["d"]));
    let sent = 0;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method === "PUT" && ++sent === 1) {
        await server.fetch(url, init);
        server.write("stars", doc(["a", "d", "phone"]));
      }
      return server.fetch(url, init);
    };
    const { keeper, store, stars } = openTab({ server, device }, { fetch });
    await keeper.open();
    expect(await keeper.addDeviceCopy()).toBe("added");
    expect([stars(), device.value(), keeper.get().offer]).toEqual([["a", "d", "phone"], undefined, false]);
    store.setState({ stars: ["a", "phone"] });
    await pass(SAVE);
    expect([held(server), keeper.get().offer]).toEqual([["a", "phone"], false]);
  });

  it("a good one is not taken away by starting again", async () => {
    const { keeper, device } = await setup({ account: doc(["a"]), held: doc(["d"]) });
    expect([keeper.startAgain(), device.value()]).toEqual([null, doc(["d"])]);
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
    expect(keeper.undoable(() => star("b"))).toBeNull();
  });
});

describe("createKeeper, typed over a document that cannot be read", () => {
  beforeEach(() => void vi.spyOn(console, "warn").mockImplementation(() => {}));
  const newer = { stars: { v2: true } };

  it("never reaches the next person", async () => {
    const { server, star, stars, keeper } = await setup({ account: newer });
    star("ann's");
    server.write("stars", doc(["bob's"]), { owner: BOB });
    server.signIn(BOB);
    await keeper.refresh();
    await pass(RETRY);
    expect([stars(), held(server, BOB)]).toEqual([["bob's"], ["bob's"]]);
    expect(keeper.get().visit).toBe(1);
  });

  it("never reaches the device: it waits for the same person", async () => {
    const { server, star, stars, keeper, device } = await setup({ account: newer });
    star("ann's");
    server.signIn(null);
    await keeper.refresh();
    await pass(RETRY);
    expect(keeper.get().problem).toBe("signed-out");
    expect([stars(), device.value()]).toEqual([["ann's"], undefined]);
    server.write("stars", doc(["a"]), { owner: ANN });
    server.signIn(ANN);
    await keeper.refresh();
    expect(held(server)).toEqual(["a", "ann's"]);
  });

  it("nor the one before, back again", async () => {
    const { server, star, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", newer, { owner: BOB });
    server.signIn(BOB);
    await keeper.refresh();
    star("bob's");
    server.signIn(ANN);
    await keeper.refresh();
    await pass(RETRY);
    expect(held(server)).toEqual(["a"]);
    expect(keeper.get().visit).toBe(2);
  });

  it("found under a save, it is left alone, and so is the screen", async () => {
    const { server, star, stars, keeper } = await setup({ account: doc(["a"]) });
    server.write("stars", newer);
    star("x");
    await pass(RETRY);
    expect(server.value("stars")).toEqual(newer);
    expect(stars()).toEqual(["a", "x"]);
    expect(keeper.get()).toMatchObject({ problem: "outdated", saving: false });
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

  it("does not spoil a good copy with an entry that is no document", async () => {
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const server = fakeEnlace({ user: null });
    const device = fakeDevice(KEY);
    device.entries.set("old-stars", "[5]");
    device.put(doc(["good"]));
    const { keeper, stars } = openTab({ server, device }, { carryOver });
    await keeper.open();
    expect([stars(), keeper.get().problem]).toEqual([["good"], null]);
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

describe("createKeeper, an answer that comes late or never", () => {
  /** What happens to the answers of the next PUTs, in turn: `ms` late, or `lost`; then they are good. */
  function answers(server: FakeEnlace, ...next: (number | "lost")[]): FetchLike {
    return async (url, init) => {
      const how = init?.method === "PUT" ? next.shift() : undefined;
      const answer = await server.fetch(url, init);
      if (typeof how === "number") await new Promise((r) => setTimeout(r, how));
      if (how === "lost") throw new TypeError("no answer");
      return answer;
    };
  }

  it("the last person's does not count as a save of the next one's document", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]), { owner: ANN });
    server.write("stars", doc(["b"]), { owner: BOB });
    const { keeper, star, stars, store } = openTab(
      { server, device: fakeDevice(KEY) },
      { fetch: answers(server, 10_000, "lost") },
    );
    await keeper.open();
    star("ann's");
    await pass(SAVE);
    server.signIn(BOB); // in another tab
    void keeper.refresh();
    await pass(1_000);
    expect(stars()).toEqual(["b"]);
    await pass(10_000); // the answer to Ann's save
    star("x");
    await pass(SAVE);
    expect(held(server, BOB)).toEqual(["b", "x"]);
    store.setState({ stars: ["b"] });
    await keeper.refresh();
    await pass(60_000);
    expect([held(server, BOB), stars()]).toEqual([["b"], ["b"]]);
  });

  it("nor as one of the same person's, read again since", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const { keeper, star, stars, store } = openTab(
      { server, device: fakeDevice(KEY) },
      { fetch: answers(server, 15_000, "lost") },
    );
    await keeper.open();
    star("y");
    await pass(SAVE);
    server.signIn(null);
    void keeper.refresh();
    await pass(1_000);
    expect(keeper.get().problem).toBe("signed-out");
    server.write("stars", doc(["a", "y", "phone"]), { owner: ANN });
    server.signIn(ANN);
    void keeper.refresh();
    await pass(14_000);
    star("x");
    await pass(SAVE);
    store.setState({ stars: stars().filter((s) => s !== "x") });
    await keeper.refresh();
    await pass(60_000);
    expect([held(server), stars()]).toEqual([["a", "y", "phone"], ["a", "y", "phone"]]);
  });

  it("a save that came twice is not made again over what another device did in between", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let twice = true;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method === "PUT" && twice) {
        twice = false;
        await server.fetch(url, init);
        server.write("stars", doc(["a", "phone"])); // it sees x, and takes it out
      }
      return server.fetch(url, init);
    };
    const { keeper, star, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(60_000);
    expect([held(server), stars()]).toEqual([["a", "phone"], ["a", "phone"]]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
    expect(puts(server)).toHaveLength(2); // the two copies
  });
});

withAndWithoutIds("createKeeper, an edit that was never sent", () => {
  it("is not asked about: a visitor's text stays on screen when somebody signs in elsewhere", async () => {
    const { server, device, store, stars, keeper } = await setup({ user: null });
    server.write("stars", doc(["account"]), { owner: ANN });
    device.broken.write = true;
    const before = server.requests.length;
    store.setState({ stars: ["typed"] });
    await pass(1_000);
    server.signIn(ANN);
    await pass(60_000);
    expect(stars()).toEqual(["typed"]);
    expect(keeper.get().problem).toBe("refused");
    expect(server.requests).toHaveLength(before);
  });

  it("nor is one the schema refuses", async () => {
    const { server, star, keeper } = await setup({ account: doc(["a"]) });
    star(5 as unknown as string);
    await pass(SAVE);
    const before = server.requests.length;
    await pass(60_000);
    expect(keeper.get().problem).toBe("refused");
    expect(server.requests).toHaveLength(before);
  });
});

describe("createKeeper, an edit taken back while the server cannot write", () => {
  async function takenBack() {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const down = { yes: true };
    let tried = 0;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method === "PUT") tried += 1;
      return init?.method === "PUT" && down.yes ? new Response("{}", { status: 503 }) : server.fetch(url, init);
    };
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await tab.keeper.open();
    tab.star("x");
    await pass(SAVE);
    expect(tab.keeper.get().problem).toBe("failed");
    tab.store.setState({ stars: ["a"] });
    await pass(SAVE);
    return { server, down, tried: () => tried, ...tab };
  }

  it("is no problem once a read has shown it, and is not shut out for ever", async () => {
    const { keeper, store, tried } = await takenBack();
    // Nobody knows yet whether it was stored.
    expect(keeper.get()).toMatchObject({ problem: "failed", saving: false });
    await pass(RETRY);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
    for (let i = 0; i < 1_000; i++) {
      store.setState({ tab: `${i}` }); // something that is no part of the document
      await pass(1_000);
      expect(keeper.get().problem).toBeNull();
    }
    expect(tried()).toBe(1 + 5);
    await pass(3_600_000);
    await keeper.refresh();
    expect(tried()).toBe(1 + 5);
  });

  it("is shut out by itself when the server can write again", async () => {
    const { server, down } = await takenBack();
    down.yes = false;
    await pass(RETRY);
    expect(puts(server)).toHaveLength(1);
    await pass(3_600_000);
    expect(puts(server)).toHaveLength(1);
    expect(held(server)).toEqual(["a"]);
  });

  it("does not hold up the next edit, nor the next one taken back", async () => {
    const { server, down, star, store, keeper, tried } = await takenBack();
    await pass(600_000);
    star("z");
    await pass(SAVE);
    const before = tried();
    store.setState({ stars: ["a"] });
    await pass(SAVE);
    expect(tried()).toBe(before + 1);
    down.yes = false;
    star("y");
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "y"]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("may be in the account until a read says no, and that is said", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let sent = 0;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method !== "PUT") return server.fetch(url, init);
      sent += 1;
      if (sent !== 2) await server.fetch(url, init);
      throw new TypeError(sent === 2 ? "never sent" : "answer lost");
    };
    const { keeper, star, store, stars } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(SAVE);
    store.setState({ stars: ["a"] });
    await pass(SAVE);
    expect(held(server)).toEqual(["a", "x"]);
    expect(keeper.get()).toMatchObject({ problem: "failed", saving: false });
    await pass(RETRY + SAVE);
    await pass(RETRY);
    expect([held(server), stars()]).toEqual([["a"], ["a"]]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it.each([
    ["a save that shuts one out", ["a"], ["a", "y"]],
    ["a save of an edit", ["a", "x", "z"], ["a", "x", "z", "y"]],
  ])("what is typed during %s is still saved by a page that closes", async (_, first, then) => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let sent = 0;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method !== "PUT" || ++sent > 2) return server.fetch(url, init);
      if (sent === 2) await wait(3_000);
      return new Response("{}", { status: 503 });
    };
    const { keeper, star, store } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(SAVE);
    store.setState({ stars: first });
    await pass(SAVE);
    expect(sent).toBe(2);
    store.setState({ stars: then });
    keeper.close();
    await pass(5_000);
    expect([sent, held(server)]).toEqual([3, then]);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });

  it("right after a good save, is shut out before the document is read again", async () => {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    let cut = false;
    const fetch: FetchLike = async (url, init) => {
      if (init?.method === "PUT" && cut) {
        cut = false;
        throw new TypeError("cut off");
      }
      return server.fetch(url, init);
    };
    const { keeper, star, store } = openTab({ server, device: fakeDevice(KEY) }, { fetch });
    await keeper.open();
    star("x");
    await pass(SAVE);
    cut = true;
    star("y");
    await pass(SAVE);
    const reads = server.requests.filter((r) => r.method === "GET").length;
    store.setState({ stars: ["a", "x"] });
    await pass(SAVE);
    expect(puts(server)).toHaveLength(2);
    expect(server.requests.filter((r) => r.method === "GET")).toHaveLength(reads);
  });
});

withAndWithoutIds("createKeeper, edits made while a save or a read runs", () => {
  /** The server, with reads that take `slow.ms` and saves that take three seconds to answer. */
  async function slowly(options: Partial<KeeperOptions<Doc, State>> = {}, answer = 0) {
    const server = fakeEnlace({ user: ANN });
    server.write("stars", doc(["a"]));
    const slow = { ms: 0 };
    const fetch: FetchLike = async (url, init) => {
      const reply = await server.fetch(url, init);
      await wait(init?.method === "PUT" ? answer : url.includes("/store") ? slow.ms : 0);
      return reply;
    };
    const tab = openTab({ server, device: fakeDevice(KEY) }, { fetch, ...options });
    void tab.keeper.open();
    await pass(100);
    return { server, slow, ...tab };
  }

  it("a save answered while a read finds the sign-in ended is not in doubt", async () => {
    const { server, slow, star, stars, store, keeper } = await slowly({}, 3_000);
    star("x");
    await pass(SAVE + 100); // stored, and answered three seconds later
    star("z"); // still to be saved when the sign-in ends, so it all stays on screen
    slow.ms = 2_000;
    server.signIn(null);
    void keeper.refresh();
    await pass(6_000);
    expect([keeper.get().problem, stars()]).toEqual(["signed-out", ["a", "x", "z"]]);
    store.setState({ stars: ["a", "z"] });
    await pass(1_000);
    slow.ms = 0;
    server.signIn(ANN);
    void keeper.refresh();
    await pass(60_000);
    expect([held(server), stars()]).toEqual([["a", "z"], ["a", "z"]]);
  });

  it("nor is its edit kept on screen as unsaved", async () => {
    const { server, slow, star, stars, keeper } = await slowly({}, 3_000);
    star("x");
    await pass(SAVE + 100);
    slow.ms = 2_000;
    server.signIn(null);
    void keeper.refresh();
    await pass(6_000);
    expect([keeper.get().where, keeper.get().problem, stars()]).toEqual(["device", null, []]);
    expect(held(server)).toEqual(["a", "x"]);
  });

  it.each([
    ["too large", { note: "x".repeat(600) }],
    ["refused", { note: 5 as unknown as string }],
  ])("an edit that is %s does not hold up the one that mends it", async (_, bad) => {
    const { server, slow, store, keeper } = await slowly({ maxBytes: 500 });
    store.setState(bad);
    await pass(1_000);
    slow.ms = 5_000;
    void keeper.refresh(); // its save waits for this
    await pass(1_500);
    store.setState({ stars: ["a", "y"], note: "short" });
    await pass(4_000);
    slow.ms = 0;
    await pass(30_000);
    expect(server.value("stars")).toEqual(doc(["a", "y"], "short"));
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
  });
});

describe("createKeeper, the ids its saves are sent with", () => {
  const sent = (server: FakeEnlace) =>
    puts(server).map(({ headers }) => [headers.get("X-Save-Id"), headers.get("X-Save-After")]);

  it("each is new, and names the last one", async () => {
    const { server, star } = await setup({ account: doc(["a"]) });
    for (const id of ["x", "y", "z"]) {
      star(id);
      await pass(SAVE);
    }
    const [one, two, three] = sent(server);
    expect(one![1]).toBe("0");
    expect([two![1], three![1]]).toEqual([one![0], two![0]]);
    expect(new Set([one![0], two![0], three![0]]).size).toBe(3);
    expect(one![0]).toBeTruthy();
  });

  it("none goes to a server that lists none", async () => {
    ids = false;
    const { server, star } = await setup({ account: doc(["a"]) }).finally(() => (ids = true));
    star("x");
    await pass(SAVE);
    star("y");
    await pass(SAVE);
    expect(sent(server)).toEqual([[null, null], [null, null]]);
  });
});

withAndWithoutIds("createKeeper, anything in any order", () => {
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
