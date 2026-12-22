/**
 * The contract test: the client against a real enlace gateway, not the fake.
 * Skipped unless ENLACE_STORE_LIVE_URL is set; `scripts/live_server.py` serves
 * one (see its docstring). Node's fetch keeps no cookies, so a small jar does.
 */
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  createKeeper,
  createPersonalDoc,
  createStoreClient,
  createUserDoc,
  type FetchLike,
  newSaveId,
  PreconditionFailed,
  storedSize,
} from "../src/index";
import { createUserStoreProvider } from "../src/zodal";

// The library itself uses no Node API, so Node's types stay out of the tsconfig.
declare const process: { env: Record<string, string | undefined> };

const BASE = process.env.ENLACE_STORE_LIVE_URL;
const EMAIL = process.env.ENLACE_STORE_LIVE_EMAIL ?? "live@example.com";
const PASSWORD = process.env.ENLACE_STORE_LIVE_PASSWORD ?? "live-test-password-long-enough";

function browserLikeFetch(): FetchLike {
  const jar = new Map<string, string>();
  return async (input, init = {}) => {
    const headers = new Headers(init.headers);
    if (jar.size) headers.set("Cookie", [...jar].map(([k, v]) => `${k}=${v}`).join("; "));
    const res = await fetch(new URL(input, BASE), { ...init, headers, redirect: "manual" });
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const at = pair!.indexOf("=");
      jar.set(pair!.slice(0, at).trim(), pair!.slice(at + 1).trim());
    }
    return res;
  };
}

async function signedIn(http: FetchLike = browserLikeFetch(), email = EMAIL): Promise<FetchLike> {
  const { csrf } = (await (await http("/auth/csrf")).json()) as { csrf: string };
  const res = await http("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify({ email, password: PASSWORD }),
  });
  if (!res.ok) throw new Error(`sign-in failed: ${res.status}`);
  return http;
}

const run = `run-${Date.now()}`;

describe.skipIf(!BASE)("against a live enlace gateway", () => {
  it("the client speaks the server's routes", async () => {
    const client = createStoreClient({ app: "notes", fetch: await signedIn() });
    const key = `${run}/a b`;
    expect(await client.get(key)).toBeNull();
    const etag = await client.put(key, { n: 1 }, { ifNoneMatch: "*" });
    expect(await client.get(key)).toEqual({ value: { n: 1 }, etag });
    await expect(client.put(key, { n: 2 }, { ifNoneMatch: "*" })).rejects.toBeInstanceOf(PreconditionFailed);
    const second = await client.put(key, { n: 2 }, { ifMatch: etag });
    const stale = await client.put(key, { n: 3 }, { ifMatch: etag }).catch((e) => e);
    expect(stale).toBeInstanceOf(PreconditionFailed);
    expect(stale.current).toEqual({ value: { n: 2 }, etag: second, saves: ["0"] });
    expect(Object.keys((await client.list(`${run}/`)).items)).toEqual([key]);
    expect(await client.remove(key, { ifMatch: second })).toBe(true);
    expect(await client.remove(key)).toBe(false);
  });

  it("a visitor gets 401", async () => {
    const client = createStoreClient({ app: "notes", fetch: browserLikeFetch() });
    await expect(client.get("x")).rejects.toMatchObject({ status: 401 });
  });

  it("createUserDoc re-applies a change after another device saved", async () => {
    const http = await signedIn();
    const Schema = z.object({ tags: z.array(z.string()).default([]) });
    const key = `${run}/prefs`;
    const doc = createUserDoc({ app: "notes", key, schema: Schema, fetch: http });
    await doc.load();
    await doc.change((d) => ({ tags: [...d.tags, "laptop"] }));
    const other = createStoreClient({ app: "notes", fetch: http });
    const now = (await other.get<{ tags: string[] }>(key))!;
    await other.put(key, { tags: [...now.value.tags, "phone"] }, { ifMatch: now.etag });
    await doc.change((d) => ({ tags: [...d.tags, "laptop-2"] }));
    expect((await other.get(key))?.value).toEqual({ tags: ["laptop", "phone", "laptop-2"] });
  });

  it("a change made after another account signed in (same browser) is refused", async () => {
    const http = await signedIn();
    const Schema = z.object({ n: z.number().default(0) });
    const key = `${run}/owned`;
    const doc = createUserDoc({ app: "notes", key, schema: Schema, fetch: http });
    await doc.load();
    await doc.change((d) => ({ n: d.n + 1 }));
    await signedIn(http, "other@example.com"); // another tab signs in: same cookie jar
    await doc.change((d) => ({ n: d.n + 1 }));
    await new Promise((r) => setTimeout(r, 200)); // the reload as the other account
    const other = createStoreClient({ app: "notes", fetch: http });
    expect(await other.get(key)).toBeNull(); // nothing landed in the other account's store
    expect(doc.get().error).toMatch(/someone else/);
    expect(doc.get().value).toEqual({ n: 0 }); // the other account's (empty) document
  });

  it("createPersonalDoc: the device for a visitor, then the account, then the device again", async () => {
    const http = browserLikeFetch();
    const entries = new Map<string, string>();
    const storage = {
      getItem: (k: string) => entries.get(k) ?? null,
      setItem: (k: string, v: string) => void entries.set(k, v),
      removeItem: (k: string) => void entries.delete(k),
    };
    const schema = z.object({ tags: z.array(z.string()).default([]) });
    const merge = (a: { tags: string[] }, b: { tags: string[] }) => ({
      tags: [...new Set([...a.tags, ...b.tags])],
    });
    const doc = createPersonalDoc({ app: "notes", key: `${run}/personal`, schema, merge, storage, fetch: http });
    await doc.load();
    await doc.change((d) => ({ tags: [...d.tags, "visitor"] }));
    expect(doc.get()).toMatchObject({ where: "device", value: { tags: ["visitor"] }, error: null });

    await signedIn(http);
    await doc.load({ reset: true });
    expect(doc.get()).toMatchObject({ where: "account", deviceCopy: { tags: ["visitor"] } });
    expect(await doc.adoptDeviceCopy()).toBe(true);
    expect(entries.size).toBe(0);

    const { csrf } = (await (await http("/auth/csrf")).json()) as { csrf: string };
    await http("/auth/logout", { method: "POST", headers: { "X-CSRF-Token": csrf } });
    await doc.change((d) => ({ tags: [...d.tags, "too late"] })); // the page has not noticed yet
    expect(doc.get()).toMatchObject({ where: "device", value: { tags: [] } });
    expect(doc.get().error).toMatch(/not saved/);
    expect(entries.size).toBe(0);
  });

  it("the zodal provider creates, lists and updates over a prefix", async () => {
    const notes = createUserStoreProvider<{ id: string; title: string }>({
      app: "notes",
      prefix: `${run}/note/`,
      fetch: await signedIn(),
    });
    await notes.create({ id: "a", title: "first" });
    await notes.create({ id: "b", title: "second" });
    await notes.update("a", { title: "first, edited" });
    const list = await notes.getList({ sort: [{ id: "id", desc: false }] });
    expect(list.data).toEqual([
      { id: "a", title: "first, edited" },
      { id: "b", title: "second" },
    ]);
  });

  it("a write is known by its id, stored once, and refused once another came after it", async () => {
    const client = createStoreClient({ app: "notes", fetch: await signedIn() });
    const key = `${run}/ids`;
    const [one, two, late] = [newSaveId(), newSaveId(), newSaveId()];
    // "0", or another start when something was deleted from this store before.
    const [start, ...more] = (await client.read(key)).saves!;
    expect(more).toEqual([]);
    const etag = await client.put(key, ["a"], { ifNoneMatch: "*", saveId: one, after: start });
    expect((await client.read(key)).saves).toEqual([start, one]);
    // The same request again: it is there, so it worked.
    expect(await client.put(key, ["a"], { ifNoneMatch: "*", saveId: one, after: start })).toBe(etag);
    await client.put(key, ["b"], { saveId: two, after: one });
    expect(await client.put(key, ["a"])).toBe(etag); // back as it was, by a client without ids
    const refused = await client.put(key, ["late"], { ifMatch: etag, saveId: late, after: one }).catch((e) => e);
    expect(refused).toBeInstanceOf(PreconditionFailed);
    expect(refused.current).toMatchObject({ value: ["a"], etag });
    expect(refused.current.saves.slice(0, 3)).toEqual([start, one, two]);
    expect(refused.current.saves).toHaveLength(4);
  });

  it("the keeper takes back an edit whose answer was lost, and leaves nothing that can still come", async () => {
    const Note = z.object({ text: z.string().default("") });
    let state = { text: "" };
    let tell = () => {};
    const setState = (next: Partial<typeof state>) => ((state = { ...state, ...next }), tell());
    const http = await signedIn();
    let lost = 0;
    const late: (() => Promise<Response>)[] = [];
    const key = `${run}/doubt`;
    const keeper = createKeeper({
      app: "notes", key, schema: Note,
      fetch: async (u, i) => {
        if (i?.method !== "PUT" || lost >= 2) return http(u, i);
        if (lost++ === 0) await http(u, i); // stored, its answer lost
        else late.push(() => http(u, { ...i, signal: null })); // cut off, to come later
        throw new TypeError("lost");
      },
      store: { getState: () => state, setState, subscribe: (l) => ((tell = l), () => {}) },
      merge: (a) => a, read: (s) => s, write: (d) => d,
      storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    });
    const client = createStoreClient({ app: "notes", fetch: http });
    await keeper.open();
    setState({ text: "one" });
    await keeper.save();
    expect((await client.get(key))?.value).toEqual({ text: "one" });
    setState({ text: "" });
    await keeper.refresh();
    expect(late).toHaveLength(1);
    await keeper.refresh();
    expect((await client.get(key))?.value).toEqual({ text: "" });
    expect((await late[0]!()).status).toBe(412);
    expect(keeper.get()).toMatchObject({ problem: null, saving: false });
    keeper.close();
  });

  it("the keeper saves up to the very size the server counts, and signs out", async () => {
    const Note = z.object({ text: z.string().default("") });
    let state = { text: "" };
    const listeners = new Set<() => void>();
    const store = {
      getState: () => state,
      setState: (partial: Partial<typeof state>) => {
        state = { ...state, ...partial };
        listeners.forEach((l) => l());
      },
      subscribe: (l: () => void) => (listeners.add(l), () => listeners.delete(l)),
    };
    const http = await signedIn();
    const entries = new Map<string, string>();
    const key = `${run}/kept`;
    const keeper = createKeeper({
      app: "notes", key, schema: Note, fetch: http, store,
      merge: (a) => a, read: (s) => s, write: (d) => d,
      maxBytes: Infinity, // so that the server is the one to refuse
      storage: {
        getItem: (k) => entries.get(k) ?? null,
        setItem: (k, v) => void entries.set(k, v),
        removeItem: (k) => void entries.delete(k),
      },
    });
    await keeper.open();
    const fill = 1_000_000 - storedSize({ text: "é: \u{1F600}\n" });
    store.setState({ text: `é: \u{1F600}\n${"x".repeat(fill)}` });
    await keeper.save();
    expect(keeper.get()).toMatchObject({ where: "account", problem: null, saving: false });
    const kept = await createStoreClient({ app: "notes", fetch: http }).get<{ text: string }>(key);
    expect(kept?.value).toEqual(state);
    store.setState({ text: `${state.text}x` });
    await keeper.save();
    expect(keeper.get()).toMatchObject({ problem: "too-large" });
    expect(await keeper.signOut()).toBe("unsaved");
    expect(await keeper.signOut({ force: true })).toBe("done");
    expect(keeper.get()).toMatchObject({ where: "device", canSignIn: true, visit: 1 });
    expect(state).toEqual({ text: "" });
    keeper.close();
  });
});
