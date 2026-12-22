/**
 * Keeps an app's own state store and one personal document the same.
 *
 * `createPersonalDoc` decides where the document lives (on the device for a visitor, in
 * the account once signed in) and saves it. An app whose state already lives in a store
 * (zustand, or anything with `getState`, `setState` and `subscribe`) goes on reading and
 * writing that store; `createKeeper` is the only thing between the two.
 *
 * **How it works.** The store is ahead of the document by the edits not saved yet. `base`
 * is the part of the store the document was last level with, so "what was edited here" is
 * always the difference between `base` and the store:
 *
 * - store to document: a while after the last edit, that difference is saved, as a change
 *   that can be made on a newer copy too (`rebase`);
 * - document to store: what is saved, with the difference on top. It leaves no difference
 *   of its own, so nothing is saved back: the two cannot chase each other.
 *
 * Edits therefore wait in the store, whatever happens: while a save runs, and after one
 * that failed. They are dropped only when somebody else's document comes on screen, since
 * they are not theirs, or when the person says so.
 *
 * - **Until the document has been read** (`ready`), the store is empty because nothing was
 *   read, not because the person emptied it. What is done then is not replayed: it goes
 *   through `merge`, where the saved document wins, so it can add and never take away.
 * - **A sign-in that ends under an edit** leaves the edit on screen and says so once
 *   (`problem: "signed-out"`). The same person signing in again gets it saved. It is never
 *   written to the device, which may be shared.
 * - **A document too large for the account** is not sent, and not tried again until it is
 *   edited (`problem: "too-large"`). It is measured as the server does.
 * - **A save that never ends** is given up after `timeoutMs`, and does not hold up another
 *   person who signed in meanwhile.
 *
 * FRONTEND NOTE: create it once per page, at module level, and call `open()` once. It
 * listens to the page (hidden, closed, restored, focused) until `close()`.
 */
import { createStoreClient, csrfFromEndpoint, type FetchLike, isOwnerChanged, isStoreError, type StoreClient, StoreError } from "./client.js";
import { rebaseJson, sameJson, storedSize } from "./json.js";
import { createPersonalDoc, deviceDocKey, type PersonalDoc, type PersonalDocOptions, type PersonalDocState } from "./personalDoc.js";

/** What the keeper needs of a state store; a zustand store is one as it is. */
export interface KeptStore<S> {
  getState(): S;
  /** Shallow: the keys given are replaced, the others stay. */
  setState(partial: Partial<S>): void;
  subscribe(listener: () => void): () => void;
}

export interface KeeperOptions<T, S> extends PersonalDocOptions<T> {
  store: KeptStore<S>;
  /**
   * The part of the state that is kept, as a document. It may leave out a field it does
   * not know (that one is never touched), but must give a list's items whole.
   */
  read: (state: S) => T;
  /**
   * The state for a document: every key that `read` looks at, also when the document lacks
   * it, or the last person's value stays on screen.
   */
  write: (doc: T) => Partial<S>;
  /**
   * The edits that turned `from` into `to`, made on `held`. The default goes key by key
   * and item by item (`rebaseJson`); give one where that is not what an edit means (a
   * counter, a list whose order matters).
   */
  rebase?: (held: T, from: T, to: T) => T;
  /** An entry of the browser's storage that an earlier version of the app kept. */
  carryOver?: {
    /** Its key. The entry is read once and left as it is. */
    key: string;
    /** The document it holds, from its text; `null` for nothing worth keeping. */
    read: (text: string) => T | null;
  };
  /** How long after the last edit it is saved to the account. */
  saveDelayMs?: number;
  /** The same on the device, where a save costs no request. */
  deviceDelayMs?: number;
  /** How long after a failed save or load it is tried again. */
  retryMs?: number;
  /** How long a request may take. */
  timeoutMs?: number;
  /** The most the server keeps in one document (its `max_value_bytes`). */
  maxBytes?: number;
}

/** What is wrong, one thing at a time; `null` when all is saved or on its way. */
export type KeeperProblem =
  /** Something could not be read or saved. It is tried again by itself. */
  | "failed"
  /** The document is more than the account holds. Tried again after the next edit. */
  | "too-large"
  /** The document or the device refused the edit. Tried again after the next edit. */
  | "refused"
  /** The sign-in ended under an edit that is not saved; it is still on screen. */
  | "signed-out"
  /** The account's document is from a newer version of the page: reload. */
  | "outdated"
  /** The copy on this device cannot be read: offer `startAgain`. */
  | "damaged";

export interface KeeperState {
  /** Where the document on screen is kept; `null`: not known yet. */
  where: PersonalDocState<unknown>["where"];
  /** The saved document is on screen. Until then only edits that add something survive. */
  ready: boolean;
  /** Edits are waiting for their save, or it is on its way. */
  saving: boolean;
  problem: KeeperProblem | null;
  /** The words that came with `problem`, when there were any (English; for a detail line). */
  reason: string | null;
  /** This device holds a document that the account does not have: offer to add it. */
  offer: boolean;
  /** A platform with a store answers, so signing in is possible. `null`: not known yet. */
  canSignIn: boolean | null;
  /**
   * Another number once another person's document is on screen: an Undo that is offered,
   * and text typed in a form, must go with the last person.
   */
  visit: number;
}

/** `unsaved`: something is not saved and signing out would lose it, so nothing was done. */
export type SignedOut = "done" | "unsaved" | "failed";

export interface Keeper<T> {
  /** Read the document for the first time, then keep every edit. Call it once. */
  open(): Promise<void>;
  /** Stop listening to the store and the page. What is waiting is saved first. */
  close(): void;
  get(): KeeperState;
  subscribe(listener: () => void): () => void;
  /** Read the document again, keeping what is not saved yet, and save that. */
  refresh(): Promise<void>;
  /** Save now what is waiting. Resolves when that save has ended, well or not. */
  save(): Promise<void>;
  /**
   * Make an edit that takes something away (a reset, "delete all") and get its undo. The
   * undo puts back what this edit itself removed, and leaves alone what came since, here
   * or on another device. It returns whether it did: not once another person is here.
   * `null` when the document has not been read yet: the edit is then not made.
   */
  undoable(edit: () => void): (() => boolean) | null;
  /** The document this device holds and the account does not (`offer`). */
  deviceCopy(): T | undefined;
  /** Add it to the account. */
  addDeviceCopy(): Promise<"added" | "too-large" | "failed">;
  /** Leave it on the device, and do not ask this account again. */
  dismissDeviceCopy(): void;
  /** Take a damaged copy off this device and start from an empty one. Returns what it held. */
  startAgain(): string | null;
  /**
   * Sign out, once what is waiting is saved. With `force`, also when it cannot be: it is
   * then lost. `failed`: still signed in.
   */
  signOut(options?: { force?: boolean }): Promise<SignedOut>;
}

/** What browsers let a closed page still send, all its requests together, with some room. */
const KEEPALIVE_BYTES = 60_000;
/** The longest an edit waits while more keep coming, in delays. */
const MOST_DELAYS = 5;
/** How long a sign-out waits for the last save. */
const LAST_SAVE_MS = 5_000;
/** A page that was just refreshed is not refreshed again for being looked at. */
const REFRESH_GAP_MS = 5_000;

/** The storage key that says an old entry was carried over: `enlace-store/carried/{app}/{key}`. */
const carriedKey = (app: string, key: string) => `enlace-store/carried/${encodeURIComponent(app)}/${key}`;

/**
 * `http`, giving up on a request after `timeoutMs`, and with saves that go on when the page
 * closes under them. (Browsers refuse a `keepalive` request once those under way hold more
 * than 64 KB together, so a larger save goes without.)
 */
function lasting(http: FetchLike, timeoutMs: number): FetchLike {
  let sending = 0;
  return async (url, init = {}) => {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(new Error(`No answer within ${timeoutMs / 1000} s`)), timeoutMs);
    const bytes = typeof init.body === "string" ? new TextEncoder().encode(init.body).length : 0;
    const keepalive = init.method === "PUT" && sending + bytes < KEEPALIVE_BYTES;
    if (keepalive) sending += bytes;
    try {
      const never = new Promise<never>((_, fail) => stop.signal.addEventListener("abort", () => fail(stop.signal.reason)));
      return await Promise.race([http(url, { ...init, signal: stop.signal, ...(keepalive ? { keepalive } : {}) }), never]);
    } finally {
      clearTimeout(timer);
      if (keepalive) sending -= bytes;
    }
  };
}

/** One save under way. */
interface Flight<T> {
  /** The edits it saves: from here… */
  from: T;
  /** …to here. */
  to: T;
  /** The document it last made: the write that sends this very object is its write. */
  made: T | null;
  saved: boolean;
  /** Why its last write failed. */
  why: unknown;
  done: Promise<void>;
}

export function createKeeper<T, S>(options: KeeperOptions<T, S>): Keeper<T> {
  const {
    app, key, schema, store, read, write, merge, carryOver,
    rebase = rebaseJson, saveDelayMs = 2_000, deviceDelayMs = 250, retryMs = 15_000,
    timeoutMs = 20_000, maxBytes = 1_000_000,
  } = options;
  const http = lasting(options.fetch ?? ((url, init) => globalThis.fetch(url, init)), timeoutMs);
  const csrf = options.csrf ?? csrfFromEndpoint({ fetch: http });
  const client = options.client ?? createStoreClient({ app, fetch: http, csrf });

  let flight: Flight<T> | null = null;
  /** Why the last write that was not a save (a hand-over) failed. */
  let otherWhy: unknown = null;

  /** The client, refusing what the server would for its size, and telling saves apart. */
  const guarded: StoreClient = {
    ...client,
    app: client.app,
    async put(k, value, conditions) {
      const mine = flight !== null && flight.made === value ? flight : null;
      try {
        const size = storedSize(value);
        if (size > maxBytes) {
          throw new StoreError(`This is ${size} bytes, and the account holds at most ${maxBytes}`, 413);
        }
        const etag = await client.put(k, value, conditions);
        if (mine) mine.saved = true;
        return etag;
      } catch (e) {
        if (mine) mine.why = e;
        else otherWhy = e;
        throw e;
      }
    },
  };
  const doc: PersonalDoc<T> = createPersonalDoc({ ...options, client: guarded });

  // --- The two sides, and what is between them ---

  const now = () => read(store.getState());
  /** `d` as the store would give it back: without the fields `read` does not know. */
  const level = (d: T) => read({ ...store.getState(), ...write(d) });
  const empty = () => schema.parse({}) as T;

  /** What the store held of the document when they were last level; `null`: never yet. */
  let base: T | null = null;
  /** Whose document that is: `device`, or `account:` and the server's tag. */
  let at: string | null = null;
  /** The store as it was before anybody did anything; `null` once a document has arrived. */
  let untouched: T | null = now();
  /** The sign-in ended under unsaved edits: they stay on screen, waiting for the same person. */
  let held = false;
  /** Whatever is unsaved is to be dropped at the next sign-out found. */
  let dropping = false;
  let visit = 0;
  let trouble: { problem: KeeperProblem; reason: string | null } | null = null;
  /** The edits that were refused: not tried again as they are. */
  let stuck: T | null = null;
  let opened = false;
  let closed = false;
  let adding = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let retry: ReturnType<typeof setTimeout> | undefined;
  /** When the oldest edit still waiting was made. */
  let since: number | null = null;

  const unsaved = () => base !== null && !sameJson(base, now());

  /** Put `next` in the store. `base` is set before, since the store tells `schedule`. */
  function show(next: T) {
    if (!sameJson(now(), level(next))) store.setState(write(next));
  }

  // --- What the page sees ---

  function view(): KeeperState {
    const { where, readOnly, deviceCopy, platform } = doc.get();
    const told = held
      ? { problem: "signed-out" as const, reason: null }
      : readOnly
        ? { problem: where === "account" ? ("outdated" as const) : ("damaged" as const), reason: null }
        : trouble;
    return {
      where: held ? "account" : where,
      ready: base !== null && !readOnly,
      saving: !held && !readOnly && (flight !== null || (unsaved() && !(stuck && sameJson(stuck, now())))),
      problem: told?.problem ?? null,
      reason: told?.reason ?? null,
      offer: !held && (adding || deviceCopy !== undefined),
      canSignIn: platform,
      visit,
    };
  }
  let state = view();
  const listeners = new Set<() => void>();
  function publish() {
    const next = view();
    if (sameJson(next, state)) return;
    state = next;
    listeners.forEach((tell) => tell());
  }

  // --- The document changed ---

  /** Another document takes the place of the one on screen: nothing of the last one stays. */
  function leave() {
    visit += 1;
    flight = base = at = stuck = trouble = untouched = since = null; // a save under way is the last person's
    held = false;
    clearTimeout(timer);
    clearTimeout(retry);
  }

  function onDocument() {
    const { where, owner, value, readOnly } = doc.get();
    if (where === null || value === null) return publish(); // on its way
    const place = where === "device" ? where : `account:${owner ?? ""}`;
    if (at !== null && (place !== at || (held && !owner))) {
      if (at !== "device" && where === "device" && unsaved() && !dropping) {
        held = true;
        flight = null; // whatever it answers, it is not saved
        clearTimeout(timer);
        clearTimeout(retry);
        return publish();
      }
      leave();
    }
    held = false;
    if (readOnly) {
      // Defaults stand in for a document this page cannot read. They replace the last
      // person's, but not what was typed on this one.
      if (untouched === null && base === null) {
        show(value);
        untouched = now();
      }
      return publish();
    }
    at = place;
    if (flight !== null) return publish(); // the document shows it as saved: `land` says whether it was
    if (base === null) {
      const early = untouched !== null && !sameJson(untouched, now()) ? now() : null;
      untouched = null;
      const next = early === null ? value : merge(value, early);
      base = level(value);
      show(next);
    } else {
      const next = rebase(value, base, now());
      base = level(value);
      show(next);
    }
    schedule();
  }

  // --- Saving ---

  /** Save a while after the last edit; at once when the page is hidden, and may not come back. */
  function schedule() {
    clearTimeout(timer);
    if (closed || held || flight !== null || !unsaved() || doc.get().readOnly) {
      if (!unsaved()) since = null;
    } else if (!(stuck && sameJson(stuck, now()))) {
      since ??= Date.now();
      const delay = at === "device" ? deviceDelayMs : saveDelayMs;
      const left = Math.max(0, Math.min(delay, since + MOST_DELAYS * delay - Date.now()));
      if (globalThis.document?.visibilityState === "hidden") void save();
      else timer = setTimeout(() => void save(), left);
    }
    publish();
  }

  function save(): Promise<void> {
    clearTimeout(timer);
    if (flight) return flight.done;
    const { value, readOnly } = doc.get();
    if (base === null || value === null || held || readOnly || !unsaved()) return Promise.resolve();
    const [from, to] = [base, now()];
    since = null;
    if (sameJson(rebase(value, from, to), value)) {
      base = level(value); // it is there already: another tab did the same
      publish();
      return Promise.resolve();
    }
    const mine: Flight<T> = { from, to, made: null, saved: false, why: null, done: Promise.resolve() };
    flight = mine;
    const sent = doc.change((d) => (mine.made = rebase(d, from, to)));
    // A device has it by now, or refused: no need to wait to say which.
    if (at === "device") land(mine, doc.get().error === null);
    else mine.done = sent.then(() => land(mine, mine.saved));
    publish();
    return mine.done;
  }

  /** `mine` ended: the document is what is stored now, and what is not in it is still an edit. */
  function land(mine: Flight<T>, saved: boolean) {
    if (flight !== mine) return; // somebody else is here now, or it was given up
    flight = null;
    const { value, error } = doc.get();
    if (value === null) {
      // Nobody could say whose document this is now.
      if (isOwnerChanged(mine.why)) {
        leave();
        show(empty());
      }
      return failed("failed", messageOf(mine.why));
    }
    const next = rebase(value, saved ? mine.to : mine.from, now());
    base = level(value);
    if (saved) {
      trouble = stuck = null;
      clearTimeout(retry);
    }
    show(next);
    if (saved) return schedule();
    if (isStoreError(mine.why) && mine.why.status === 413) failed("too-large", mine.why.message);
    else if (mine.why === null) failed("refused", error);
    else failed("failed", messageOf(mine.why));
  }

  function failed(problem: KeeperProblem, reason: string | null) {
    trouble = { problem, reason };
    stuck = now();
    clearTimeout(retry);
    if (problem === "failed" && !closed) retry = setTimeout(() => void refresh(), retryMs);
    publish();
  }

  // --- Reading again ---

  let asking: Promise<void> | null = null;
  let asked = 0;

  /** Whose store it is now, beside the queue: the server's tag, `null` for nobody, `undefined` for no answer. */
  async function whoIsThere(): Promise<string | null | undefined> {
    try {
      return (await client.read(key)).owner ?? undefined;
    } catch (e) {
      return isStoreError(e) && e.status === 401 ? null : undefined;
    }
  }

  async function ask(): Promise<void> {
    asked = Date.now();
    if (at === "device") await save(); // it is a visitor's, whoever is there next
    let reset = false;
    if (flight !== null) {
      // A refresh waits for the saves under way, and one of them may never end. That must
      // not keep the last person's document in front of another one.
      const who = await whoIsThere();
      reset = flight !== null && who !== undefined && `account:${who}` !== at;
      if (reset && who !== null) {
        leave();
        show(empty());
      }
    }
    try {
      await doc.load({ reset });
    } catch (e) {
      return failed("failed", messageOf(e));
    }
    if (trouble?.problem === "failed") trouble = stuck = null;
    clearTimeout(retry);
    publish();
    if (doc.get().where === "account") csrf().catch(() => undefined); // so that a last save is one request
    if (!(stuck && sameJson(stuck, now()))) await save();
  }

  function refresh(): Promise<void> {
    asking ??= ask().finally(() => (asking = null));
    return asking;
  }

  // --- The page itself ---

  const signedIn = () => held || doc.get().where === "account";
  const onHide = () => void save();
  /** Looked at again: the person may have signed out, or in, somewhere else. */
  const onLook = () => {
    if (held || (signedIn() && Date.now() - asked > REFRESH_GAP_MS)) void refresh();
  };
  const onVisibility = () => (globalThis.document.visibilityState === "hidden" ? onHide() : onLook());
  /** Brought back whole, perhaps for somebody else, after a sign-out: nothing waits for the last person. */
  const onRestore = (event: Event) => {
    if (!(event as PageTransitionEvent).persisted || !signedIn()) return;
    dropping = true;
    void (asking ?? Promise.resolve()).then(refresh).finally(() => (dropping = false));
  };
  const onOnline = () => void refresh();
  const heard = [["pagehide", onHide], ["pageshow", onRestore], ["focus", onLook], ["online", onOnline]] as const;

  /** Bring over, once, what an earlier version of the app kept under another key. */
  function bringOver() {
    if (!carryOver) return;
    try {
      const browser = options.storage ?? globalThis.localStorage;
      const [mark, place] = [carriedKey(app, key), deviceDocKey(app, key)];
      if (browser.getItem(mark) !== null) return;
      const text = browser.getItem(carryOver.key);
      const old = text === null ? null : carryOver.read(text);
      if (old !== null) {
        const raw = browser.getItem(place);
        const here = raw === null ? null : schema.safeParse((JSON.parse(raw) as { value?: unknown }).value);
        if (here && !here.success) return; // unreadable: never written over
        browser.setItem(place, JSON.stringify({ value: here ? merge(here.data as T, old) : old }));
      }
      browser.setItem(mark, carryOver.key);
    } catch (e) {
      // Storage blocked or full, or an entry nobody can read: it is still there next time.
      console.warn(`${carryOver.key}: not carried over`, e);
    }
  }

  const stops: (() => void)[] = [];

  return {
    open() {
      if (opened) return refresh();
      opened = true;
      bringOver();
      stops.push(store.subscribe(schedule), doc.subscribe(onDocument));
      for (const [type, listener] of heard) {
        globalThis.addEventListener?.(type, listener);
        stops.push(() => globalThis.removeEventListener?.(type, listener));
      }
      globalThis.document?.addEventListener("visibilitychange", onVisibility);
      stops.push(() => globalThis.document?.removeEventListener("visibilitychange", onVisibility));
      return refresh();
    },
    close() {
      void save();
      closed = true;
      clearTimeout(timer);
      clearTimeout(retry);
      stops.splice(0).forEach((stop) => stop());
    },
    get: () => state,
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    refresh,
    save,
    undoable(edit) {
      if (base === null || doc.get().readOnly) return null;
      const [before, mine] = [now(), visit];
      edit();
      const after = now();
      return () => {
        if (mine !== visit || base === null) return false;
        show(rebase(now(), after, before));
        return true;
      };
    },
    deviceCopy: () => (held ? undefined : doc.get().deviceCopy),
    async addDeviceCopy() {
      adding = true;
      otherWhy = null;
      const added = await doc.adoptDeviceCopy();
      adding = false;
      publish();
      if (added) return "added";
      return isStoreError(otherWhy) && otherWhy.status === 413 ? "too-large" : "failed";
    },
    dismissDeviceCopy: () => doc.dismissDeviceCopy(),
    startAgain: () => doc.discardDeviceCopy(),
    async signOut({ force = false } = {}) {
      const late = new Promise<void>((done) => setTimeout(done, LAST_SAVE_MS));
      await Promise.race([save().then(save), late]); // the one on its way, then what was typed since
      if (!force && at !== "device" && unsaved()) return "unsaved";
      try {
        const res = await http("/auth/logout", {
          method: "POST",
          credentials: "include",
          headers: { "X-CSRF-Token": await csrf({ refresh: true }) },
        });
        if (!res.ok) return "failed";
      } catch {
        return "failed";
      }
      // Signed out from here on, whatever comes next: the account leaves the screen first.
      if (at !== "device") {
        leave();
        show(empty());
      }
      await doc.load({ reset: true }).catch((e) => failed("failed", messageOf(e)));
      publish();
      return "done";
    },
  };
}

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));
