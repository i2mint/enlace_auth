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
 *   (`problem: "signed-out"`). The same person signing in again, in another tab, gets it
 *   saved. It is never written to the device, which may be shared, so it lasts as long as
 *   this page does.
 * - **A save whose answer never came** may have reached the server or not, or do so later.
 *   What was edited since starts from what is stored, so the next copy read has to say which
 *   (`doubts`). The server does, by the ids of the last saves it lists ({@link Saves}); and
 *   one that is not there, but could still come, is shut out by the next save, or by one
 *   made for that when there is nothing to save. With a server that lists none, the copies
 *   themselves are compared, until the request can no longer be on its way.
 * - **A document too large for the account** is not sent, and not tried again until it is
 *   edited (`problem: "too-large"`). It is measured as the server does.
 * - **A save that never ends** is given up after `timeoutMs`, and does not hold up another
 *   person who signed in meanwhile.
 *
 * - **Nobody answers at the first read**: the page works as for a visitor, on the device,
 *   says so (`problem: "unreachable"`) and asks again by itself.
 *
 * FRONTEND NOTE: create one for each document, at module level, and call `open()`. It
 * listens to the page (hidden, closed, restored, focused) until `close()`. It is never let
 * go of: a sign-out has to save and empty a closed one too.
 */
import {
  createStoreClient, csrfFromEndpoint, type FetchLike, isOwnerChanged, isPreconditionFailed, isStoreError,
  lastOf, type Saves, type StoreClient, StoreError, wasStored,
} from "./client.js";
import { rebaseJson, sameJson, storedSize } from "./json.js";
import { createPersonalDoc, deviceDocKey, type PersonalDoc, type PersonalDocOptions, type PersonalDocState } from "./personalDoc.js";
import { checkReadable } from "./userDoc.js";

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
   * not know (that one is never touched), but must give a list's items whole. It runs at
   * every change of the store: hand over the lists and objects of the state as they are,
   * since building new ones each time makes every change cost a full comparison.
   */
  read: (state: S) => T;
  /**
   * The state for a document: every key that `read` looks at, also when the document lacks
   * it, or the last person's value stays on screen.
   */
  write: (doc: T) => Partial<S>;
  /**
   * The edits that turned `from` into `to`, made on `held`. The default goes key by key
   * and item by item, items being told apart by their `id` when they have one
   * (`rebaseJson`); give one where that is not what an edit means (a counter, say).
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
  /** How long a read or a save may take. */
  timeoutMs?: number;
  /** The most the server keeps in one document (its `max_value_bytes`); 0: no limit. */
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
  /**
   * The sign-in ended under an edit that is not saved; it is still on screen, and only
   * there: open the sign-in page in another tab, since leaving this one loses the edit.
   */
  | "signed-out"
  /**
   * Nobody could say whether somebody is signed in. Edits are kept on this device, as a
   * visitor's, and it is asked again by itself.
   */
  | "unreachable"
  /** The account's document is from a newer version of the page: reload. */
  | "outdated"
  /** The copy on this device cannot be read: offer `startAgain`. */
  | "damaged";

export interface KeeperState {
  /** Where the document on screen is kept; `null`: not known yet. */
  where: PersonalDocState<unknown>["where"];
  /** The saved document is on screen. Until then only edits that add something survive. */
  ready: boolean;
  /** Edits are waiting for their save, or a save is on its way. */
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
  /**
   * Read the document, then keep every edit. After a `close()` it starts again, and puts
   * the document back into the store, whatever the app did with that part meanwhile. It
   * is the one it closed with until the first read: sign people out with `signOut()`.
   */
  open(): Promise<void>;
  /**
   * Stop listening to the store and the page. What is waiting is still saved, once: a save
   * that then fails is not tried again.
   */
  close(): void;
  get(): KeeperState;
  subscribe(listener: () => void): () => void;
  /** Read the document again, keeping what is not saved yet, and save that. */
  refresh(): Promise<void>;
  /**
   * Save now what is waiting. Resolves when that save has ended, well or not. While one is
   * on its way already it is that one: what was typed since is saved after it.
   */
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
  /**
   * Take a damaged copy off this device and start from an empty one. Returns what it held;
   * `null` when the problem is not `"damaged"`: a good copy is left alone.
   */
  startAgain(): string | null;
  /**
   * Sign out, once what is waiting is saved. With `force`, also when it cannot be: it is
   * then lost. `failed`: still signed in. It signs out the whole page, so every other
   * keeper made here is saved first, and shows nothing of the account after, closed or not.
   * Keep the page from being edited meanwhile: what is typed once the request has left
   * can no longer be saved.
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
  return async (url, init = {}) => {
    const stop = new AbortController();
    const bytes = typeof init.body === "string" ? new TextEncoder().encode(init.body).length : 0;
    const keepalive = init.method === "PUT" && sending + bytes < KEEPALIVE_BYTES;
    if (keepalive) sending += bytes;
    // Not called off once the answer starts: its body may still never end.
    setTimeout(() => stop.abort(), timeoutMs);
    try {
      return await within(timeoutMs, http(url, { ...init, signal: stop.signal, ...(keepalive ? { keepalive } : {}) }));
    } finally {
      if (keepalive) sending -= bytes;
    }
  };
}
/** What the saves under way hold, on the whole page: the browsers' limit is for all of them. */
let sending = 0;

/** `work`, or an error once it has taken `ms`. */
function within<R>(ms: number, work: Promise<R>): Promise<R> {
  return new Promise((done, fail) => {
    const timer = setTimeout(() => fail(new Error(`No answer within ${ms / 1000} s`)), ms);
    work.then(done, fail).finally(() => clearTimeout(timer));
  });
}

/** A keeper as another one on the page sees it, when somebody signs out. */
interface Peer {
  /** Save what can be. */
  settle(): Promise<void>;
  /** Whether signing out would lose something. */
  wouldLose(): boolean;
  /** Nobody is signed in any more. */
  left(): Promise<void>;
}
/**
 * Every keeper opened on this page, closed or not: a closed one still holds its document,
 * and may be opened again. (An app makes one for each document, not one for each visit.)
 */
const peers = new Set<Peer>();

/** How the server knows a write: its id, and the last one that was there when it was sent. */
interface Sent {
  saveId?: string;
  after?: string;
}

/** One save under way. */
interface Flight<T> {
  /** The edits it saves: from here… */
  from: T;
  /** The same, with what a save in doubt turned out to have stored (`start`). */
  counted: T;
  /** …to here. */
  to: T;
  /** The document it last made: the write that sends this very object is its write. */
  made: T | null;
  /** How its last write was sent, or was about to be; `null`: it never got that far. */
  sent: Sent | null;
  saved: boolean;
  /** The page asked again whose document this is meanwhile: what it reads may be older. */
  overtaken: boolean;
  /** Why its last write failed. */
  why: unknown;
  done: Promise<void>;
}

/** A save that failed without the server refusing it: it may have been stored all the same. */
interface Doubt<T> {
  from: T;
  to: T;
  made: T;
  sent: Sent;
  /** The document was read since, so what it says about this save is known. */
  settled: boolean;
  /** Until when the request may still arrive, after a read that did not show it. */
  until: number;
}
/** Whether a write is among `saves`; `undefined` when they do not say. */
function isAmong({ saveId, after }: Sent, saves: Saves | undefined): boolean | undefined {
  if (saveId === undefined || !saves) return undefined;
  if (saves.includes(saveId)) return true;
  return after !== undefined && saves.includes(after) ? false : undefined;
}
/** How many of them are remembered; the oldest is the likeliest to have been stored. */
const MOST_DOUBTS = 20;
/** How many ids of saves are remembered: as many as the server does. */
const MOST_SAVES = 32;
/** How often a save is tried that is only to shut out another; each wait is twice the last. */
const MOST_SHUTTING = 5;

export function createKeeper<T, S>(options: KeeperOptions<T, S>): Keeper<T> {
  const {
    app, key, schema, store, read, write, merge, carryOver,
    rebase = rebaseJson, saveDelayMs = 2_000, deviceDelayMs = 250, retryMs = 15_000,
    timeoutMs = 20_000, maxBytes = 1_000_000,
  } = options;
  const http = lasting(options.fetch ?? ((url, init) => globalThis.fetch(url, init)), timeoutMs);
  const csrf = options.csrf ?? csrfFromEndpoint({ fetch: http });
  const given = options.client ?? createStoreClient({ app, fetch: http, csrf });
  /** The client, whose reads and saves end. */
  const client: StoreClient = {
    ...given,
    app: given.app,
    read: <V>(k: string) => within(timeoutMs, given.read<V>(k)),
    put: (k, value, conditions) => within(timeoutMs, given.put(k, value, conditions)),
  };
  /** The last writes of the document as `doc` holds it. */
  let saves: Saves | undefined;
  /** When the last read was sent, which may be long after its refresh began. */
  let readAt = 0;

  let flight: Flight<T> | null = null;
  /** Why the last write that was not a save (a hand-over) failed. */
  let otherWhy: unknown = null;

  /** The client, refusing what the server would for its size, and telling saves apart. */
  const guarded: StoreClient = {
    ...client,
    app: client.app,
    async read<V>(k: string) {
      readAt = Date.now();
      const answer = await client.read<V>(k);
      saves = answer.saves;
      return answer;
    },
    async put(k, value, conditions) {
      const mine = flight !== null && flight.made === value ? flight : null;
      const { saveId, after } = conditions ?? {};
      const known = saves; // another person's, or a newer read, may be here by the time of the answer
      try {
        const size = storedSize(value);
        if (maxBytes > 0 && size > maxBytes) {
          throw new StoreError(`This is ${size} bytes, and the account holds at most ${maxBytes}`, 413);
        }
        if (mine) [mine.sent, mine.why] = [{ saveId, after }, null]; // why the last try failed says nothing of this one
        const etag = await client.put(k, value, conditions);
        if (known && saves === known && saveId !== undefined) saves = [...known, saveId].slice(-MOST_SAVES);
        if (mine) mine.saved = true;
        return etag;
      } catch (e) {
        if (isPreconditionFailed(e)) {
          if (saves === known) saves = e.current.saves;
          if (mine && wasStored(e, saveId)) mine.saved = true;
        }
        if (mine) mine.why = e;
        else otherWhy = e;
        throw e;
      }
    },
  };
  const doc: PersonalDoc<T> = createPersonalDoc({ ...options, client: guarded });

  // --- The two sides, and what is between them ---

  const live = () => read(store.getState());
  /** What a closed keeper goes by: the app may do as it likes with a part nobody keeps. */
  let last: T | null = null;
  const now = () => last ?? live();
  /** `d` as the store would give it back: without the fields `read` does not know. */
  const level = (d: T) => read({ ...store.getState(), ...write(d) });
  const empty = () => schema.parse({}) as T;

  /** What the store held of the document when they were last level; `null`: never yet. */
  let base: T | null = null;
  /** Whose document that is: `device`, or `account:` and the server's tag. */
  let at: string | null = null;
  /** Saves nobody knows the end of, oldest first. */
  let doubts: Doubt<T>[] = [];
  /** A save that is stored, while a read is under way that may not show it: what to go by then. */
  let ahead: { base: T; doubts: Doubt<T>[] } | null = null;
  /** The store as it was before anybody did anything; `null` once a document has arrived. */
  let untouched: T | null = now();
  /** The sign-in ended under unsaved edits: they stay on screen, waiting for the same person. */
  let held = false;
  /** Whatever is unsaved is to be dropped if the next read finds nobody signed in. */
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
  /** Until when no save is made only to shut out another, after `shutting` of them failed. */
  let rest = 0;
  let shutting = 0;
  /** When the oldest edit still waiting was made. */
  let since: number | null = null;

  const unsaved = () => base !== null && !sameJson(base, now());
  /** What was done before there was a document to put it in. */
  const early = () => base === null && untouched !== null && !sameJson(untouched, now());

  /** Put `next` in the store. `base` is set before, since the store tells `schedule`. */
  function show(next: T) {
    if (last !== null) last = level(next);
    else if (!sameJson(live(), level(next))) store.setState(write(next));
    if (!unsaved() && base !== null) base = now(); // the very same objects compare at once
  }

  /**
   * What the edits on screen are to be counted from, put on the copy `d` of the document:
   * `from`, with the edits of each save whose answer never came when it was stored. They
   * are not to be made a second time then, and one taken back since is to be taken back
   * there too. (When the server does not say, it was if `d` has them all. When another
   * device has undone a part of them by now, `d` has not, and what is left of them counts
   * as that device's.)
   */
  function start(d: T, from: T): T {
    let start = from;
    for (const { from: before, to, made, sent } of doubts) {
      if (isAmong(sent, saves) ?? (sameJson(d, made) || sameJson(rebase(d, before, to), d))) {
        start = rebase(start, before, to);
      }
    }
    return start;
  }

  /** `base` is the document `d` now, with all that `start` counted: what is known of a save is no doubt. */
  function levelled(d: T) {
    base = level(d);
    doubts = doubts.filter(({ sent }) => {
      const stored = isAmong(sent, saves);
      return stored === undefined || (!stored && mayCome(sent));
    });
  }

  /** Known not to be stored, it still can be: nothing was saved since it was sent. */
  const mayCome = (sent: Sent) =>
    isAmong(sent, saves) === false && sent.after === lastOf(saves!);
  /** The next save shuts out one that could still come, whatever it saves. */
  const ajar = () => at !== "device" && doubts.some(({ sent }) => mayCome(sent));
  const due = () => unsaved() || (ajar() && Date.now() >= rest);

  /** An edit that is not on screen may be stored, and no read has told yet. */
  const undone = () => doubts.some((doubt) => !doubt.settled && !sameJson(doubt.to, now()));

  /** Remember a save that may have been stored, though nobody said so. */
  function wonder({ counted: from, to, made, sent, why }: Flight<T>) {
    if (made === null || sent === null || (isStoreError(why) && why.status < 500)) return;
    if (sameJson(from, to)) return; // it changes nothing, whether it was stored or not
    rest = shutting = 0;
    doubts.push({ from, to, made, sent, settled: false, until: Date.now() + timeoutMs });
    if (doubts.length > MOST_DOUBTS) doubts.splice(1, 1);
  }

  // --- What the page sees ---

  function view(): KeeperState {
    const { where, readOnly, deviceCopy, platform, reached, error } = doc.get();
    const told = held
      ? { problem: "signed-out" as const, reason: null }
      : readOnly
        ? { problem: where === "account" ? ("outdated" as const) : ("damaged" as const), reason: null }
        : trouble ?? (where === "device" && !reached ? { problem: "unreachable" as const, reason: error } : null);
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
    flight = base = at = stuck = trouble = untouched = since = ahead = null; // a save under way is the last person's
    doubts = [];
    rest = shutting = 0;
    held = false;
    clearTimeout(timer);
    clearTimeout(retry);
    if (last !== null) store.setState(write((last = empty()))); // nobody looks, and still
  }

  /** Nothing on screen, until it is known whose document comes next. */
  function blank() {
    leave();
    show(empty());
    untouched = now();
  }

  function onDocument() {
    const { where, owner, value, readOnly } = doc.get();
    if (where === null || value === null) return publish(); // on its way
    const place = where === "device" ? where : `account:${owner ?? ""}`;
    if (at !== null && (place !== at || (held && !owner))) {
      if (at !== "device" && where === "device" && (unsaved() || early()) && !dropping) {
        held = true;
        if (flight) wonder(flight);
        flight = null; // whatever it answers, it is not saved
        clearTimeout(timer);
        clearTimeout(retry);
        return publish();
      }
      leave();
    }
    held = false;
    at = place; // before anything else: what is typed from here on is theirs
    if (readOnly) {
      // Defaults stand in for a document this page cannot read. They replace the last
      // person's, but not what was typed on this one.
      if (untouched === null && base === null) {
        show(value);
        untouched = now();
      }
      return publish();
    }
    if (flight !== null) return publish(); // the document shows it as saved: `land` says whether it was
    catchUp();
    // What was done before the first read is added to it: only that, not what the app starts with.
    const next = base !== null
      ? rebase(value, start(value, base), now())
      : early() ? merge(value, rebase(empty(), untouched!, now())) : value;
    untouched = null;
    levelled(value);
    show(next);
    schedule();
  }

  /** The read that `ahead` waited for is here: whether it shows the save is for `start` to say. */
  function catchUp() {
    if (ahead === null) return;
    ({ base, doubts } = ahead);
    ahead = null;
  }

  // --- Saving ---

  /** Save a while after the last edit; at once when the page is hidden, and may not come back. */
  function schedule() {
    clearTimeout(timer);
    if (!unsaved()) {
      since = null;
      if (trouble?.problem !== "failed") trouble = stuck = null; // what was refused is gone
    }
    if (due() && !(stuck && sameJson(stuck, now())) && !closed && !held && flight === null && !doc.get().readOnly) {
      since ??= Date.now();
      const delay = at === "device" ? deviceDelayMs : saveDelayMs;
      const left = Math.max(0, Math.min(delay, since + MOST_DELAYS * delay - Date.now()));
      // On the device it costs nothing, and while somebody may be signing in it cannot wait.
      const hurry = at === "device" && asking !== null;
      if (hurry || globalThis.document?.visibilityState === "hidden") void save();
      else timer = setTimeout(() => void save(), left);
    }
    publish();
  }

  function save(): Promise<void> {
    clearTimeout(timer);
    if (flight) return flight.done;
    const { value, readOnly } = doc.get();
    if (base === null || value === null || held || readOnly || !due()) return Promise.resolve();
    const [from, to] = [base, now()];
    since = null;
    if (!ajar() && sameJson(rebase(value, from, to), value)) {
      base = level(value); // it is there already: another tab did the same
      publish();
      return Promise.resolve();
    }
    const mine: Flight<T> = {
      from, counted: from, to, made: null, sent: null, saved: false, overtaken: false, why: null, done: Promise.resolve(),
    };
    flight = mine;
    const sent = doc.change((d) => (mine.made = rebase(d, (mine.counted = start(d, from)), to)));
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
    const { value, error, readOnly } = doc.get();
    const { counted, to, made, sent } = mine;
    if (saved && mine.overtaken && made !== null && sent !== null) {
      const known = { from: counted, to, made, sent, settled: false, until: Date.now() + timeoutMs };
      ahead = { base: mine.from, doubts: [...doubts, known] };
    }
    if (saved) doubts = [];
    else wonder(mine);
    // Saved is saved, though a read is under way and may find that nobody is signed in.
    if (saved) base = mine.to;
    if (saved && value === null) {
      trouble = stuck = null;
      return publish();
    }
    if (value === null) {
      if (isOwnerChanged(mine.why)) blank(); // nobody could say whose document this is now
      return failed("failed", messageOf(mine.why));
    }
    if (readOnly) return publish(); // a newer page's document is there now: this one stays as it is
    const more = !sameJson(mine.to, now()); // edited while it ran: that was not tried
    const older = ahead !== null; // read before it was stored, perhaps
    catchUp();
    const next = rebase(value, saved && !older ? mine.to : start(value, mine.from), now());
    levelled(value);
    if (saved) {
      trouble = stuck = null;
      if (!unreached()) clearTimeout(retry);
    }
    show(next);
    if (saved && closed) return void (publish(), save()); // what was edited while it ran
    if (older) askAgain(); // a server without ids has not told whether that read shows it
    if (saved) return schedule();
    if (sameJson(mine.from, mine.to)) return notShut(mine.why);
    if (isStoreError(mine.why) && mine.why.status === 413) failed("too-large", mine.why.message);
    else if (mine.why === null) failed("refused", error);
    else failed("failed", messageOf(mine.why));
    if (more && closed) return void save();
    if (more && trouble?.problem !== "failed") {
      stuck = null; // what was refused is not what is there now
      schedule();
    }
  }

  /**
   * A save that held no edit failed. Nothing is unsaved, but an edit taken back may be in
   * the account all the same, until a read says that it is not.
   */
  function notShut(why: unknown) {
    trouble = undone() ? { problem: "failed", reason: messageOf(why) } : null;
    stuck = null;
    shutting += 1;
    // A request that late no longer comes: after so many, an edit's save shuts it out or none.
    rest = shutting < MOST_SHUTTING ? Date.now() + retryMs * 2 ** (shutting - 1) : Infinity;
    clearTimeout(retry);
    if (closed) return void (publish(), save()); // what was edited while it ran
    askAgain();
    schedule();
  }

  function failed(problem: KeeperProblem, reason: string | null) {
    trouble = { problem, reason };
    stuck = now();
    clearTimeout(retry);
    if (problem === "failed" && !closed) retry = setTimeout(() => void refresh(), retryMs);
    else if (!closed) askAgain(); // the edit is not tried again, but a save in doubt is still asked about
    publish();
  }

  /** Read again once no save in doubt can still be on its way, and to shut out one that is. */
  function askAgain() {
    const open = doubts.map((doubt) => doubt.until).filter((until) => asked <= until);
    const times = open.length > 0 ? [Math.max(...open) + 1] : [];
    if (ajar() && Date.now() < rest && rest < Infinity) times.push(rest);
    if (times.length === 0 || held) return;
    retry = setTimeout(() => void refresh(), Math.max(0, Math.min(...times) - Date.now()));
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
    ahead = null; // a read asked from here on is not older than that save
    if (at === "device") await save(); // it is a visitor's, whoever is there next
    let reset = false;
    if (flight !== null) {
      // A refresh waits for the saves under way, and one of them may never end. That must
      // not keep the last person's document in front of another one.
      const who = await whoIsThere();
      reset = flight !== null && who !== undefined && `account:${who}` !== at;
      if (reset && who !== null) blank();
      else if (reset) flight!.overtaken = true;
    }
    try {
      await doc.load({ reset });
    } catch (e) {
      // No document came. The next read may be older than the save too, but only the ids can
      // tell: without them, what another device removes since would come back.
      if (flight !== null && !saves) flight.overtaken = false;
      return failed("failed", messageOf(e));
    }
    dropping = false;
    if (trouble?.problem === "failed") trouble = stuck = null;
    if (flight === null && !held) {
      // Sent before the save was answered, it may not show it.
      for (const doubt of doubts) doubt.settled ||= readAt >= doubt.until - timeoutMs;
      // This copy was read when the request could no longer arrive: it was the last to ask.
      // (One that a server with ids could still store waits for the save that shuts it out.)
      doubts = doubts.filter((doubt) => asked <= doubt.until || mayCome(doubt.sent));
    }
    clearTimeout(retry);
    if (closed) {
      // Nobody waits for it.
    } else if (unreached()) retry = setTimeout(() => void refresh(), retryMs);
    else askAgain();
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
  /** It is on the device only because nobody answered. */
  const unreached = () => doc.get().where === "device" && !doc.get().reached;
  const onHide = () => void save();
  /**
   * Looked at again: the person may have signed out, or in again, somewhere else. Not asked
   * twice in a few seconds: then at the end of them. (Looking at a visitor's page asks
   * nothing: it finds out who signed in when it is loaded again.)
   */
  let look: ReturnType<typeof setTimeout> | undefined;
  const onLook = () => {
    if (!signedIn() && !unreached()) return;
    const wait = held ? 0 : asked + REFRESH_GAP_MS - Date.now();
    clearTimeout(look);
    if (wait <= 0) void refresh();
    else look = setTimeout(() => void refresh(), wait);
  };
  const onVisibility = () => (globalThis.document.visibilityState === "hidden" ? onHide() : onLook());
  /** Brought back whole, perhaps for somebody else, after a sign-out: nothing waits for the last person. */
  const onRestore = (event: Event) => {
    if (!(event as PageTransitionEvent).persisted || !signedIn()) return;
    const again = () => ((dropping = true), refresh()); // until a read says who is here
    dropping = true;
    void (asking ?? Promise.resolve()).then(again);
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
        const value = checkReadable(schema, here ? merge(here.data as T, old) : old); // or nothing is written
        browser.setItem(place, JSON.stringify({ value }));
      }
      browser.setItem(mark, carryOver.key);
    } catch (e) {
      // Storage blocked or full, or an entry nobody can read: it is still there next time.
      console.warn(`${carryOver.key}: not carried over`, e);
    }
  }

  const stops: (() => void)[] = [];
  // For as long as the page lives: a closed keeper, too, must hear that somebody else is here.
  doc.subscribe(onDocument);

  /** This keeper, when somebody signs out of the page. */
  const peer: Peer = {
    async settle() {
      if (early()) await (asking ?? refresh()); // typed before the first read: not saved before it
      // The save on its way, what nobody knows the end of, then what was typed since.
      await save();
      if (held || doubts.some((doubt) => !doubt.settled)) await refresh();
      await save();
    },
    wouldLose: () => at !== "device" && (unsaved() || early() || undone()),
    async left() {
      // The account leaves the screen first, whatever comes next.
      if (at !== "device") blank();
      const read = doc.load({ reset: true }).then(publish, (e) => failed("failed", messageOf(e)));
      if (!closed) await read; // nobody looks at a closed one
    },
  };

  return {
    open() {
      if (opened && !closed) return refresh();
      opened = true;
      closed = false;
      if (last !== null) {
        const next = last;
        last = null;
        show(next);
      }
      bringOver();
      peers.add(peer);
      stops.push(store.subscribe(schedule));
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
      if (opened && !closed) last = live();
      closed = true;
      clearTimeout(timer);
      clearTimeout(retry);
      clearTimeout(look);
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
      if (base === null || closed || doc.get().readOnly) return null;
      const [before, mine] = [live(), visit];
      edit();
      const after = live();
      return () => {
        if (mine !== visit || base === null) return false;
        if (last !== null) last = level(rebase(last, after, before)); // closed since
        store.setState(write(rebase(live(), after, before)));
        if (closed) void save(); // nobody else will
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
    startAgain: () => (view().problem === "damaged" ? doc.discardDeviceCopy() : null),
    async signOut({ force = false } = {}) {
      const everyone = [...new Set([peer, ...peers])];
      const late = new Promise<void>((done) => setTimeout(done, LAST_SAVE_MS));
      await Promise.race([Promise.all(everyone.map((one) => one.settle())), late]);
      if (!force && everyone.some((one) => one.wouldLose())) return "unsaved";
      try {
        const res = await http("/auth/logout", {
          method: "POST",
          credentials: "include",
          headers: { "X-CSRF-Token": await within(timeoutMs, csrf({ refresh: true })) },
        });
        if (!res.ok) return "failed";
      } catch {
        // Its answer may be all that was lost.
        if ((await whoIsThere()) !== null) return "failed";
      }
      // Those opened meanwhile too: they may have read the account's document before it ended.
      await Promise.all([...new Set([...everyone, ...peers])].map((one) => one.left()));
      return "done";
    },
  };
}

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));
