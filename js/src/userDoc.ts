/**
 * One per-user JSON document: load it, validate it, and apply changes
 * optimistically while saving them one at a time.
 *
 * Changes are FUNCTIONS (`doc => doc`), not values. That is what makes a lost
 * update impossible without a merge UI: when another device saved first, the
 * server answers 412 with its newer copy, and the same function is re-applied to
 * that copy and saved again. What the page shows is always the confirmed copy
 * with every still-pending change applied on top, so a slow save never makes the
 * screen jump back.
 *
 * The rules that keep a user's data safe from this client's own bugs and versions:
 * - A stored document the schema REJECTS (written by a newer page, or edited by
 *   hand) is shown as defaults but never written over: the document goes
 *   read-only, because the next save would otherwise replace the user's real data
 *   with defaults plus one change. Reloading (to the newer page) is the way out.
 *   Nothing more is written once it is read-only: not the change that found the
 *   unreadable copy, and not the ones queued behind it.
 * - `load()` refreshes: it takes its turn in the same queue as the saves (so it
 *   reads what every earlier save left), and keeps every unsaved change on top of
 *   the copy it reads (they are functions, so they re-apply). Nothing typed is
 *   lost to a refresh.
 * - One account's change never lands in, or is shown to, another. The server
 *   names whose store each reply comes from, and every write says which store it
 *   expects: when another account signed in meanwhile (in another tab, say), the
 *   write is refused (409) instead of landing in that account's store, the
 *   document is reloaded as the new account's, and the error says the unsaved
 *   changes were dropped. A refresh that finds a new account, and a 401 (signed
 *   out) on a refresh or a save, drop them the same way. `load({ reset: true })` does it at once, when
 *   the page itself knows the account changed: the old document leaves the
 *   screen before the new one is read.
 * - A change function that throws is dropped with an error, never left pending
 *   (where every later render would throw again). So is one whose result the
 *   schema rejects: saved, it would be unreadable at the next load, and lock the
 *   document.
 * - A lost change is said until the person acts again: `error` keeps it until a
 *   `change()` or a `load()` called after the loss, whatever the saves already
 *   queued behind it do.
 *
 * Changes made while there is no document (before the first `load()` settles,
 * during a reset, while signed out) are ignored: `get().loaded` is false or
 * `get().value` is null then, so a UI should not offer them.
 *
 * FRONTEND NOTE: this is a tiny "external store" (a `subscribe` + `get` pair), the
 * shape React's `useSyncExternalStore` and zustand both consume.
 */
import {
  type CsrfSource,
  createStoreClient,
  type FetchLike,
  isOwnerChanged,
  isPreconditionFailed,
  isStoreError,
  NO_ACCESS,
  type StoreClient,
} from "./client.js";

/**
 * What a schema must offer: zod (3 or 4) schemas fit as they are. `parse({})`
 * must give the empty document, so the schema owns the defaults too. It must not
 * drop the fields it does not know (see {@link UserDocOptions.schema}).
 */
export interface DocSchema<T> {
  parse(raw: unknown): T;
  safeParse(raw: unknown): { success: true; data: T } | { success: false; error: unknown };
}

export interface UserDocOptions<T> {
  /** The app whose per-user store holds the document (`/api/{app}/store`). */
  app: string;
  /** The document's key inside that store, e.g. `"prefs"`. */
  key: string;
  /**
   * Owns the document's shape and its defaults: `schema.parse({})` is the empty document.
   *
   * Use a LOOSE schema (`z.looseObject`, or `.passthrough()` in zod 3) or a strict
   * one (`z.strictObject`, `.strict()`), at every level, never a plain `z.object`:
   * that one silently drops the fields it does not know, so a page still open from
   * before an update would erase, at its next save, what the newer page added. A
   * loose schema keeps those fields; a strict one makes the document read-only.
   */
  schema: DocSchema<T>;
  /** Edit the document `owner` shared with you, rather than your own. */
  owner?: string;
  /** Share one client between several documents; built from the options below otherwise. */
  client?: StoreClient;
  /** Transport seam (ignored with `client`); the default is the global `fetch`. */
  fetch?: FetchLike;
  /** CSRF token source (ignored with `client`); the default reads `/auth/csrf`. */
  csrf?: CsrfSource;
  /** How many times one change is re-applied after a 412 before giving up. */
  maxRebases?: number;
  /** The error shown while the stored document is one this page cannot read. */
  readOnlyMessage?: string;
}

/**
 * The document after the change. It must return a new document and leave the one it is
 * given as it is (`(d) => ({ ...d, title })`): that one may be on screen, and may hold
 * changes still being saved. It runs when the change is made, and again whenever the
 * document under it is another one (after a conflict or a refresh), so a value that must
 * not move with time belongs in a variable of its own, not read from the page inside.
 */
export type Change<T> = (doc: T) => T;

export interface UserDocState<T> {
  /** `false` until a `load()` settled (and again during a reset); `null` value then: signed out or no access. */
  loaded: boolean;
  /** The document as the user should see it: confirmed + pending changes. */
  value: T | null;
  /** Whether a save is queued or in flight. */
  saving: boolean;
  /**
   * What went wrong last. A change that was lost is said until the next `change()`
   * or `load()`; a failed load, until the next save or load that works.
   */
  error: string | null;
  /** The stored document failed validation: shown as defaults, never saved over. */
  readOnly: boolean;
}

export interface LoadOptions {
  /**
   * The identity changed (sign-in as someone else): clear the document from view
   * now and drop every change made before, instead of keeping them on top.
   */
  reset?: boolean;
}

export interface UserDoc<T> {
  /**
   * Fetch the server's copy, keeping unsaved changes on top of it (see
   * {@link LoadOptions} for an identity change). Resolves to `null` when signed out.
   */
  load(options?: LoadOptions): Promise<T | null>;
  /** Apply `change` now and save it in the background. Resolves when saved (or dropped). */
  change(change: Change<T>): Promise<void>;
  get(): UserDocState<T>;
  subscribe(listener: () => void): () => void;
}

/** The copy on the server; `etag: null` means "no document yet". */
interface Confirmed<T> {
  value: T;
  etag: string | null;
}

export const DEFAULT_READ_ONLY_MESSAGE =
  "This was saved by a newer version of the page; reload to edit it.";

/**
 * `value`, or a throw when the schema would reject it once stored: saved, it
 * would be unreadable at the next load, in place of the person's real document.
 */
export function checkReadable<T>(schema: DocSchema<T>, value: T): T {
  readableText(schema, value);
  return value;
}

const textOf = (value: unknown) => JSON.stringify({ value });

/** What {@link checkReadable} checks: `value` as the text that would be stored. */
function readableText<T>(schema: DocSchema<T>, value: T): string {
  const text = textOf(value);
  const stored = JSON.parse(text) as { value?: unknown };
  if ("value" in stored && schema.safeParse(stored.value ?? {}).success) return text;
  throw new Error("This change was not saved: it gives a document the page cannot read.");
}

export function createUserDoc<T>(options: UserDocOptions<T>): UserDoc<T> {
  const { key, schema, maxRebases = 3, readOnlyMessage = DEFAULT_READ_ONLY_MESSAGE } = options;
  const client =
    options.client ??
    createStoreClient({
      app: options.app,
      owner: options.owner,
      fetch: options.fetch,
      csrf: options.csrf,
    });
  const where = `${client.app}/${key}`;

  /** A change not yet confirmed, tagged with the identity generation it was made in. */
  interface Pending {
    fn: Change<T>;
    gen: number;
    /**
     * What it gave (`to`, and its `text` as checked), and the document it was applied to
     * (`from`). Running it and checking its result cost a pass over the whole document,
     * so a redraw does that again only when what is under the change is another document.
     */
    done?: { from: T; to: T; text: string };
  }

  let confirmed: Confirmed<T> | null = null;
  let pending: Pending[] = [];
  let readOnly = false;
  /** Bumped only when the identity changes (`reset`, a 401): older changes are dropped. */
  let generation = 0;
  /** Bumped by every `load()`: a load answered after a newer one began is ignored. */
  let loadTicket = 0;
  /** Saves and refreshes, one at a time and in order. */
  let queue: Promise<void> = Promise.resolve();
  /** Whose store the confirmed copy came from (the server's tag); `null`: not known. */
  let owner: string | null = null;
  let state: UserDocState<T> = {
    loaded: false,
    value: null,
    saving: false,
    error: null,
    readOnly: false,
  };
  const listeners = new Set<() => void>();

  /** Validate a stored document; `null` when the schema rejects it. */
  function parse(raw: unknown): T | null {
    const parsed = schema.safeParse(raw ?? {});
    if (parsed.success) return parsed.data;
    console.warn(`${where}: the stored document failed validation`, parsed.error);
    return null;
  }

  /** `p` applied to `doc`; throws when it does, or when the result could not be read back. */
  function apply(p: Pending, doc: T): T {
    if (p.done?.from !== doc) {
      const to = p.fn(doc);
      p.done = { from: doc, to, text: readableText(schema, to) };
    }
    return p.done.to;
  }

  /**
   * Whether `p`'s result was modified in place since it was checked: by a page (a sort
   * for display, say), or by a later change that edited what it was given and then
   * failed. That is nobody's change, so what every waiting change gave is forgotten,
   * and they run again from the copy the server confirmed.
   */
  function spoiled(p: Pending | undefined): boolean {
    if (!p?.done || p.done.to === p.done.from || textOf(p.done.to) === p.done.text) return false;
    for (const q of pending) q.done = undefined;
    return true;
  }

  // What `error` says: up to three sentences, each with its own lifetime.
  /**
   * What the last identity change dropped, said in every state published until
   * the user changes something again: a refresh must not erase it unread.
   */
  let notice: string | null = null;
  /** Why the last lost change was lost, until a `change()` or `load()` called after it. */
  let lost: string | null = null;
  /** What the last load found wrong, until a save or a load works. */
  let trouble: string | null = null;

  function publish(loaded = state.loaded): void {
    let value: T | null = null;
    if (confirmed) {
      value = confirmed.value;
      let last: Pending | undefined;
      for (const p of pending) {
        try {
          value = apply(p, value);
          last = p;
        } catch (e) {
          // Never leave a throwing change pending: it would throw on every render.
          pending = pending.filter((q) => q !== p);
          lost = (e as Error).message;
          if (spoiled(last)) return publish(loaded); // it edited the one before, then failed
        }
      }
    }
    const error = [...new Set([notice, lost, trouble])].filter(Boolean).join(" ") || null;
    state = { loaded, value, saving: pending.length > 0, error, readOnly };
    listeners.forEach((l) => l());
  }

  /** The identity changed: forget the document and every change made under the old one. */
  function forget(why: string) {
    const dropped = pending.length;
    generation += 1;
    confirmed = null;
    owner = null;
    readOnly = false;
    pending = [];
    if (dropped) {
      const what = dropped === 1 ? "one unsaved change was" : `${dropped} unsaved changes were`;
      notice = `${why}: ${what} not saved.`;
    }
  }

  /**
   * Save one change against the server's copy, re-applying it after a 412.
   * Resolves `false` when the identity changed meanwhile: the result then
   * belongs to nobody on screen and is not adopted.
   */
  async function save(change: Pending): Promise<boolean> {
    const { gen } = change;
    if (gen !== generation || !confirmed) return false;
    let base = confirmed;
    for (let attempt = 0; ; attempt++) {
      // Checked before every write: a change queued behind the one that found an
      // unreadable copy must not write over it either.
      if (readOnly) throw new Error(readOnlyMessage);
      spoiled(change); // what is sent is what the function gives
      const next = apply(change, base.value);
      try {
        const etag = await client.put(key, next, {
          ...(base.etag === null ? { ifNoneMatch: "*" as const } : { ifMatch: base.etag }),
          ...(owner !== null ? { owner } : {}),
        });
        if (gen !== generation) return false;
        // Modified in place while on the wire: the server holds what was sent.
        const { from, text } = change.done!;
        const kept = next === from || textOf(next) === text;
        const sent = kept ? next : parse((JSON.parse(text) as { value?: unknown }).value);
        confirmed = { value: sent ?? next, etag };
        return true;
      } catch (e) {
        if (!isPreconditionFailed(e) || attempt >= maxRebases) throw e;
        if (gen !== generation) return false;
        // Someone (another tab, the phone) saved first: adopt their copy and
        // re-apply this change to it, rather than overwrite what they did.
        const theirs = e.current.etag === null ? schema.parse({}) : parse(e.current.value);
        if (theirs === null) {
          // Their copy is from a newer page this one cannot read: never overwrite it.
          confirmed = { value: schema.parse({}), etag: e.current.etag };
          readOnly = true;
          pending = []; // every queued change is now unsaveable: drop them all from view
          throw new Error(readOnlyMessage);
        }
        base = { value: theirs, etag: e.current.etag };
        confirmed = base;
      }
    }
  }

  let warnedNoOwner = false;

  /** Read the server's copy, keeping the current identity's unsaved changes on top. */
  async function loadOnce(reset: boolean): Promise<T | null> {
    const ticket = ++loadTicket;
    if (reset) {
      forget("The account changed");
      publish(false);
    }
    /** Settle this load: keep the current identity's changes on top, and publish. */
    const settle = (problem: string | null) => {
      pending = pending.filter((p) => p.gen === generation);
      trouble = problem;
      publish(true);
    };
    let read: Awaited<ReturnType<StoreClient["read"]>>;
    try {
      read = await client.read(key);
    } catch (e) {
      if (ticket !== loadTicket) return state.value; // a newer load() superseded this one
      if (!isStoreError(e) || ![401, 404].includes(e.status)) {
        settle((e as Error).message);
        throw e;
      }
      // 401: signed out. 404 no_access: a share that was revoked. Any other 404:
      // the app has no per-user store at all (a config error, said loudly).
      if (e.status === 404 && e.detail !== NO_ACCESS) {
        console.error(`${where}: no per-user store (${String(e.detail)}); set user_store = true`);
      }
      forget(e.status === 401 ? "Signed out" : "No longer shared with you");
      settle(e.detail === NO_ACCESS ? "This document is no longer shared with you." : null);
      return null;
    }
    if (ticket !== loadTicket) return state.value;
    if (owner !== null && read.owner !== null && read.owner !== owner) {
      // Someone else signed in since the last read: their copy, none of our changes.
      forget("Signed in as someone else");
    }
    if (read.owner !== null) owner = read.owner;
    else if (!warnedNoOwner) {
      // Keep the last tag we had: dropping it would silently turn the guard off.
      warnedNoOwner = true;
      console.warn(`${where}: the store did not say whose it is (X-Store-Owner); an account change is caught only by the tag of an earlier reply`);
    }
    const stored = read.stored;
    if (stored === null) {
      readOnly = false;
      confirmed = { value: schema.parse({}), etag: null };
    } else {
      const value = parse(stored.value);
      readOnly = value === null;
      confirmed = { value: value ?? schema.parse({}), etag: stored.etag };
    }
    if (readOnly) pending = [];
    settle(readOnly ? readOnlyMessage : null);
    return state.value;
  }

  return {
    load({ reset = false } = {}) {
      lost = null; // said until now; a save that fails from here on is said after this load
      // A reset does not wait for the old identity's saves: their results are
      // dropped anyway. A refresh takes its turn after the saves already queued.
      if (reset) {
        // The old identity's queue may hold a request that never returns: later
        // saves must not wait behind it (its items skip themselves anyway).
        queue = Promise.resolve();
        return loadOnce(true);
      }
      const run = queue.then(() => loadOnce(false));
      queue = run.then(
        () => undefined,
        () => undefined,
      );
      return run;
    },

    change(change) {
      // The user acts on what is on screen now: what was lost before was seen. (Not
      // while a load is settling: nothing has been shown yet.)
      const said = notice ?? lost;
      if (state.loaded) notice = lost = null;
      if (!confirmed) {
        // Signed out, or not loaded yet: ignored, but what was said is seen now.
        if (state.loaded && said !== null) publish();
        return Promise.resolve();
      }
      if (readOnly) {
        trouble = readOnlyMessage;
        publish();
        return Promise.resolve();
      }
      const gen = generation;
      const entry: Pending = { fn: change, gen };
      spoiled(pending.at(-1)); // so this one starts from what will be saved
      pending = [...pending, entry];
      publish();
      if (!pending.includes(entry)) return Promise.resolve(); // it threw; publish reported it
      // One save at a time, in order: each starts from the copy the previous one
      // confirmed (or a load brought), so quick edits never race into a 412 loop.
      queue = queue
        .then(async () => {
          if (!pending.includes(entry)) return; // dropped meanwhile (identity change, read-only)
          try {
            if (!(await save(entry))) return; // the identity changed meanwhile
            trouble = null; // a save that works, not one that fails
          } catch (e) {
            if (gen !== generation) return;
            const signedOut = isStoreError(e) && e.status === 401;
            if (signedOut || isOwnerChanged(e)) {
              // Signed out, or another account signed in (another tab): nothing of
              // ours is written into its store, or stays on its screen. Say what was
              // dropped, and load what there is now here, in the queue, so no
              // refresh can race it or erase that.
              forget(signedOut ? "Signed out" : "Signed in as someone else");
              publish(false);
              await loadOnce(false).catch(() => undefined);
              return;
            }
            // Drop the change that could not be saved: the screen returns to what
            // the server holds, and the error says why.
            lost = (e as Error).message;
          }
          if (gen !== generation) return;
          pending = pending.filter((p) => p !== entry);
          publish();
        })
        // Nothing may reject the chain: one rejection would skip every later save.
        .catch((e) => console.error(`${where}: save queue`, e));
      return queue;
    },

    get: () => state,

    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}
