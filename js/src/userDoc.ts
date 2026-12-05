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
 * Three rules keep a user's data safe from this client's own bugs and versions:
 * - A stored document the schema REJECTS (written by a newer page, or edited by
 *   hand) is shown as defaults but never written over: the document goes
 *   read-only, because the next save would otherwise replace the user's real data
 *   with defaults plus one change. Reloading (to the newer page) is the way out.
 * - Each `load()` starts a new generation (sign-out, sign-in as someone else):
 *   saves queued or in flight from an older generation are dropped, so one
 *   account's change can never land in, or be shown to, another. A change made
 *   while a `load()` is in flight belongs to the new generation: it stays on
 *   screen and is saved against the copy that load brings.
 * - Once the document is read-only, nothing more is written: not the change that
 *   found the unreadable copy, and not the ones queued behind it.
 * - A change function that throws is dropped with an error, never left pending
 *   (where every later render would throw again).
 *
 * FRONTEND NOTE: this is a tiny "external store" (a `subscribe` + `get` pair), the
 * shape React's `useSyncExternalStore` and zustand both consume.
 */
import {
  type CsrfSource,
  createStoreClient,
  type FetchLike,
  isPreconditionFailed,
  isStoreError,
  NO_ACCESS,
  type StoreClient,
} from "./client.js";

/**
 * What a schema must offer: zod (3 or 4) schemas fit as they are. `parse({})`
 * must give the empty document, so the schema owns the defaults too.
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
  /** Owns the document's shape and its defaults: `schema.parse({})` is the empty document. */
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

export type Change<T> = (doc: T) => T;

export interface UserDocState<T> {
  /** `false` until `load()` settled; a `null` value then means signed out (or no access). */
  loaded: boolean;
  /** The document as the user should see it: confirmed + pending changes. */
  value: T | null;
  /** Whether a save is queued or in flight. */
  saving: boolean;
  /** The last failure, cleared by the next successful save or load. */
  error: string | null;
  /** The stored document failed validation: shown as defaults, never saved over. */
  readOnly: boolean;
}

export interface UserDoc<T> {
  /** Fetch the document (again). Resolves to `null` for a signed-out visitor. */
  load(): Promise<T | null>;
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

  /** A change not yet confirmed, tagged with the generation it was made in. */
  interface Pending {
    fn: Change<T>;
    gen: number;
  }

  let confirmed: Confirmed<T> | null = null;
  let pending: Pending[] = [];
  let readOnly = false;
  let generation = 0;
  let queue: Promise<void> = Promise.resolve();
  /** The latest `load()`, settled or not: saves wait for it, so they start from its copy. */
  let loading: Promise<unknown> = Promise.resolve();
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

  function publish(patch: Partial<UserDocState<T>>) {
    let value: T | null = null;
    let error = patch.error;
    if (confirmed) {
      value = confirmed.value;
      for (const p of pending) {
        try {
          value = p.fn(value);
        } catch (e) {
          // Never leave a throwing change pending: it would throw on every render.
          pending = pending.filter((q) => q !== p);
          error = (e as Error).message;
        }
      }
    }
    state = { ...state, ...patch, ...(error !== undefined ? { error } : {}), value, readOnly };
    listeners.forEach((l) => l());
  }

  /**
   * Save one change against the server's copy, re-applying it after a 412.
   * Resolves `false` when the generation moved on meanwhile: the result then
   * belongs to nobody on screen and is not adopted.
   */
  async function save(change: Change<T>, gen: number): Promise<boolean> {
    if (gen !== generation || !confirmed) return false;
    let base = confirmed;
    for (let attempt = 0; ; attempt++) {
      // Checked before every write: a change queued behind the one that found an
      // unreadable copy must not write over it either.
      if (readOnly) throw new Error(readOnlyMessage);
      const next = change(base.value);
      try {
        const etag = await client.put(
          key,
          next,
          base.etag === null ? { ifNoneMatch: "*" } : { ifMatch: base.etag },
        );
        if (gen !== generation) return false;
        confirmed = { value: next, etag };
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

  async function loadOnce(): Promise<T | null> {
    const gen = ++generation;
    /** Settle this load: keep only changes made since it started, and publish. */
    const settle = (patch: Partial<UserDocState<T>>) => {
      pending = pending.filter((p) => p.gen === gen);
      publish({ loaded: true, saving: pending.length > 0, ...patch });
    };
    let stored: Awaited<ReturnType<StoreClient["get"]>>;
    try {
      stored = await client.get(key);
    } catch (e) {
      if (gen !== generation) return state.value; // a newer load() superseded this one
      if (!isStoreError(e) || ![401, 404].includes(e.status)) {
        settle({ error: (e as Error).message }); // never leave an older save showing
        throw e;
      }
      // 401: signed out. 404 no_access: a share that was revoked. Any other 404:
      // the app has no per-user store at all (a config error, said loudly).
      if (e.status === 404 && e.detail !== NO_ACCESS) {
        console.error(`${where}: no per-user store (${String(e.detail)}); set user_store = true`);
      }
      confirmed = null;
      readOnly = false;
      pending = [];
      settle({ error: e.detail === NO_ACCESS ? "This document is no longer shared with you." : null });
      return null;
    }
    if (gen !== generation) return state.value;
    if (stored === null) {
      readOnly = false;
      confirmed = { value: schema.parse({}), etag: null };
    } else {
      const value = parse(stored.value);
      readOnly = value === null;
      confirmed = { value: value ?? schema.parse({}), etag: stored.etag };
    }
    if (readOnly) pending = [];
    settle({ error: readOnly ? readOnlyMessage : null });
    return state.value;
  }

  return {
    load() {
      const run = loadOnce();
      loading = run.catch(() => undefined);
      return run;
    },

    change(change) {
      if (!confirmed) return Promise.resolve(); // signed out: nothing to change
      if (readOnly) {
        publish({ error: readOnlyMessage });
        return Promise.resolve();
      }
      const gen = generation;
      const entry: Pending = { fn: change, gen };
      pending = [...pending, entry];
      publish({ saving: true });
      if (!pending.includes(entry)) {
        // It threw; publish reported it. Nothing left to save unless others queued.
        publish({ saving: pending.length > 0 });
        return Promise.resolve();
      }
      // One save at a time, in order: each starts from the copy the previous one
      // confirmed, so two quick edits never race each other into a 412 loop.
      queue = queue
        .then(() => loading)
        .then(async () => {
          let error: string | null = null;
          try {
            if (!(await save(change, gen))) return; // superseded by a newer load()
          } catch (e) {
            // Drop the change that could not be saved: the screen returns to what
            // the server holds, and the error says why.
            error = (e as Error).message;
          }
          if (gen !== generation) return;
          pending = pending.filter((p) => p !== entry);
          publish({ saving: pending.length > 0, error });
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
