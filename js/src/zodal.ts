/**
 * A zodal `DataProvider` over one key prefix of an enlace per-user store.
 *
 * Each item is one stored value at `<prefix><id>`, so a collection of notes in
 * the `notes` app with prefix `"note/"` lives at `/api/notes/store/note/<id>`.
 * Listing reads every value under the prefix in one request, then filters,
 * searches, sorts and pages in the browser with zodal's `applyQuery`: a per-user
 * collection is small enough for that, and the server caps one listing anyway
 * (`truncated` is reported on the console when it does).
 *
 * Writes are conditional, so two devices never silently overwrite each other:
 * `create` succeeds only while the id is free, `update` merges into the copy it
 * read and, when another device saved first (412), merges the same fields into
 * the newer copy and tries again. `getVersioned` / `updateIfVersion` /
 * `deleteIfVersion` expose the ETag as zodal's version, for callers that would
 * rather see a `WriteConflict` than have their change re-applied.
 *
 * A stored value the optional `schema` rejects is left out of listings and is
 * never written over: reading, updating, upserting or deleting it rejects.
 *
 * Writes also name the account whose store the page last listed (the server's
 * `X-Store-Owner`): when another account signed in meanwhile (in another tab,
 * say), a write from a form drawn for the old one is refused with
 * {@link OwnerChanged} (exported here) instead of landing in the new account's
 * store, and so is a `getOne` or `getVersioned` that finds the new account's
 * store. To recover, call `getList` again: it reads the new
 * account's store, and writes follow it. Before any read has answered, `create`
 * and `deleteIfVersion` are not guarded, and the other writes only from their
 * own first read on: list first. `ownerReady()` says which store that is, for a page that
 * keeps a record per account beside it.
 *
 * A listing the server cut short (more than its item cap under the prefix) is
 * reported on the console and through `onTruncated`; `total` then counts only
 * what came back.
 *
 * Import it from `enlace-store/zodal`; it needs `@zodal/store` installed.
 */
import {
  applyQuery,
  DEFAULT_CAPABILITIES,
  type DataProvider,
  type GetListParams,
  type GetListResult,
  type ProviderCapabilities,
  type Version,
  type Versioned,
  WriteConflict,
} from "@zodal/store";

import {
  type CsrfSource,
  createStoreClient,
  type FetchLike,
  isPreconditionFailed,
  OwnerChanged,
  type StoreClient,
} from "./client.js";
import type { DocSchema } from "./userDoc.js";

// The error a write gets after another account signed in: catch it from here.
export { isOwnerChanged, OwnerChanged } from "./client.js";

export interface UserStoreProviderOptions<T> {
  /** The app whose per-user store holds the collection (`/api/{app}/store`). */
  app: string;
  /** Every item's key starts with it, e.g. `"note/"`; `""` makes the whole store one collection. */
  prefix: string;
  /** The item field that carries its id (the key without the prefix). Default `"id"`. */
  idField?: string;
  /**
   * Validates each stored item; items it rejects are never shown or written over.
   * Loose or strict, never a plain `z.object`, which would drop a newer page's
   * fields at the next update (see `UserDocOptions.schema`).
   */
  schema?: DocSchema<T>;
  /** Fields `search` looks in. Default: every string field. */
  searchFields?: readonly string[];
  /** Work on the collection `owner` shared with you, rather than your own. */
  owner?: string;
  /** Share one client with other documents; built from the options below otherwise. */
  client?: StoreClient;
  /** Transport seam (ignored with `client`); the default is the global `fetch`. */
  fetch?: FetchLike;
  /** CSRF token source (ignored with `client`); the default reads `/auth/csrf`. */
  csrf?: CsrfSource;
  /** How many times `update` re-merges after another device saved first. Default 3. */
  maxRebases?: number;
  /** Called when the server returned only part of the collection (its item cap). */
  onTruncated?: (info: { app: string; prefix: string; returned: number }) => void;
}

/**
 * A random id: `crypto.randomUUID` where the page is a secure context, and the
 * same v4 shape from `crypto.getRandomValues` where it is not (plain http).
 */
export function newId(): string {
  const c = globalThis.crypto;
  if (typeof c.randomUUID === "function") return c.randomUUID();
  const b = c.getRandomValues(new Uint8Array(16));
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

type Item = Record<string, unknown>;

/** No item has this id (`getOne`, `update`, `delete`). */
export class ItemNotFound extends Error {
  constructor(readonly id: string) {
    super(`No item with id ${id}`);
    this.name = "ItemNotFound";
  }
}

/** The zodal provider, and whose store it works on. */
export interface UserStoreProvider<T> extends DataProvider<T> {
  /**
   * The store writes are for now, as the last read said: the server's opaque tag
   * (`X-Store-Owner`), never an address. `null` until a read has answered.
   *
   * It is what the PAGE last saw, not who is signed in: it stays the previous account's
   * after a sign-in elsewhere, or a sign-out, until `getList` answers. To open a record
   * kept per account, use {@link ownerReady}. Use this one to stop work begun for one
   * account: `owner() !== who` right before each write, since a `getList` made meanwhile
   * (a refresh on focus) moves the page, and its writes, to the new account's store.
   */
  owner(): string | null;
  /**
   * Ask the server whose store this is, now: the key for a record kept per account on
   * the device. One tag per account, app and store (one shared with you has its own); it
   * changes if the server's signing key does, so what the record guards must be safe to
   * do twice. `null` when the reply does not name the store (a proxy dropped the
   * header): keep no record then, since every account would share it.
   *
   * Rejects with {@link OwnerChanged} when another account signed in since the page's
   * last `getList` (call that, then ask again), and as any read does when nobody is
   * signed in or the share was revoked. As a first read, it guards the writes after it.
   */
  ownerReady(): Promise<string | null>;
}

/**
 * Where `ownerReady` looks under the prefix. It LISTS there (nothing, as a rule): a
 * listing answers, with the tag, whatever part of the store was shared.
 */
const PROBE_ID = "owner-probe";

// zodal's own constraint (createInMemoryProvider's), so interface types fit too.
export function createUserStoreProvider<T extends Record<string, any>>(
  options: UserStoreProviderOptions<T>,
): UserStoreProvider<T> {
  const { prefix, idField = "id", schema, searchFields, maxRebases = 3 } = options;
  const client =
    options.client ??
    createStoreClient({
      app: options.app,
      owner: options.owner,
      fetch: options.fetch,
      csrf: options.csrf,
    });
  const keyOf = (id: string) => {
    if (!id) throw new Error("An item id cannot be empty");
    return prefix + id;
  };

  /** The stored value as an item, with its id from the key; `null` when the schema rejects it. */
  function toItem(id: string, raw: unknown): T | null {
    const candidate =
      raw !== null && typeof raw === "object" && !Array.isArray(raw)
        ? { ...(raw as Item), [idField]: id }
        : raw;
    if (!schema) {
      return candidate === raw ? null : (candidate as T); // not an object: not an item
    }
    const parsed = schema.safeParse(candidate);
    if (parsed.success) return { ...parsed.data, [idField]: id };
    console.warn(`${client.app}/${prefix}${id}: a stored item failed validation`, parsed.error);
    return null;
  }

  function unreadable(id: string): Error {
    return new Error(`Item ${id} was saved in a shape this page cannot read; it is left as it is`);
  }

  /** Validate an item about to be written (a schema may reject a merge or a create). */
  function checked(id: string, item: Item): T {
    const withId = { ...item, [idField]: id };
    if (!schema) return withId as T;
    return { ...schema.parse(withId), [idField]: id };
  }

  /**
   * Whose store the page last read (the server's tag). The first read sets it, and
   * from then on only `getList` moves it, the view's reload; any other read compares
   * (a save flow reads the item, then writes it).
   */
  let owner: string | null = null;
  const adopt = (seen: string | null | undefined) => {
    if (seen != null) owner = seen;
  };
  /**
   * The store a write is for: the page's when the write was CALLED, or, when the page had
   * read nothing yet, the one the write's own first read finds. The write keeps it to its
   * end, since a listing may move the page to another account meanwhile.
   */
  type Target = { owner?: string };
  /** The stored value at `id`, read inside a write: another store than `target` is `OwnerChanged`, and the page's is not moved. */
  async function getForWrite(id: string, target: Target) {
    const { stored, owner: seen } = await client.read(keyOf(id));
    if (seen != null) {
      target.owner ??= seen;
      if (seen !== target.owner) throw new OwnerChanged(seen);
    }
    return stored;
  }

  /** A single-item read on the page's behalf: the same store, or `OwnerChanged`. */
  const expectSame = (seen: string | null | undefined) => {
    if (seen == null) return;
    if (owner === null) owner = seen;
    else if (seen !== owner) throw new OwnerChanged(seen);
  };
  /** The write condition naming the page's store, when known. */
  const guard = (): Target => (owner !== null ? { owner } : {});

  /**
   * What a write sends: its own store, which must still be the page's. (They differ when
   * the page's first listing, begun before the write, is answered as someone else's.)
   */
  const still = (target: Target): Target => {
    if (owner !== null && target.owner !== undefined && target.owner !== owner) {
      throw new OwnerChanged(owner);
    }
    return { ...guard(), ...target };
  };

  /** A read on the page's behalf (getOne, getVersioned): refused if the store changed. */
  async function readForPage(id: string): Promise<Versioned<T>> {
    const { stored, owner: seen } = await client.read(keyOf(id));
    expectSame(seen);
    return versioned(id, stored);
  }

  async function read(id: string, target: Target): Promise<Versioned<T>> {
    return versioned(id, await getForWrite(id, target));
  }

  function versioned(id: string, stored: { value: unknown; etag: string } | null): Versioned<T> {
    if (stored === null) throw new ItemNotFound(id);
    const item = toItem(id, stored.value);
    if (item === null) throw unreadable(id);
    return { item, version: stored.etag };
  }

  async function mergeOnce(id: string, data: Partial<T>, base: Versioned<T>, target: Target) {
    const next = checked(id, { ...base.item, ...data });
    const etag = await client.put(keyOf(id), next, {
      ifMatch: String(base.version),
      ...still(target),
    });
    return { item: next, version: etag };
  }

  async function update(id: string, data: Partial<T>, target = guard()): Promise<T> {
    let base = await read(id, target);
    for (let attempt = 0; ; attempt++) {
      try {
        return (await mergeOnce(id, data, base, target)).item;
      } catch (e) {
        if (!(isPreconditionFailed(e)) || attempt >= maxRebases) throw e;
        // Another device saved first: merge the same fields into its copy.
        if (e.current.etag === null) throw new ItemNotFound(id);
        const theirs = toItem(id, e.current.value);
        if (theirs === null) throw unreadable(id);
        base = { item: theirs, version: e.current.etag };
      }
    }
  }

  /**
   * Delete conditionally on the copy just read, so an item this page cannot read
   * (or one another device changed into such an item meanwhile) is never deleted.
   */
  async function remove(id: string, target = guard()): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      const stored = await getForWrite(id, target);
      if (stored === null) throw new ItemNotFound(id);
      if (toItem(id, stored.value) === null) throw unreadable(id);
      try {
        if (await client.remove(keyOf(id), { ifMatch: stored.etag, ...still(target) })) return;
        throw new ItemNotFound(id);
      } catch (e) {
        if (!isPreconditionFailed(e) || attempt >= maxRebases) throw e;
      }
    }
  }

  const capabilities: ProviderCapabilities = {
    ...DEFAULT_CAPABILITIES,
    canCreate: true,
    canUpdate: true,
    canDelete: true,
    canBulkUpdate: true,
    canBulkDelete: true,
    canUpsert: true,
    serverSort: false,
    serverFilter: false,
    serverSearch: false,
    serverPagination: false,
    versioned: true,
  };

  return {
    async getList(params: GetListParams = {}): Promise<GetListResult<T>> {
      const { items, truncated, owner: seen } = await client.list(prefix);
      adopt(seen);
      if (truncated) {
        const returned = Object.keys(items).length;
        console.warn(`${client.app}/${prefix}: the store returned only ${returned} items of the collection`);
        options.onTruncated?.({ app: client.app, prefix, returned });
      }
      const all: T[] = [];
      for (const [key, { value }] of Object.entries(items)) {
        if (!key.startsWith(prefix)) continue;
        const item = toItem(key.slice(prefix.length), value);
        if (item !== null) all.push(item);
      }
      return applyQuery(all, params, searchFields ? { searchFields } : {});
    },

    async getOne(id) {
      return (await readForPage(id)).item;
    },

    async create(data) {
      const given = (data as Item)[idField];
      const id = typeof given === "string" && given ? given : newId();
      const item = checked(id, data as Item);
      try {
        await client.put(keyOf(id), item, { ifNoneMatch: "*", ...guard() });
      } catch (e) {
        if (isPreconditionFailed(e)) throw new Error(`An item with id ${id} already exists`);
        throw e;
      }
      return item;
    },

    update: (id, data) => update(id, data),

    async updateMany(ids, data) {
      const target = guard();
      const done: T[] = [];
      for (const id of ids) {
        try {
          done.push(await update(id, data, target));
        } catch (e) {
          if (!(e instanceof ItemNotFound)) throw e; // missing ids are skipped
        }
      }
      return done;
    },

    delete: (id) => remove(id),

    async deleteMany(ids) {
      const target = guard();
      for (const id of ids) {
        try {
          await remove(id, target);
        } catch (e) {
          if (!(e instanceof ItemNotFound)) throw e; // missing ids are skipped
        }
      }
    },

    async upsert(data) {
      const id = (data as Item)[idField];
      if (typeof id !== "string" || !id) throw new Error(`upsert needs the item's ${idField}`);
      const item = checked(id, data);
      const target = guard();
      // Conditional on what was there, so an item this page cannot read is never replaced.
      for (let attempt = 0; ; attempt++) {
        const stored = await getForWrite(id, target);
        if (stored !== null && toItem(id, stored.value) === null) throw unreadable(id);
        try {
          await client.put(
            keyOf(id),
            item,
            {
              ...(stored === null ? { ifNoneMatch: "*" as const } : { ifMatch: stored.etag }),
              ...still(target),
            },
          );
          return item;
        } catch (e) {
          if (!isPreconditionFailed(e) || attempt >= maxRebases) throw e;
        }
      }
    },

    getVersioned: readForPage,

    async updateIfVersion(id: string, data: Partial<T>, expected: Version) {
      const target = guard();
      let base: Versioned<T>;
      try {
        base = await read(id, target);
      } catch (e) {
        if (e instanceof ItemNotFound) throw new WriteConflict(id, expected, undefined);
        throw e;
      }
      if (String(base.version) !== String(expected)) {
        throw new WriteConflict(id, expected, base.version);
      }
      try {
        return await mergeOnce(id, data, base, target);
      } catch (e) {
        if (isPreconditionFailed(e)) {
          throw new WriteConflict(id, expected, e.current.etag ?? undefined);
        }
        throw e;
      }
    },

    async deleteIfVersion(id: string, expected: Version) {
      try {
        if (!(await client.remove(keyOf(id), { ifMatch: String(expected), ...guard() }))) {
          throw new WriteConflict(id, expected, undefined);
        }
      } catch (e) {
        if (isPreconditionFailed(e)) {
          throw new WriteConflict(id, expected, e.current.etag ?? undefined);
        }
        throw e;
      }
    },

    getCapabilities: () => capabilities,

    owner: () => owner,

    async ownerReady() {
      const { owner: seen } = await client.list(keyOf(PROBE_ID));
      expectSame(seen);
      return seen ?? null;
    },
  };
}
