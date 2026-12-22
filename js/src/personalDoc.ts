/**
 * One JSON document for everyone: kept on the device for a visitor, in the
 * account for a signed-in person. For a public app where accounts are optional.
 *
 * The account half IS `createUserDoc` (every change made while signed in goes
 * through it). This module adds the device half, the choice between the two, and
 * the hand-over at sign-in. A page is written once, against one `load` /
 * `change` / `subscribe` / `get`.
 *
 * - Who answers decides where the document lives, at each `load()`. Signed out
 *   (401), or no platform there (local development, offline): the device. A
 *   platform that is failing (5xx) does not say who is there, so nothing is
 *   chosen: `load()` rejects and `where` stays what it was. A document already
 *   open from an account stays open when a refresh fails.
 * - The device copy follows the server document's rules: validated by the
 *   schema, never written over when the schema rejects it (`readOnly`), and a
 *   failed save leaves the screen on what is really stored, with an `error`. Each
 *   change starts from what the storage holds at that moment, so two tabs do not
 *   undo each other, and the `storage` event shows another tab's change.
 * - **The hand-over is explicit.** The device may be shared, so its copy is not
 *   assumed to belong to whoever signs in: it is offered (`get().deviceCopy`) and
 *   enters an account only through `adoptDeviceCopy()`. It leaves the device only
 *   once the server has confirmed the save that contains it.
 * - Nothing of the account's document is ever written to the device. Declining
 *   (`dismissDeviceCopy()`) marks the device copy with the server's opaque tag
 *   of the account that declined, so that account is not asked again and another
 *   one still is. A later change to the device copy makes it a new copy, unmarked.
 *
 * On the device the document is one entry of `localStorage`, at
 * {@link deviceDocKey}, holding `{"value": <document>, "dismissedBy"?: [<tag>]}`.
 *
 * FRONTEND NOTE: the document listens for `storage` events for as long as the
 * page lives, so create it once per page (at module level), not in a component.
 */
import {
  createStoreClient,
  isPreconditionFailed,
  isStoreError,
  NO_ACCESS,
  type StoreClient,
  StoreError,
  wasStored,
} from "./client.js";
import { sameJson } from "./json.js";
import {
  type Change,
  checkReadable,
  createUserDoc,
  DEFAULT_READ_ONLY_MESSAGE,
  type UserDoc,
  type UserDocOptions,
  type UserDocState,
} from "./userDoc.js";

/** What the device half needs of a storage: `localStorage` and `sessionStorage` fit. */
export type DeviceStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export interface PersonalDocOptions<T> extends Omit<UserDocOptions<T>, "owner"> {
  /**
   * The account's document with the device's put into it. Like a change, it must
   * not modify its arguments, and it may run several times (after a conflict, and
   * to see whether the device holds anything new), so merging the same copy twice
   * must give the same result: a union by id, not a sum. Start from
   * `{ ...device, ...account }`, so that fields this page does not know are kept.
   */
  merge: (account: T, device: T) => T;
  /** Where a visitor's document is kept; the default is `localStorage`. */
  storage?: DeviceStorage;
}

export interface PersonalDocState<T> extends UserDocState<T> {
  /** Where the document on screen is kept; `null`: not known yet, so changes are ignored. */
  where: "device" | "account" | null;
  /**
   * The server's opaque tag of the store the account's document is in (never an
   * address); `null` on the device, or when the server does not say.
   */
  owner: string | null;
  /**
   * Whether a platform with a store for this app answers behind the page, so that signing
   * in is possible. `null`: not known (nothing answered yet).
   */
  platform: boolean | null;
  /**
   * Whether the last read got an answer. When not, `where: "device"` is only what was
   * assumed for want of one: somebody may be signed in. Load again.
   */
  reached: boolean;
  /**
   * Signed in only: a document on this device that is not in the account. Offer
   * it, and call `adoptDeviceCopy()` or `dismissDeviceCopy()`.
   */
  deviceCopy?: T;
}

export interface PersonalDoc<T> extends Omit<UserDoc<T>, "get"> {
  get(): PersonalDocState<T>;
  /**
   * Merge the device copy into the account, as one change; the device copy is
   * cleared once the server has confirmed it. Resolves to whether it was saved:
   * when not, `error` says why and the device copy is still there.
   */
  adoptDeviceCopy(): Promise<boolean>;
  /** Leave the account alone, keep the device copy, and stop offering it to this account. */
  dismissDeviceCopy(): void;
  /**
   * Take the device copy away for good, also one that is `readOnly` because it cannot be
   * read: the way to start again from a damaged one, after asking. Returns the text it
   * held, so that the page can still give it to the person; `null` when there was none,
   * or when the storage refused (see `error`).
   */
  discardDeviceCopy(): string | null;
}

/** The storage key of the device copy: `enlace-store/device/{app}/{key}`. */
export function deviceDocKey(app: string, key: string): string {
  return `enlace-store/device/${encodeURIComponent(app)}/${key}`;
}

/** What the device holds, as last read. */
interface DeviceCopy<T> {
  raw: string | null;
  value: T;
  /** Nothing worth handing over: no copy, or one equal to the empty document. */
  blank: boolean;
  /** The schema (or the JSON parser) rejected it. */
  readOnly: boolean;
  /** Why the storage could not be read at all. */
  unavailable: string | null;
  /** Tags of the accounts that declined this copy. */
  dismissedBy: string[];
}

/** One `adoptDeviceCopy()` under way. */
interface Adoption {
  /** The merged document, as last computed: the save that sends this very object is its save. */
  merged: unknown;
  saved: boolean;
  done: Promise<boolean>;
}

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function createPersonalDoc<T>(options: PersonalDocOptions<T>): PersonalDoc<T> {
  const { app, key, schema, merge, readOnlyMessage = DEFAULT_READ_ONLY_MESSAGE } = options;
  const client =
    options.client ?? createStoreClient({ app, fetch: options.fetch, csrf: options.csrf });
  const deviceKey = deviceDocKey(app, key);

  let where: PersonalDocState<T>["where"] = null;
  /** What the latest read said: whose document to show when the account gives none. */
  let answer: PersonalDocState<T>["where"] = null;
  /** The server's opaque tag of the signed-in account (`""`: it does not say). */
  let account = "";
  let platform: boolean | null = null;
  let reached = true;
  /** Counts reads: a reply to an older one says nothing about who is there now. */
  let reads = 0;
  let adoption: Adoption | null = null;
  let device: DeviceCopy<T> | null = null;
  /** A dismissal the storage refused to keep: remembered for this page at least. */
  let dismissedHere: string | null = null;
  /** A failure of the device half, shown until the next change or load. */
  let deviceError: string | null = null;
  /** What the account half last reported, until the visitor moves on from it. */
  let accountError: string | null = null;

  // --- The account half: createUserDoc, over a client that notes what it learns ---

  /** The client, watched: who answers a read, and whether the adoption is confirmed. */
  const watched: StoreClient = {
    ...client,
    app: client.app,

    async read<V>(k: string) {
      const mine = ++reads;
      const learn = (now: typeof answer, tag = "", there = platform) => {
        if (mine === reads) [answer, account, platform] = [now, tag, there];
      };
      deviceError = null;
      const answered = (yes: boolean) => {
        if (mine === reads) reached = yes;
      };
      try {
        const read = await client.read<V>(k);
        answered(true);
        learn("account", read.owner ?? "", true);
        return read;
      } catch (e) {
        const status = isStoreError(e) ? e.status : null;
        answered(status !== null || e instanceof SyntaxError);
        if (isStoreError(e) && e.detail === NO_ACCESS) learn("account", "", true);
        else if (status === 401 || status === 404) learn("device", "", status === 401);
        else if (status === null && inner.get().value === null) {
          // Not a refusal from the store: the request got no answer, or the answer
          // is not the store's (a development server's page). Same as signed out.
          learn("device", "", e instanceof SyntaxError ? false : platform);
          if (mine === reads && !(e instanceof SyntaxError)) {
            deviceError = `The account could not be reached: ${messageOf(e)}`;
          }
          throw new StoreError("Nobody is signed in", 401);
        } else learn(null, account); // no answer: whose document is on screen has not changed
        throw e;
      }
    },

    async put(k, value, conditions) {
      const adopting = adoption?.merged === value ? adoption : null;
      try {
        const etag = await client.put(k, value, conditions);
        if (adopting) adopting.saved = true;
        return etag;
      } catch (e) {
        // The request came twice, and this is the answer to the second.
        if (adopting && isPreconditionFailed(e) && wasStored(e, conditions?.saveId)) adopting.saved = true;
        throw e;
      }
    },
  };

  const inner = createUserDoc<T>({ ...options, client: watched });

  inner.subscribe(() => {
    const { loaded, value, error } = inner.get();
    accountError = error;
    if (value !== null) where = "account";
    else if (!loaded) {
      // The identity is changing: what is on screen, and any hand-over, was the old one's.
      where = null;
      adoption = null;
    } else if (answer !== null) where = answer;
    publish();
  });

  // --- The device half ---

  /** The storage, or a throw: merely naming `localStorage` throws where it is blocked. */
  function storage(): DeviceStorage {
    const found = options.storage ?? globalThis.localStorage;
    if (!found) throw new Error("this browser offers no storage");
    return found;
  }

  function decode(raw: string | null): DeviceCopy<T> {
    const none = { raw, blank: true, readOnly: false, unavailable: null, dismissedBy: [] };
    if (raw === null) return { ...none, value: schema.parse({}) };
    let why: unknown = "not an object with a value";
    try {
      const entry = JSON.parse(raw) as { value?: unknown; dismissedBy?: unknown } | null;
      if (entry !== null && typeof entry === "object" && "value" in entry) {
        const parsed = schema.safeParse(entry.value ?? {});
        if (parsed.success) {
          return {
            ...none,
            value: parsed.data,
            blank: sameJson(parsed.data, schema.parse({})),
            dismissedBy: Array.isArray(entry.dismissedBy) ? entry.dismissedBy : [],
          };
        }
        why = parsed.error;
      }
    } catch (e) {
      why = e;
    }
    console.warn(`${deviceKey}: the document on this device failed validation`, why);
    return { ...none, value: schema.parse({}), readOnly: true };
  }

  /** What the device holds now (decoded again only when it changed). */
  function readDevice(): DeviceCopy<T> {
    try {
      const raw = storage().getItem(deviceKey);
      if (!device || device.unavailable !== null || device.raw !== raw) device = decode(raw);
    } catch (e) {
      const unavailable = `Nothing can be kept on this device: ${messageOf(e)}`;
      if (device?.unavailable !== unavailable) device = { ...decode(null), unavailable };
    }
    return device!;
  }

  function changeOnDevice(change: Change<T>) {
    const now = readDevice();
    deviceError = now.unavailable ?? (now.readOnly ? readOnlyMessage : null);
    if (deviceError === null) {
      try {
        const value = checkReadable(schema, change(now.value));
        storage().setItem(deviceKey, JSON.stringify({ value }));
        void inner.change((doc) => doc); // no document there: only tells it that its notice was seen
        accountError = null; // after it, since it may say again why the last load failed
      } catch (e) {
        deviceError = messageOf(e); // nothing was written: the screen stays on what is stored
      }
    }
    publish();
  }

  // --- The hand-over ---

  /** The device copy to offer the signed-in account, or `null`. */
  function offered(): DeviceCopy<T> | null {
    const { value, readOnly } = inner.get();
    if (where !== "account" || value === null || readOnly || adoption) return null;
    const copy = readDevice();
    if (copy.unavailable !== null || copy.readOnly || copy.blank) return null;
    if (copy.dismissedBy.includes(account) || dismissedHere === `${account}\n${copy.raw}`) return null;
    try {
      if (sameJson(merge(value, copy.value), value)) return null; // the account has it all
    } catch {
      // Offer it all the same: adopting it reports what `merge` throws.
    }
    return copy;
  }

  async function adopt(copy: DeviceCopy<T>, run: Adoption): Promise<boolean> {
    await inner.change((doc) => {
      const merged = merge(doc, copy.value);
      run.merged = merged;
      return merged;
    });
    if (adoption === run) adoption = null;
    if (run.saved) {
      try {
        // Only the copy that was saved: a signed-out tab may have changed it since.
        // (A change landing between these two calls would be lost: accepted, since
        // storage has no atomic check-and-remove and nothing runs between them here.)
        if (storage().getItem(deviceKey) === copy.raw) storage().removeItem(deviceKey);
      } catch (e) {
        deviceError = `Saved to the account, but still on this device too: ${messageOf(e)}`;
      }
    }
    publish();
    return run.saved;
  }

  // --- What the page sees ---

  const tag = () => account;

  function view(): PersonalDocState<T> {
    const account = inner.get();
    if (where !== "device") {
      const copy = offered();
      const error = deviceError ?? accountError;
      const owner = (where === "account" && tag()) || null;
      return { ...account, error, where, owner, platform, reached, ...(copy ? { deviceCopy: copy.value } : {}) };
    }
    const { value, readOnly, unavailable } = readDevice();
    const error = deviceError ?? unavailable ?? (readOnly ? readOnlyMessage : accountError);
    return { loaded: true, value, saving: false, error, readOnly, where, owner: null, platform, reached };
  }

  const listeners = new Set<() => void>();
  let state: PersonalDocState<T> = view();

  function publish() {
    state = view();
    listeners.forEach((l) => l());
  }

  // Fired by the browser in the OTHER tabs only; `key` is null when all was cleared.
  globalThis.addEventListener?.("storage", (event) => {
    const { key: changed, storageArea } = event as StorageEvent;
    if (where === null || (changed !== null && changed !== deviceKey)) return;
    try {
      if (storageArea !== storage()) return;
    } catch {
      return;
    }
    publish();
  });

  return {
    async load(loadOptions) {
      await inner.load(loadOptions);
      return state.value;
    },

    async change(change) {
      if (where === "device") return changeOnDevice(change);
      deviceError = null;
      await inner.change(change);
    },

    adoptDeviceCopy() {
      if (adoption) return adoption.done;
      const copy = offered();
      if (!copy) return Promise.resolve(false);
      deviceError = null;
      const run: Adoption = { merged: {}, saved: false, done: Promise.resolve(false) };
      adoption = run;
      run.done = adopt(copy, run);
      return run.done;
    },

    discardDeviceCopy() {
      deviceError = null;
      let raw: string | null = null;
      try {
        raw = storage().getItem(deviceKey);
        storage().removeItem(deviceKey);
      } catch (e) {
        raw = null;
        deviceError = `The copy on this device is still there: ${messageOf(e)}`;
      }
      publish();
      return raw;
    },

    dismissDeviceCopy() {
      const copy = offered();
      if (!copy) return;
      dismissedHere = `${account}\n${copy.raw}`;
      try {
        const { value } = JSON.parse(copy.raw!) as { value: unknown }; // as stored, not as parsed
        const dismissedBy = [...copy.dismissedBy, account];
        storage().setItem(deviceKey, JSON.stringify({ value, dismissedBy }));
      } catch {
        // The copy is still there, unmarked: this page remembers, the next one asks again.
      }
      publish();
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
