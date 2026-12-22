/**
 * The HTTP half: one function per route of enlace_auth's per-user store.
 *
 * enlace_auth serves `/api/{app}/store/{key}` for every app with
 * `user_store = true`, scoped to the signed-in user:
 *
 * - `GET  /api/{app}/store?prefix=p` -> `{items: {key: {value, etag}}, truncated}`
 * - `GET  /api/{app}/store/{key}`    -> `{value, etag}` (and an `ETag` header); 404 `no_key`
 * - `PUT  /api/{app}/store/{key}`    -> conditional on `If-Match: <etag>` or
 *   `If-None-Match: *`; a failed condition is 412 with the current `{value, etag}`
 * - `DELETE /api/{app}/store/{key}`  -> `If-Match` likewise
 *
 * `?owner=<email>` reaches a store someone shared with the signed-in user; a
 * share that was revoked or never granted answers 404 `no_access`.
 *
 * Every reply names whose store answered (`X-Store-Owner`, an opaque tag of "this
 * user, that store"). A write may name the store it expects (`owner` in
 * {@link WriteConditions}); when another account has signed in since (in another
 * tab, say), the server refuses it with 409 `owner_changed` ({@link OwnerChanged})
 * instead of writing into that account's store.
 *
 * An ETag says what a value is, not which write made it. So a write may carry an id
 * (`saveId`), and a reply about one key says the ids of the last writes (`saves`; see
 * {@link Saves}): a page that never got its answer can tell whether its write was stored,
 * and a write that arrives after others (`after`) is refused like any lost one.
 *
 * Writes carry the CSRF token enlace's double-submit check wants. The default
 * source fetches `/auth/csrf` once and refreshes it once when a write is refused
 * as a failed CSRF check (the token expired, or the session changed under the page).
 *
 * The version of a value is the `etag` in the response BODY when there is one: a
 * compressing proxy may rewrite the `ETag` header (weak `W/`, an encoding suffix),
 * and a version sent back in `If-Match` must be the server's own.
 *
 * Keys are checked here before any request, by the server's rules plus one: no
 * empty, `.` or `..` segment. The browser resolves dot segments in a URL before
 * sending it, so `../other/store/k` would otherwise leave this store (with the
 * CSRF token attached).
 */

/** The transport: the browser's `fetch`, or a fake in tests. */
export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** Where the CSRF token comes from; `refresh` asks for a new one, not the cached one. */
export type CsrfSource = (options?: { refresh?: boolean }) => Promise<string>;

/** A stored value and the strong ETag of exactly that value. */
export interface Stored<V = unknown> {
  value: V;
  etag: string;
}

export interface StoreClientOptions {
  /** The app whose per-user store this is (`/api/{app}/store`). */
  app: string;
  /** Read and write the store `owner` shared with you, rather than your own. */
  owner?: string;
  /** Transport seam; the default is the global `fetch`. */
  fetch?: FetchLike;
  /** CSRF token source; the default fetches `/auth/csrf` (see {@link csrfFromEndpoint}). */
  csrf?: CsrfSource;
}

/**
 * The ids of the last writes of a value, oldest first, as the server lists them
 * (`X-Saves`). The first may stand for "before any of them" (`"0"`, or a mark that is new
 * once a key was deleted). Empty: the server does not know. `undefined`: it keeps none.
 *
 * A write with id `x`, sent `after` the last one of an earlier list, was stored when `x`
 * is in a later one. When `x` is not and `after` is, it was not, and it never will be
 * once `after` is no longer the last. With neither there, nobody knows. (The server's
 * `stores/saves.py` says which writes it cannot see: those without an id on a value that
 * never had one, and what the app's backend changes and changes back.)
 */
export type Saves = readonly string[];

/** Whether a refused write was stored after all: it came twice, and this is the second. */
export const wasStored = (refused: PreconditionFailed, saveId: string | undefined) =>
  saveId !== undefined && (refused.current.saves?.includes(saveId) ?? false);

export interface WriteConditions {
  /** Write only if the stored value still has this ETag. */
  ifMatch?: string;
  /** `"*"`: write only if there is no value yet. */
  ifNoneMatch?: "*";
  /** Write only if the store is still this one (the `owner` a read returned). */
  owner?: string;
  /** What this write is to be known by: new for each write ({@link newSaveId}). */
  saveId?: string;
  /** Write only if this is still the last id of {@link Saves}. */
  after?: string;
}

/** A read: the value (`null`: none) and whose store answered (`null`: not said). */
export interface Read<V = unknown> {
  stored: Stored<V> | null;
  owner: string | null;
  /** The last writes of the value; left out by a server that does not say. */
  saves?: Saves;
}

export interface StoreClient {
  readonly app: string;
  /** The value at `key`, or `null` when there is none. */
  get<V = unknown>(key: string): Promise<Stored<V> | null>;
  /** Like `get`, and says whose store answered, also when there is no value. */
  read<V = unknown>(key: string): Promise<Read<V>>;
  /**
   * Write `value` at `key`; resolves to its new ETag. Rejects with
   * {@link PreconditionFailed} or {@link OwnerChanged} when a condition fails.
   */
  put(key: string, value: unknown, conditions?: WriteConditions): Promise<string>;
  /** Delete `key`; `false` when there was nothing to delete. */
  remove(key: string, conditions?: Pick<WriteConditions, "ifMatch" | "owner">): Promise<boolean>;
  /**
   * Every value under `prefix` (all of them for `""`), sorted by key, and whose
   * store answered (`owner`, `null` when not said).
   */
  list<V = unknown>(
    prefix?: string,
  ): Promise<{ items: Record<string, Stored<V>>; truncated: boolean; owner?: string | null }>;
}

/** Any refusal from the store: `status` is the HTTP status, `detail` the server's. */
export class StoreError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly detail?: unknown,
  ) {
    super(message);
    this.name = "StoreError";
  }
}

/** A conditional write lost: `current` is what the store holds now (`etag: null`: nothing). */
export class PreconditionFailed extends StoreError {
  constructor(readonly current: { value: unknown; etag: string | null; saves?: Saves }) {
    super("The stored value changed since it was read", 412, current);
    this.name = "PreconditionFailed";
  }
}

/**
 * Whether `error` is a {@link PreconditionFailed}, also from another copy of this
 * package (the CommonJS build of each entry point carries its own classes).
 */
export function isPreconditionFailed(error: unknown): error is PreconditionFailed {
  return (
    error instanceof PreconditionFailed ||
    (error instanceof Error && error.name === "PreconditionFailed" && "current" in error)
  );
}

/** Whether `error` is a {@link StoreError} (or a subclass), also from another copy of this package. */
export function isStoreError(error: unknown): error is StoreError {
  return (
    error instanceof StoreError ||
    (error instanceof Error &&
      ["StoreError", "PreconditionFailed", "OwnerChanged"].includes(error.name) &&
      typeof (error as { status?: unknown }).status === "number")
  );
}

/** A write expected another store: someone else has signed in since it was read. */
export class OwnerChanged extends StoreError {
  constructor(readonly owner: string | null) {
    super("Signed in as someone else since this was read", 409, "owner_changed");
    this.name = "OwnerChanged";
  }
}

/** Whether `error` is an {@link OwnerChanged}, also from another copy of this package. */
export function isOwnerChanged(error: unknown): error is OwnerChanged {
  return (
    error instanceof OwnerChanged || (error instanceof Error && error.name === "OwnerChanged")
  );
}

/** The response header naming whose store answered. */
export const OWNER_HEADER = "X-Store-Owner";
/** The response header with the ids of the last writes ({@link Saves}). */
export const SAVES_HEADER = "X-Saves";

/** What a reply says of the last writes; `undefined` when it says nothing. */
function savesOf(res: Response): Saves | undefined {
  return res.headers.get(SAVES_HEADER)?.split(" ").filter(Boolean);
}

/** The last write of a value, when it is known. (`at(-1)` is not in every browser.) */
export const lastOf = (saves: Saves): string | undefined => saves[saves.length - 1];

/** An id for one write: 24 letters and digits. (`randomUUID` is not there on plain http.) */
export function newSaveId(): string {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(12));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The server's `detail` when a write fails its CSRF check (the one 403 worth a retry). */
export const CSRF_FAILED = "CSRF check failed";

/** The longest key the server accepts. */
export const MAX_KEY_LENGTH = 1024;

/**
 * Throw a {@link StoreError} (400) for a key the server would refuse, or one the
 * browser's URL parser would rewrite: empty, longer than {@link MAX_KEY_LENGTH},
 * starting with `/` or `.`, holding `..`, `\\`, a control character, a
 * percent-escape or a lone surrogate, or an empty or `.` segment.
 */
export function checkKey(key: string): string {
  const refuse = (why: string): never => {
    throw new StoreError(`Unsafe store key ${JSON.stringify(key)}: ${why}`, 400);
  };
  if (typeof key !== "string" || !key) refuse("it is empty");
  if (key.length > MAX_KEY_LENGTH) refuse(`it is longer than ${MAX_KEY_LENGTH} characters`);
  if (key.startsWith("/") || key.startsWith(".")) refuse("it starts with '/' or '.'");
  if (key.includes("..") || key.includes("\\")) refuse("it holds '..' or a backslash");
  if (/[\u0000-\u001f\u007f]/.test(key)) refuse("it holds a control character");
  if (/%[0-9a-fA-F]{2}/.test(key)) refuse("it holds a percent-escape");
  // A lone surrogate cannot be put in a URL (encodeURIComponent throws on it). Without a
  // lookbehind: Safari before 16.4 cannot even load a script that holds one.
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(key)) {
    refuse("it holds a lone surrogate (text that is not valid Unicode)");
  }
  if (key.split("/").some((seg) => seg === "" || seg === ".")) refuse("it has an empty or '.' segment");
  return key;
}

/** The server's `detail` for a missing key. */
export const NO_KEY = "no_key";
/** The server's `detail` for a share that does not (or no longer) exist. */
export const NO_ACCESS = "no_access";

function defaultFetch(): FetchLike {
  return (input, init) => globalThis.fetch(input, init);
}

/**
 * A {@link CsrfSource} that reads enlace's `GET /auth/csrf` (`{csrf}`) and keeps
 * the token until asked to refresh it. Concurrent callers share one request.
 */
export function csrfFromEndpoint(
  options: { url?: string; fetch?: FetchLike } = {},
): CsrfSource {
  const { url = "/auth/csrf" } = options;
  const http = options.fetch ?? defaultFetch();
  let token: Promise<string> | null = null;
  return ({ refresh = false } = {}) => {
    if (token === null || refresh) {
      token = (async () => {
        const res = await http(url, { credentials: "include" });
        if (!res.ok) throw new StoreError(`Could not get a CSRF token (${res.status})`, res.status);
        const body = (await res.json()) as { csrf?: unknown };
        if (typeof body.csrf !== "string") throw new StoreError("No CSRF token in the reply", res.status);
        return body.csrf;
      })();
      // A failed fetch must not be cached: the next write tries again.
      token.catch(() => {
        token = null;
      });
    }
    return token;
  };
}

/** The path of a (checked) key: each segment encoded on its own, so `/` stays a separator. */
function keyPath(key: string): string {
  return checkKey(key).split("/").map(encodeURIComponent).join("/");
}

async function detailOf(res: Response): Promise<unknown> {
  try {
    return ((await res.json()) as { detail?: unknown }).detail;
  } catch {
    return undefined;
  }
}

async function refusal(res: Response, what: string): Promise<StoreError> {
  const detail = await detailOf(res);
  // A structured refusal (a 413 over a store limit) carries its words in `message`.
  const message = (detail as { message?: unknown } | null)?.message;
  const said = typeof detail === "string" ? detail : typeof message === "string" ? message : "";
  const why = said ? `: ${said}` : "";
  return new StoreError(`${what} failed (${res.status})${why}`, res.status, detail);
}

export function createStoreClient(options: StoreClientOptions): StoreClient {
  const { app, owner } = options;
  const http = options.fetch ?? defaultFetch();
  const csrf = options.csrf ?? csrfFromEndpoint({ fetch: http });
  const base = `/api/${encodeURIComponent(app)}/store`;
  const query = (params: Record<string, string>) => {
    const all = owner ? { ...params, owner } : params;
    const qs = new URLSearchParams(all).toString();
    return qs ? `?${qs}` : "";
  };

  /** A write with the CSRF header; one retry with a fresh token when the CSRF check failed. */
  async function write(url: string, init: RequestInit): Promise<Response> {
    for (let attempt = 0; ; attempt++) {
      const token = await csrf({ refresh: attempt > 0 });
      const res = await http(url, {
        ...init,
        credentials: "include",
        headers: { ...(init.headers as Record<string, string>), "X-CSRF-Token": token },
      });
      if (res.status !== 403 || attempt > 0) return res;
      if ((await detailOf(res.clone())) !== CSRF_FAILED) return res; // refused for another reason
    }
  }

  function conditionHeaders(c: WriteConditions = {}): Record<string, string> {
    const h: Record<string, string> = {};
    if (c.ifMatch !== undefined) h["If-Match"] = c.ifMatch;
    if (c.ifNoneMatch !== undefined) h["If-None-Match"] = c.ifNoneMatch;
    if (c.owner !== undefined) h["X-Expect-Owner"] = c.owner;
    if (c.saveId !== undefined) h["X-Save-Id"] = c.saveId;
    if (c.after !== undefined) h["X-Save-After"] = c.after;
    return h;
  }

  /** The refusal a failed write condition gets, or null when it is not one. */
  async function conditionFailed(res: Response): Promise<StoreError | null> {
    if (res.status === 412) return preconditionFailed(res);
    if (res.status === 409) {
      const detail = (await detailOf(res.clone())) as { code?: unknown } | undefined;
      if (detail?.code === "owner_changed") return new OwnerChanged(res.headers.get(OWNER_HEADER));
    }
    return null;
  }

  async function preconditionFailed(res: Response): Promise<PreconditionFailed> {
    const detail = (await detailOf(res)) as { value?: unknown; etag?: string | null } | undefined;
    const saves = savesOf(res);
    return new PreconditionFailed({
      value: detail?.value ?? null,
      etag: detail?.etag ?? null,
      ...(saves ? { saves } : {}),
    });
  }

  const api: StoreClient = {
    app,

    async read<V>(key: string) {
      const res = await http(`${base}/${keyPath(key)}${query({})}`, { credentials: "include" });
      const owner = res.headers.get(OWNER_HEADER);
      const saves = savesOf(res);
      const last = saves ? { saves } : {};
      if (res.status === 404) {
        const detail = await detailOf(res);
        if (detail === NO_KEY) return { stored: null, owner, ...last };
        throw new StoreError(`Reading ${key} failed (404): ${String(detail)}`, 404, detail);
      }
      if (!res.ok) throw await refusal(res, `Reading ${key}`);
      const body = (await res.json()) as { value: V; etag?: string };
      return {
        stored: { value: body.value, etag: body.etag ?? res.headers.get("ETag") ?? "" },
        owner,
        ...last,
      };
    },

    async get<V>(key: string) {
      return (await api.read<V>(key)).stored; // not `this`: the methods may be passed around alone
    },

    async put(key, value, conditions) {
      const res = await write(`${base}/${keyPath(key)}${query({})}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...conditionHeaders(conditions) },
        body: JSON.stringify({ value }),
      });
      const failed = await conditionFailed(res);
      if (failed && isPreconditionFailed(failed) && conditions?.saveId !== undefined) {
        // Refused because it is there already: the browser or a proxy sent it twice.
        const { etag, saves } = failed.current;
        if (etag !== null && saves && lastOf(saves) === conditions.saveId) return etag;
      }
      if (failed) throw failed;
      if (!res.ok) throw await refusal(res, `Saving ${key}`);
      const body = (await res.json().catch(() => ({}))) as { etag?: string };
      return body.etag ?? res.headers.get("ETag") ?? "";
    },

    async remove(key, conditions) {
      const res = await write(`${base}/${keyPath(key)}${query({})}`, {
        method: "DELETE",
        headers: conditionHeaders(conditions),
      });
      const failed = await conditionFailed(res);
      if (failed) throw failed;
      if (res.status === 404) {
        const detail = await detailOf(res);
        if (detail === NO_KEY) return false;
        throw new StoreError(`Deleting ${key} failed (404): ${String(detail)}`, 404, detail);
      }
      if (!res.ok) throw await refusal(res, `Deleting ${key}`);
      return true;
    },

    async list<V>(prefix = "") {
      const res = await http(`${base}${query(prefix ? { prefix } : {})}`, {
        credentials: "include",
      });
      if (!res.ok) throw await refusal(res, "Listing the store");
      const body = (await res.json()) as {
        items?: Record<string, Stored<V>>;
        truncated?: boolean;
      };
      return {
        items: body.items ?? {},
        truncated: Boolean(body.truncated),
        owner: res.headers.get(OWNER_HEADER),
      };
    },
  };
  return api;
}
