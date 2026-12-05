/**
 * The HTTP half: one function per route of enlace_auth's per-user store.
 *
 * enlace_auth serves `/api/{app}/store/{key}` for every app with
 * `user_store = true`, scoped to the signed-in user:
 *
 * - `GET  /api/{app}/store?prefix=p` -> `{items: {key: {value, etag}}, truncated}`
 * - `GET  /api/{app}/store/{key}`    -> `{value}` with an `ETag` header; 404 `no_key`
 * - `PUT  /api/{app}/store/{key}`    -> conditional on `If-Match: <etag>` or
 *   `If-None-Match: *`; a failed condition is 412 with the current `{value, etag}`
 * - `DELETE /api/{app}/store/{key}`  -> `If-Match` likewise
 *
 * `?owner=<email>` reaches a store someone shared with the signed-in user; a
 * share that was revoked or never granted answers 404 `no_access`.
 *
 * Writes carry the CSRF token enlace's double-submit check wants. The default
 * source fetches `/auth/csrf` once and refreshes it once when a write is refused
 * with 403 (the token expired, or the session changed under the page).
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

export interface WriteConditions {
  /** Write only if the stored value still has this ETag. */
  ifMatch?: string;
  /** `"*"`: write only if there is no value yet. */
  ifNoneMatch?: "*";
}

export interface StoreClient {
  readonly app: string;
  /** The value at `key`, or `null` when there is none. */
  get<V = unknown>(key: string): Promise<Stored<V> | null>;
  /** Write `value` at `key`; resolves to its new ETag. Rejects with {@link PreconditionFailed}. */
  put(key: string, value: unknown, conditions?: WriteConditions): Promise<string>;
  /** Delete `key`; `false` when there was nothing to delete. */
  remove(key: string, conditions?: Pick<WriteConditions, "ifMatch">): Promise<boolean>;
  /** Every value under `prefix` (all of them for `""`), sorted by key. */
  list<V = unknown>(
    prefix?: string,
  ): Promise<{ items: Record<string, Stored<V>>; truncated: boolean }>;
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
  constructor(readonly current: { value: unknown; etag: string | null }) {
    super("The stored value changed since it was read", 412, current);
    this.name = "PreconditionFailed";
  }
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

/** The path of a key: each `/`-separated segment encoded on its own, so `/` stays a separator. */
function keyPath(key: string): string {
  if (!key) throw new StoreError("A store key cannot be empty", 400);
  return key.split("/").map(encodeURIComponent).join("/");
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
  const why = typeof detail === "string" ? `: ${detail}` : "";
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

  /** A write with the CSRF header; one retry with a fresh token on 403. */
  async function write(url: string, init: RequestInit): Promise<Response> {
    for (let attempt = 0; ; attempt++) {
      const token = await csrf({ refresh: attempt > 0 });
      const res = await http(url, {
        ...init,
        credentials: "include",
        headers: { ...(init.headers as Record<string, string>), "X-CSRF-Token": token },
      });
      if (res.status !== 403 || attempt > 0) return res;
    }
  }

  function conditionHeaders(c: WriteConditions = {}): Record<string, string> {
    const h: Record<string, string> = {};
    if (c.ifMatch !== undefined) h["If-Match"] = c.ifMatch;
    if (c.ifNoneMatch !== undefined) h["If-None-Match"] = c.ifNoneMatch;
    return h;
  }

  async function preconditionFailed(res: Response): Promise<PreconditionFailed> {
    const detail = (await detailOf(res)) as { value?: unknown; etag?: string | null } | undefined;
    return new PreconditionFailed({ value: detail?.value ?? null, etag: detail?.etag ?? null });
  }

  return {
    app,

    async get<V>(key: string) {
      const res = await http(`${base}/${keyPath(key)}${query({})}`, { credentials: "include" });
      if (res.status === 404) {
        const detail = await detailOf(res);
        if (detail === NO_KEY) return null;
        throw new StoreError(`Reading ${key} failed (404): ${String(detail)}`, 404, detail);
      }
      if (!res.ok) throw await refusal(res, `Reading ${key}`);
      const body = (await res.json()) as { value: V };
      return { value: body.value, etag: res.headers.get("ETag") ?? "" };
    },

    async put(key, value, conditions) {
      const res = await write(`${base}/${keyPath(key)}${query({})}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...conditionHeaders(conditions) },
        body: JSON.stringify({ value }),
      });
      if (res.status === 412) throw await preconditionFailed(res);
      if (!res.ok) throw await refusal(res, `Saving ${key}`);
      const body = (await res.json().catch(() => ({}))) as { etag?: string };
      return res.headers.get("ETag") ?? body.etag ?? "";
    },

    async remove(key, conditions) {
      const res = await write(`${base}/${keyPath(key)}${query({})}`, {
        method: "DELETE",
        headers: conditionHeaders(conditions),
      });
      if (res.status === 412) throw await preconditionFailed(res);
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
      return { items: body.items ?? {}, truncated: Boolean(body.truncated) };
    },
  };
}
