/**
 * An in-memory stand-in for enlace_auth's per-user store routes
 * (`enlace_auth/stores/middleware.py::make_store_router`) plus `/auth/csrf`,
 * answering the same statuses and bodies, so the client is tested against the
 * contract rather than against itself. `tests/live.test.ts` runs the same
 * client against the real server.
 */

type Json = unknown;

function canonical(value: Json): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const entries = Object.keys(value as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((value as Record<string, Json>)[k])}`);
    return `{${entries.join(",")}}`;
  }
  return JSON.stringify(value);
}

function etagOf(value: Json): string {
  let h = 2166136261;
  for (const ch of canonical(value)) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
  return `"${h.toString(16)}"`;
}

const json = (status: number, body: Json, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });

export interface FakeEnlaceOptions {
  apps?: string[];
  /** The signed-in user; `null` for a visitor. */
  user?: string | null;
  /** `owner -> {grantee: "rw" | "ro"}`. */
  shares?: Record<string, Record<string, "rw" | "ro">>;
  maxItems?: number;
}

export function fakeEnlace(options: FakeEnlaceOptions = {}) {
  const apps = new Set(options.apps ?? ["notes"]);
  const shares = options.shares ?? {};
  const maxItems = options.maxItems ?? 5000;
  const data = new Map<string, Json>(); // `${owner}\n${app}\n${key}` -> value
  let user: string | null = options.user === undefined ? "ann@example.com" : options.user;
  let csrf = "token-1";
  let failNext: number[] = [];
  const requests: { method: string; url: string; headers: Headers; body?: Json }[] = [];
  let hold: ((req: { method: string; url: string }) => Promise<void> | void) | null = null;

  const slot = (owner: string, app: string, key: string) => `${owner}\n${app}\n${key}`;

  async function fetch(input: string, init: RequestInit = {}): Promise<Response> {
    const method = (init.method ?? "GET").toUpperCase();
    const url = new URL(input, "http://platform.test");
    const headers = new Headers(init.headers);
    const body = init.body === undefined ? undefined : JSON.parse(String(init.body));
    requests.push({ method, url: input, headers, body });
    if (hold) await hold({ method, url: input });

    if (url.pathname === "/auth/csrf") return json(200, { csrf });
    const m = url.pathname.match(/^\/api\/([^/]+)\/store(?:\/(.*))?$/);
    if (!m) return json(404, { detail: "Not Found" });
    const failure = failNext.shift();
    if (failure) return json(failure, { detail: "injected failure" });

    const app = decodeURIComponent(m[1] ?? "");
    const key = m[2] ? m[2].split("/").map(decodeURIComponent).join("/") : "";
    const write = method !== "GET";
    if (!apps.has(app)) return json(404, { detail: `No user store for app '${app}'` });
    if (!user) return json(401, { detail: "Not authenticated" });
    if (write && headers.get("X-CSRF-Token") !== csrf) {
      return json(403, { detail: "CSRF token missing or invalid" });
    }
    const owner = (url.searchParams.get("owner") ?? "").trim().toLowerCase();
    let whose = user;
    if (owner && owner !== user) {
      const granted = shares[owner]?.[user];
      if (!granted || (write && granted !== "rw")) return json(404, { detail: "no_access" });
      whose = owner;
    }

    if (method === "GET" && !key) {
      const prefix = url.searchParams.get("prefix") ?? "";
      const head = slot(whose, app, "");
      const keys = [...data.keys()]
        .filter((s) => s.startsWith(head) && s.slice(head.length).startsWith(prefix))
        .map((s) => s.slice(head.length))
        .sort();
      const items: Record<string, { value: Json; etag: string }> = {};
      for (const k of keys.slice(0, maxItems)) {
        const value = data.get(slot(whose, app, k));
        items[k] = { value, etag: etagOf(value) };
      }
      return json(200, { items, truncated: keys.length > maxItems });
    }

    const here = slot(whose, app, key);
    const exists = data.has(here);
    const current = exists ? data.get(here) : null;
    const currentTag = exists ? etagOf(current) : null;
    if (method === "GET") {
      return exists ? json(200, { value: current }, { ETag: currentTag! }) : json(404, { detail: "no_key" });
    }
    const ifMatch = headers.get("If-Match");
    const ifNoneMatch = headers.get("If-None-Match");
    const failed =
      (ifNoneMatch?.trim() === "*" && currentTag !== null) ||
      (ifMatch !== null &&
        (currentTag === null || (ifMatch.trim() !== "*" && ifMatch.trim() !== currentTag)));
    if (failed) return json(412, { detail: { value: current, etag: currentTag } });
    if (method === "PUT") {
      const value =
        body !== null && typeof body === "object" && !Array.isArray(body) && "value" in body
          ? (body as { value: Json }).value
          : body;
      data.set(here, value);
      const tag = etagOf(value);
      return json(200, { ok: true, etag: tag }, { ETag: tag });
    }
    if (method === "DELETE") {
      if (!exists) return json(404, { detail: "no_key" });
      data.delete(here);
      return json(200, { ok: true });
    }
    return json(405, { detail: "Method Not Allowed" });
  }

  return {
    fetch,
    requests,
    /** Requests other than the CSRF fetch, as `METHOD path`. */
    calls: () =>
      requests.filter((r) => !r.url.startsWith("/auth/csrf")).map((r) => `${r.method} ${r.url}`),
    /** What `owner` (default: the signed-in user) holds at `key` in `app`. */
    value(key: string, { app = "notes", owner = user ?? "" } = {}) {
      return data.get(slot(owner, app, key));
    },
    /** Another device writes behind the client's back. */
    write(key: string, value: Json, { app = "notes", owner = user ?? "" } = {}) {
      data.set(slot(owner, app, key), value);
    },
    remove(key: string, { app = "notes", owner = user ?? "" } = {}) {
      data.delete(slot(owner, app, key));
    },
    signIn(email: string | null) {
      user = email;
    },
    /** The server forgets the token (expiry, a new session): the next write gets 403. */
    rotateCsrf() {
      csrf = `token-${Number(csrf.split("-")[1]) + 1}`;
    },
    /** The next store requests answer these statuses, in order. */
    fail(...statuses: number[]) {
      failNext = statuses;
    },
    /** Await `fn` before answering each request (to hold one in flight). */
    holdWith(fn: typeof hold) {
      hold = fn;
    },
  };
}

export type FakeEnlace = ReturnType<typeof fakeEnlace>;
