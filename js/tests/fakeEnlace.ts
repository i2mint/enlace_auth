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

/** `enlace_auth/stores/validation.py::sanitize_key`: the reason it refuses `key`, or null. */
function unsafeKey(key: string, { prefix = false } = {}): string | null {
  if (!key) return "key must be non-empty";
  if (key.length > 1024) return "key is too long (max 1024 chars)";
  const lowered = key.toLowerCase();
  for (const marker of ["%2e", "%2f", "%5c", "%00", "%25"]) {
    if (lowered.includes(marker)) return `key contains URL-encoded marker '${marker}'`;
  }
  if (/%[0-9a-fA-F]{2}/.test(key)) return "key contains percent-encoding";
  for (const seg of ["..", "\\", "\u0000"]) {
    if (key.includes(seg)) return `key contains disallowed substring '${seg}'`;
  }
  if (key.startsWith("/") || key.startsWith(".")) return "key must not start with '/' or '.'";
  if (/[\u0000-\u001f\u007f]/.test(key)) return "key contains control character";
  const segments = key.split("/");
  if (prefix && segments.length > 1 && segments[segments.length - 1] === "") segments.pop();
  if (segments.some((s) => s === "" || s === ".")) return "key has an empty or '.' path segment";
  return null;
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
  /** `false`: a server from before writes had ids (`X-Saves`). */
  ids?: boolean;
}

export function fakeEnlace(options: FakeEnlaceOptions = {}) {
  const apps = new Set(options.apps ?? ["notes"]);
  const shares = options.shares ?? {};
  const maxItems = options.maxItems ?? 5000;
  const data = new Map<string, Json>(); // `${owner}\n${app}\n${key}` -> value
  /** As `enlace_auth/stores/saves.py`: the ids of a value's last writes, and its ETag then. */
  const log = new Map<string, { etag: string; saves: string[] }>();
  const ids = options.ids ?? true;
  let minted = 0;
  /** What a key without a record says, by account and app: new once a key is deleted. */
  const starts = new Map<string, string>();
  const storeOf = (here: string) => here.slice(0, here.lastIndexOf("\n"));
  function drop(here: string) {
    if (data.has(here)) starts.set(storeOf(here), `start-${++minted}`);
    data.delete(here);
    log.delete(here);
  }
  const savesOf = (here: string): string[] => {
    const record = log.get(here);
    if (!record) return [starts.get(storeOf(here)) ?? "0"];
    return data.has(here) && etagOf(data.get(here)) === record.etag ? record.saves : [];
  };
  function store(here: string, value: Json, id: string | null) {
    if (ids && (id !== null || log.has(here))) {
      const saves = [...savesOf(here), id ?? `minted-${++minted}`].slice(-32);
      log.set(here, { etag: etagOf(value), saves });
    }
    data.set(here, value);
  }
  let user: string | null =
    options.user === undefined ? "ann@example.com" : (options.user?.toLowerCase() ?? null);
  let csrf = "token-1";
  let failNext: number[] = [];
  let platform = true;
  const requests: { method: string; url: string; headers: Headers; body?: Json; keepalive?: boolean }[] = [];
  let hold: ((req: { method: string; url: string }) => Promise<void> | void) | null = null;

  const slot = (owner: string, app: string, key: string) => `${owner}\n${app}\n${key}`;

  async function fetch(input: string, init: RequestInit = {}): Promise<Response> {
    const method = (init.method ?? "GET").toUpperCase();
    const url = new URL(input, "http://platform.test");
    const headers = new Headers(init.headers);
    const body = init.body === undefined ? undefined : JSON.parse(String(init.body));
    requests.push({ method, url: input, headers, body, keepalive: init.keepalive });
    if (hold) await hold({ method, url: input });

    if (!platform) return new Response("<!doctype html>", { status: 404 });
    if (url.pathname === "/auth/csrf") return json(200, { csrf });
    if (url.pathname === "/auth/logout" && method === "POST") {
      if (headers.get("X-CSRF-Token") !== csrf) return json(403, { detail: "CSRF check failed" });
      user = null;
      return json(200, { ok: true });
    }
    const m = url.pathname.match(/^\/api\/([^/]+)\/store(?:\/(.*))?$/);
    if (!m) return json(404, { detail: "Not Found" });
    const failure = failNext.shift();
    if (failure) return json(failure, { detail: "injected failure" });

    const app = decodeURIComponent(m[1] ?? "");
    const key = m[2] ? m[2].split("/").map(decodeURIComponent).join("/") : "";
    const write = method !== "GET";
    // The CSRF middleware runs before the route, so it answers first.
    if (write && headers.get("X-CSRF-Token") !== csrf) {
      return json(403, { detail: "CSRF check failed" });
    }
    if (!apps.has(app)) return json(404, { detail: `No user store for app '${app}'` });
    if (!user || user === "shared") return json(401, { detail: "Not authenticated" });
    const owner = (url.searchParams.get("owner") ?? "").trim().toLowerCase();
    let whose = user;
    let mayWrite = true; // who may not is not told the ids
    if (owner && owner !== user) {
      const granted = shares[owner]?.[user];
      mayWrite = granted === "rw";
      if (!granted || (write && granted !== "rw")) return json(404, { detail: "no_access" });
      whose = owner;
    }
    // Whose store answered, as the server's owner_tag: this user, that store, this app.
    const tag = etagOf(`${user}\n${whose}\n${app}`).slice(1, -1);
    const reply = (status: number, body: Json, extra: Record<string, string> = {}) =>
      json(status, body, { ...extra, "X-Store-Owner": tag });
    const expected = headers.get("X-Expect-Owner");
    if (write && expected !== null && expected.trim() !== tag) {
      return reply(409, {
        detail: { code: "owner_changed", message: "Signed in as someone else since this page loaded" },
      });
    }

    if (method === "GET" && !key) {
      const prefix = url.searchParams.get("prefix") ?? "";
      const bad = prefix ? unsafeKey(prefix, { prefix: true }) : null;
      if (bad) return reply(400, { detail: bad });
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
      return reply(200, { items, truncated: keys.length > maxItems });
    }

    const bad = unsafeKey(key);
    if (bad) return reply(400, { detail: bad });
    const here = slot(whose, app, key);
    const exists = data.has(here);
    const current = exists ? data.get(here) : null;
    const currentTag = exists ? etagOf(current) : null;
    const said = () => (ids && mayWrite ? { "X-Saves": savesOf(here).join(" ") } : ({} as Record<string, string>));
    if (method === "GET") {
      return exists
        ? reply(200, { value: current, etag: currentTag }, { ETag: currentTag!, ...said() })
        : reply(404, { detail: "no_key" }, said());
    }
    const [saveId, after] = ids ? [headers.get("X-Save-Id"), headers.get("X-Save-After")] : [null, null];
    const ifMatch = headers.get("If-Match");
    const ifNoneMatch = headers.get("If-None-Match");
    const failed =
      (ifNoneMatch?.trim() === "*" && currentTag !== null) ||
      (ifMatch !== null &&
        (currentTag === null || (ifMatch.trim() !== "*" && ifMatch.trim() !== currentTag))) ||
      (after !== null && savesOf(here).slice(-1)[0] !== after) ||
      (saveId !== null && savesOf(here).includes(saveId));
    if (failed) return reply(412, { detail: { value: current, etag: currentTag } }, said());
    if (method === "PUT") {
      const value =
        body !== null && typeof body === "object" && !Array.isArray(body) && "value" in body
          ? (body as { value: Json }).value
          : body;
      store(here, value, saveId);
      const etag = etagOf(value);
      return reply(200, { ok: true, etag }, { ETag: etag, ...said() });
    }
    if (method === "DELETE") {
      if (!exists) return reply(404, { detail: "no_key" });
      drop(here);
      return reply(200, { ok: true });
    }
    return reply(405, { detail: "Method Not Allowed" });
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
      store(slot(owner, app, key), value, null);
    },
    /** The app's own backend writes: past the routes, so past the ids. */
    writeBeside(key: string, value: Json, { app = "notes", owner = user ?? "" } = {}) {
      data.set(slot(owner, app, key), value);
    },
    remove(key: string, { app = "notes", owner = user ?? "" } = {}) {
      drop(slot(owner, app, key));
    },
    signIn(email: string | null) {
      user = email?.toLowerCase() ?? null;
    },
    /** The server forgets the token (expiry, a new session): the next write gets 403. */
    rotateCsrf() {
      csrf = `token-${Number(csrf.split("-")[1]) + 1}`;
    },
    /** The next store requests answer these statuses, in order. */
    fail(...statuses: number[]) {
      failNext = statuses;
    },
    /** No enlace behind the page: every address answers with a page of HTML. */
    gone() {
      platform = false;
    },
    /** Await `fn` before answering each request (to hold one in flight). */
    holdWith(fn: typeof hold) {
      hold = fn;
    },
  };
}

export type FakeEnlace = ReturnType<typeof fakeEnlace>;
