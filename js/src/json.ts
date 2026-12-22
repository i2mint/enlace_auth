/**
 * Three small things the keeper needs of JSON documents: whether two are the same, one
 * set of edits put onto another copy, and the size the server counts.
 */

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v) && !hasJson(v);

/** A `Date`, say: one value that writes itself, not an object to look into. */
const hasJson = (v: object): v is { toJSON(): unknown } =>
  typeof (v as { toJSON?: unknown }).toJSON === "function";

/** `v` as JSON writes it, one level: a date is its text, and `NaN` is null. */
function written(v: unknown): unknown {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  return v !== null && typeof v === "object" && hasJson(v) ? v.toJSON() : v;
}

/**
 * Whether two values give the same JSON, whatever the order of an object's keys. A key
 * holding `undefined` is a key that is not there.
 */
export function sameJson(x: unknown, y: unknown): boolean {
  if (x === y) return true;
  const [a, b] = [written(x), written(y)];
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, i) => sameJson(v ?? null, b[i] ?? null));
  }
  if (!isObject(a) || !isObject(b)) return false;
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].every((k) => sameJson(own(a, k), own(b, k)));
}

const own = (o: Record<string, unknown>, k: string) => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

/** `v` as JSON with every object's keys in order, so equal values give equal text. */
const canonical = (v: unknown) =>
  JSON.stringify(v, (_, x) =>
    isObject(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x,
  ) ?? "null";

/** How many of each item are in `list`. */
function counts(list: unknown[]): (item: string) => number {
  const found = new Map<string, number>();
  for (const v of list.map(canonical)) found.set(v, (found.get(v) ?? 0) + 1);
  return (item) => found.get(item) ?? 0;
}

/**
 * The first items of `list` that `most` allows, by item: those it takes, and the rest.
 */
function split(list: unknown[], most: (item: string) => number): [taken: unknown[], rest: unknown[]] {
  const used = new Map<string, number>();
  const parts: [unknown[], unknown[]] = [[], []];
  for (const v of list) {
    const item = canonical(v);
    const n = used.get(item) ?? 0;
    used.set(item, n + 1);
    parts[n < most(item) ? 0 : 1].push(v);
  }
  return parts;
}

/**
 * The edits of a list, by how many of each item there are: an item that lost some loses
 * them here down to what the edit left, one that got some gets them up to that.
 */
function rebaseList(held: unknown[], from: unknown[], to: unknown[]): unknown[] {
  const [inHeld, inFrom, inTo] = [counts(held), counts(from), counts(to)];
  const [, kept] = split(held, (v) => Math.min(inFrom(v), inHeld(v)) - inTo(v));
  const [added] = split(to, (v) => inTo(v) - Math.max(inFrom(v), inHeld(v)));
  return [...kept, ...added];
}

/**
 * The edits that turned `from` into `to`, made on `held` instead: what a page changed,
 * put onto a copy that something else may have changed too. Doing it twice gives the same
 * as once.
 *
 * - What the edits did not touch stays as `held` has it, so also a field this page does
 *   not know.
 * - Objects are taken key by key. In a list, what was removed is removed and what was added
 *   is added at the end, unless it is there already; an item that was edited counts as one
 *   removed and one added.
 * - Anything else that both changed (a text, a number) becomes what `to` has.
 *
 * ```ts
 * rebaseJson({ tags: ["a", "b"], n: 1 }, { tags: ["a"] }, { tags: ["c"] })
 * // { tags: ["b", "c"], n: 1 }: "a" went, "c" came, "b" and n are somebody else's
 * ```
 */
export function rebaseJson<T>(held: T, from: T, to: T): T {
  return rebase(held, from, to) as T;
}

function rebase(held: unknown, from: unknown, to: unknown): unknown {
  if (sameJson(from, to) || sameJson(held, to)) return held;
  if (sameJson(held, from)) return to;
  if (isObject(held) && isObject(to)) {
    const start = isObject(from) ? from : {};
    const keys = [...new Set([...Object.keys(held), ...Object.keys(to), ...Object.keys(start)])];
    const entries = keys.map((k) => [k, rebase(own(held, k), own(start, k), own(to, k))] as const);
    return Object.fromEntries(entries.filter(([, v]) => v !== undefined));
  }
  if (Array.isArray(held) && Array.isArray(to)) {
    return rebaseList(held, Array.isArray(from) ? from : [], to);
  }
  return to;
}

/**
 * The size of `value` in bytes as the server counts it against its limit: Python's
 * `json.dumps`, which puts a space after each `,` and `:` and writes every character
 * outside ASCII as `\uXXXX`. (Compact UTF-8, what is sent, can be less than half of it.)
 */
export function storedSize(value: unknown): number {
  const text = JSON.stringify(value) ?? "null";
  let size = 0;
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    size += c > 126 ? 6 : 1;
    if (quoted) {
      if (c === 92 /* \ */) (i += 1), (size += 1);
      else if (c === 34 /* " */) quoted = false;
    } else if (c === 34) quoted = true;
    else if (c === 44 /* , */ || c === 58 /* : */) size += 1;
  }
  return size;
}
