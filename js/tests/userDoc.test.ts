import { describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { createUserDoc, DEFAULT_READ_ONLY_MESSAGE } from "../src/index";
import { type FakeEnlace, fakeEnlace } from "./fakeEnlace";

const Schema = z.object({ n: z.number().default(0), tags: z.array(z.string()).default([]) });
type Doc = z.infer<typeof Schema>;

function setup(initial?: unknown, options: Parameters<typeof fakeEnlace>[0] = {}) {
  const server = fakeEnlace(options);
  if (initial !== undefined) server.write("prefs", initial);
  const doc = createUserDoc({ app: "notes", key: "prefs", schema: Schema, fetch: server.fetch });
  return { server, doc };
}
const puts = (server: FakeEnlace) => server.requests.filter((r) => r.method === "PUT");

describe("createUserDoc", () => {
  it("a visitor (401) has no document, and a change is a no-op", async () => {
    const { doc } = setup(undefined, { user: null });
    expect(await doc.load()).toBeNull();
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(doc.get()).toMatchObject({ loaded: true, value: null });
  });

  it("a first save creates the document with If-None-Match: *", async () => {
    const { server, doc } = setup();
    expect(await doc.load()).toEqual({ n: 0, tags: [] });
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(puts(server)[0]?.headers.get("If-None-Match")).toBe("*");
    expect(server.value("prefs")).toEqual({ n: 1, tags: [] });
  });

  it("shows a change before the save completes", async () => {
    const { doc } = setup({ n: 0, tags: [] });
    await doc.load();
    const saved = doc.change((d) => ({ ...d, n: 5 }));
    expect(doc.get()).toMatchObject({ saving: true, value: { n: 5 } });
    await saved;
    expect(doc.get().saving).toBe(false);
  });

  it("after a 412, re-applies the change to the newer copy instead of overwriting it", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.write("prefs", { n: 0, tags: ["from-phone"] });
    await doc.change((d) => ({ ...d, tags: [...d.tags, "from-laptop"] }));
    expect(server.value("prefs")).toEqual({ n: 0, tags: ["from-phone", "from-laptop"] });
    expect(doc.get().value?.tags).toEqual(["from-phone", "from-laptop"]);
  });

  it("after a 412 because the document was deleted elsewhere, starts again from defaults", async () => {
    const { server, doc } = setup({ n: 4, tags: ["x"] });
    await doc.load();
    server.remove("prefs");
    await doc.change((d) => ({ ...d, n: d.n + 1 }));
    expect(server.value("prefs")).toEqual({ n: 1, tags: [] });
  });

  it("saves queued changes in order, each on the previous one's result", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    void doc.change((d) => ({ ...d, n: d.n + 1 }));
    await doc.change((d) => ({ ...d, n: d.n + 1 }));
    expect(server.value("prefs")).toEqual({ n: 2, tags: [] });
    expect(server.requests.filter((r) => r.method === "PUT" && r.headers.get("If-Match"))).toHaveLength(2);
    expect(puts(server)).toHaveLength(2); // no 412 round trips
  });

  it("a failed save rolls the screen back and reports the error; the next one clears it", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.fail(500);
    await doc.change((d) => ({ ...d, n: 9 }));
    expect(doc.get()).toMatchObject({ value: { n: 0 }, saving: false });
    expect(doc.get().error).toMatch(/500/);
    await doc.change((d) => ({ ...d, n: 3 }));
    expect(doc.get().error).toBeNull();
    expect(server.value("prefs")).toEqual({ n: 3, tags: [] });
  });

  it("a document the schema rejects is shown as defaults but NEVER saved over", async () => {
    const stored = { n: "from-a-newer-page" };
    const { server, doc } = setup(stored);
    expect(await doc.load()).toEqual({ n: 0, tags: [] });
    expect(doc.get().readOnly).toBe(true);
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(puts(server)).toHaveLength(0);
    expect(server.value("prefs")).toEqual(stored);
    expect(doc.get().error).toMatch(/reload/);
  });

  it("a 412 bringing a copy this page cannot read stops instead of overwriting it", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    const newer = { n: "newer" };
    server.write("prefs", newer);
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(server.value("prefs")).toEqual(newer);
    expect(doc.get().readOnly).toBe(true);
    await doc.change((d) => ({ ...d, n: 2 }));
    expect(server.value("prefs")).toEqual(newer);
  });

  it("keeps fields this page does not know (a loose schema round-trips them)", async () => {
    const server = fakeEnlace();
    server.write("k", { n: 0, future: "keep me" });
    const Loose = z.looseObject({ n: z.number().default(0) });
    const doc = createUserDoc({ app: "notes", key: "k", schema: Loose, fetch: server.fetch });
    await doc.load();
    await doc.change((d) => ({ ...d, n: 2 }));
    expect(server.value("k")).toEqual({ n: 2, future: "keep me" });
  });

  it("refuses a change whose result the schema rejects: nothing is sent, nothing is locked", async () => {
    const { server, doc } = setup({ n: 1, tags: ["a"] });
    await doc.load();
    const refused = doc.change(() => ({ n: "bad" }) as unknown as Doc);
    expect(doc.get()).toMatchObject({ value: { n: 1, tags: ["a"] }, saving: false }); // never on screen
    await refused;
    expect(doc.get().error).toMatch(/cannot read/);
    await doc.change(() => undefined as unknown as Doc);
    expect(doc.get().error).toMatch(/cannot read/);
    expect(puts(server)).toHaveLength(0);
    await doc.load();
    expect(doc.get()).toMatchObject({ value: { n: 1, tags: ["a"] }, readOnly: false, error: null });
  });

  it("refuses it too when only the newer copy after a 412 makes the result unreadable", async () => {
    const Short = z.object({ tags: z.array(z.string()).max(2).default([]) });
    const server = fakeEnlace();
    server.write("k", { tags: ["a"] });
    const doc = createUserDoc({ app: "notes", key: "k", schema: Short, fetch: server.fetch });
    await doc.load();
    server.write("k", { tags: ["a", "phone"] });
    await doc.change((d) => ({ tags: [...d.tags, "laptop"] }));
    expect(server.value("k")).toEqual({ tags: ["a", "phone"] });
    expect(doc.get()).toMatchObject({ value: { tags: ["a", "phone"] }, readOnly: false, saving: false });
    expect(doc.get().error).toMatch(/cannot read/);
  });

  it("a lost change is still said after the saves queued behind it succeed, until the next change", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.fail(500);
    const lost = doc.change((d) => ({ ...d, n: 9 }));
    const kept = doc.change((d) => ({ ...d, tags: ["kept"] }));
    await Promise.all([lost, kept]);
    expect(doc.get()).toMatchObject({ value: { n: 0, tags: ["kept"] }, saving: false });
    expect(doc.get().error).toMatch(/500/);
    const next = doc.change((d) => ({ ...d, n: 1 }));
    expect(doc.get().error).toBeNull();
    await next;
  });

  it("a load called after a loss clears it; one already waiting behind the save does not", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.fail(500);
    const lost = doc.change((d) => ({ ...d, n: 9 }));
    await Promise.all([lost, doc.load()]);
    expect(doc.get().error).toMatch(/500/);
    await doc.load();
    expect(doc.get().error).toBeNull();
  });

  it("a load's failure is cleared by a save that works", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.fail(503);
    await expect(doc.load()).rejects.toThrow(/503/);
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(doc.get()).toMatchObject({ value: { n: 1 }, error: null });
  });

  it("a load's failure is NOT cleared by a save that fails", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.fail(503);
    await expect(doc.load()).rejects.toThrow(/503/);
    server.fail(500);
    await doc.change((d) => ({ ...d, n: 1 }));
    expect(doc.get().error).toMatch(/500/);
    expect(doc.get().error).toMatch(/503/);
  });

  it("a change made while signed out clears the notice of what was lost, and says so", async () => {
    const { server, doc } = setup({ n: 5, tags: [] });
    await doc.load();
    server.signIn(null);
    await doc.change((d) => ({ ...d, n: 6 }));
    expect(doc.get().error).toBe("Signed out: one unsaved change was not saved.");
    let told = 0;
    doc.subscribe(() => told++);
    await doc.change((d) => ({ ...d, n: 7 }));
    expect(doc.get()).toMatchObject({ loaded: true, value: null, error: null });
    expect(told).toBe(1);
    await doc.change((d) => ({ ...d, n: 8 })); // nothing more to clear: no redraw
    expect(told).toBe(1);
  });

  describe("how often a change is run and checked", () => {
    /** A schema counting its checks, and a document of its own. */
    function counting(initial: unknown) {
      const server = fakeEnlace();
      server.write("prefs", initial);
      const count = { checks: 0, runs: 0 };
      const schema = {
        parse: (raw: unknown) => Schema.parse(raw),
        safeParse: (raw: unknown) => {
          count.checks++;
          return Schema.safeParse(raw);
        },
      };
      const doc = createUserDoc({ app: "notes", key: "prefs", schema, fetch: server.fetch });
      const add = (tag: string) =>
        doc.change((d) => {
          count.runs++;
          return { ...d, tags: [...d.tags, tag] };
        });
      return { server, doc, count, add };
    }

    it("checked once when made and once when sent, however many are waiting", async () => {
      const { server, doc, count, add } = counting({ n: 0, tags: [] });
      await doc.load();
      count.checks = 0;
      const N = 20;
      const saved = Array.from({ length: N }, (_, i) => add(`t${i}`));
      expect(count.checks).toBe(N);
      await Promise.all(saved);
      expect(count.checks).toBe(2 * N);
      expect((server.value("prefs") as Doc).tags).toHaveLength(N);
      expect(doc.get().value).toEqual(server.value("prefs"));
    });

    it("a save queued out of order, by a subscriber, saves nothing twice", async () => {
      const { server, doc, add } = counting({ n: 0, tags: [] });
      await doc.load();
      let asked = false;
      const saved: Promise<void>[] = [];
      doc.subscribe(() => {
        if (asked || !doc.get().value?.tags.includes("milk")) return;
        asked = true;
        saved.push(add("subscriber"));
      });
      server.holdWith(({ method }) => {
        if (method === "PUT" && saved.length === 1) saved.push(add("eggs"));
      });
      await add("milk");
      await Promise.all(saved);
      await doc.load(); // everything queued is done
      const { tags } = server.value("prefs") as Doc;
      expect([...tags].sort()).toEqual(["eggs", "milk", "subscriber"]);
      expect(doc.get().value).toEqual(server.value("prefs"));
    });

    it("a change that the newer copy makes unreadable takes no good change with it", async () => {
      const Short = z.object({ tags: z.array(z.string()).max(3).default([]) });
      const server = fakeEnlace();
      server.write("prefs", { tags: ["a"] });
      const doc = createUserDoc({ app: "notes", key: "prefs", schema: Short, fetch: server.fetch });
      const add = (...more: string[]) => doc.change((d) => ({ ...d, tags: [...d.tags, ...more] }));
      await doc.load();
      server.write("prefs", { tags: ["x", "y"] }); // another device
      const refreshed = doc.load();
      const saved = [add("b", "c")]; // readable on what is on screen, not on what is coming
      await refreshed;
      expect(doc.get()).toMatchObject({ value: { tags: ["x", "y"] } });
      expect(doc.get().error).toMatch(/cannot read/);
      saved.push(add("d"));
      await Promise.all(saved);
      expect((server.value("prefs") as { tags: string[] }).tags).toEqual(["x", "y", "d"]);
    });

    /** At most three tags, never `n: 1` with any; every value shown is kept in `shown`. */
    function picky(initial: unknown) {
      const Picky = z
        .object({ n: z.number().default(0), tags: z.array(z.string()).max(3).default([]) })
        .refine((d) => !(d.n === 1 && d.tags.length > 0));
      const server = fakeEnlace();
      server.write("prefs", initial);
      const doc = createUserDoc({ app: "notes", key: "prefs", schema: Picky, fetch: server.fetch });
      const shown: unknown[] = [];
      doc.subscribe(() => {
        const { value } = doc.get();
        if (value !== null) shown.push(value);
      });
      const readable = () => shown.filter((v) => !Picky.safeParse(v).success).length === 0;
      return { server, doc, readable };
    }

    it("a change that turns bad while it waits takes no later one with it", async () => {
      const { server, doc } = picky({ tags: [] });
      await doc.load();
      let n: unknown = 2;
      const saved = [doc.change((d) => ({ ...d, n: n as number }))];
      n = "oops";
      saved.push(doc.change((d) => ({ ...d, tags: [...d.tags, "good"] })));
      await Promise.all(saved);
      expect(server.value("prefs")).toMatchObject({ tags: ["good"] });
    });

    it("no unreadable copy is shown after a 412", async () => {
      const { server, doc, readable } = picky({ tags: ["a"] });
      await doc.load();
      server.write("prefs", { tags: ["x", "y"] }); // another device
      await Promise.all([
        doc.change((d) => ({ ...d, n: 5 })),
        doc.change((d) => ({ ...d, tags: [...d.tags, "b", "c"] })),
      ]);
      expect(readable()).toBe(true);
      expect(server.value("prefs")).toEqual({ n: 5, tags: ["x", "y"] });
    });

    it("no unreadable copy is shown after a save that failed", async () => {
      const { server, doc, readable } = picky({ tags: ["a", "b", "c"] });
      await doc.load();
      server.fail(500);
      await Promise.all([
        doc.change((d) => ({ ...d, tags: [] })),
        doc.change((d) => ({ ...d, tags: [...d.tags, "d"] })),
      ]);
      expect(readable()).toBe(true);
      expect(server.value("prefs")).toEqual({ tags: ["a", "b", "c"] });
    });

    it("no unreadable copy is shown when a subscriber's change is saved first", async () => {
      const { server, doc, readable } = picky({ n: 0, tags: [] });
      await doc.load();
      let step = 0;
      const saved: Promise<void>[] = [];
      doc.subscribe(() => {
        if (step++ > 0) return;
        saved.push(doc.change((d) => ({ ...d, n: d.tags.length > 0 ? 2 : 1 })));
      });
      saved.push(doc.change((d) => ({ ...d, tags: ["milk"] })));
      await Promise.all(saved);
      await doc.load();
      expect(readable()).toBe(true);
      expect(doc.get().value).toEqual(server.value("prefs"));
    });

    it("again on the newer copy after a 412, and none is lost", async () => {
      const { server, doc, add } = counting({ n: 0, tags: [] });
      await doc.load();
      server.write("prefs", { n: 7, tags: ["theirs"] });
      await Promise.all([add("a"), add("b"), add("c")]);
      expect(server.value("prefs")).toEqual({ n: 7, tags: ["theirs", "a", "b", "c"] });
      expect(doc.get()).toMatchObject({ value: server.value("prefs"), error: null });
    });

    it.each<[string, (d: Doc) => Doc]>([
      ["throws", () => { throw new Error("no"); }],
      ["gives an unreadable document", (d) => ({ ...d, n: "one" as unknown as number })],
    ])("a change that edits what it was given and then %s spoils nothing", async (_, end) => {
      const { server, doc, add } = counting({ n: 5, tags: ["keep"] });
      await doc.load();
      const saved = [add("a")];
      saved.push(
        doc.change((d) => {
          d.n = 666;
          d.tags.length = 0;
          return end(d);
        }),
      );
      expect(doc.get().value).toEqual({ n: 5, tags: ["keep", "a"] });
      expect(doc.get().error).not.toBeNull();
      saved.push(add("c"));
      await Promise.all(saved);
      expect(server.value("prefs")).toEqual({ n: 5, tags: ["keep", "a", "c"] });
      expect(doc.get().value).toEqual(server.value("prefs"));
    });

    it("the screen returns to what was sent when it is modified while on the wire", async () => {
      const { server, doc } = setup({ n: 0, tags: [] });
      await doc.load();
      server.holdWith(({ method }) => {
        if (method === "PUT") doc.get().value!.n = 9;
      });
      await doc.change((d) => ({ ...d, tags: ["a"] }));
      expect(server.value("prefs")).toEqual({ n: 0, tags: ["a"] });
      expect(doc.get().value).toEqual({ n: 0, tags: ["a"] });
    });

    it("what a page does in place to the shown document is not saved, and loses no change", async () => {
      const { server, doc, add } = counting({ n: 0, tags: ["c", "a"] });
      await doc.load();
      const saved = [add("b"), add("0")];
      doc.get().value!.tags.sort(); // for display
      saved.push(doc.change((d) => ({ ...d, n: 1 })));
      (doc.get().value as { n: unknown }).n = "one"; // not even readable
      await Promise.all(saved);
      expect(server.value("prefs")).toEqual({ n: 1, tags: ["c", "a", "b", "0"] });
      expect(doc.get()).toMatchObject({ value: server.value("prefs"), error: null });
    });
  });

  it("a save refused with 401 (signed out in another tab) takes the document off the screen", async () => {
    const { server, doc } = setup({ n: 5, tags: ["private"] });
    await doc.load();
    server.signIn(null);
    await Promise.all([doc.change((d) => ({ ...d, n: 6 })), doc.change((d) => ({ ...d, n: 7 }))]);
    expect(doc.get()).toMatchObject({ loaded: true, value: null, saving: false });
    expect(doc.get().error).toBe("Signed out: 2 unsaved changes were not saved.");
    expect(puts(server)).toHaveLength(1); // the queued one is not tried
  });

  it("a late 401 to the previous account's save does not touch the next account's document", async () => {
    const { server, doc } = setup({ n: 1, tags: [] });
    await doc.load();
    let release!: () => void;
    let arrived!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const putArrived = new Promise<void>((r) => (arrived = r));
    server.holdWith(async ({ method }) => {
      if (method !== "PUT") return;
      server.holdWith(null);
      arrived();
      await gate;
    });
    const old = doc.change((d) => ({ ...d, n: 2 }));
    await putArrived;
    server.signIn("bob@example.com");
    server.write("prefs", { n: 7, tags: ["bob"] });
    await doc.load({ reset: true });
    server.fail(401); // the answer to the save still on the wire
    const changed = vi.fn();
    doc.subscribe(changed);
    release();
    await old;
    expect(changed).not.toHaveBeenCalled();
    expect(doc.get()).toMatchObject({ loaded: true, value: { n: 7, tags: ["bob"] } });
  });

  it("a change ignored while the new account's document loads does not erase what was lost", async () => {
    const { doc } = setup({ n: 1, tags: [] });
    await doc.load();
    void doc.change((d) => ({ ...d, n: 2 }));
    const loading = doc.load({ reset: true });
    await doc.change((d) => ({ ...d, n: 3 }));
    await loading;
    expect(doc.get().error).toBe("The account changed: one unsaved change was not saved.");
  });

  it("an unreadable copy found by a save and by the refresh behind it is said once", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    server.write("prefs", { n: "newer" });
    await Promise.all([doc.change((d) => ({ ...d, n: 1 })), doc.load()]);
    expect(doc.get()).toMatchObject({ readOnly: true, error: DEFAULT_READ_ONLY_MESSAGE });
  });

  it("load({reset}) (another account) drops saves queued by the previous one", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    let release!: () => void;
    let arrived!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const putArrived = new Promise<void>((r) => (arrived = r));
    server.holdWith(async ({ method }) => {
      if (method === "PUT") {
        arrived();
        await gate;
      }
    });
    const first = doc.change((d) => ({ ...d, n: 1 })); // in flight
    const second = doc.change((d) => ({ ...d, n: 2 })); // queued
    await putArrived;
    server.holdWith(null);
    server.write("prefs", { n: 7, tags: ["other-account"] });
    await doc.load({ reset: true }); // another account: the new generation
    release();
    await first;
    await second;
    expect(puts(server)).toHaveLength(1); // the queued one never ran
    expect(doc.get().value).toEqual({ n: 7, tags: ["other-account"] }); // the late PUT is not adopted
  });

  it("a change that throws is dropped and does not wedge later saves", async () => {
    const { server, doc } = setup({ n: 0, tags: [] });
    await doc.load();
    await doc.change(() => {
      throw new Error("bad change");
    });
    expect(doc.get()).toMatchObject({ error: "bad change", saving: false });
    await doc.change((d) => ({ ...d, n: 4 }));
    expect(server.value("prefs")).toEqual({ n: 4, tags: [] });
    expect(doc.get().error).toBeNull();
  });

  it("a revoked share loads as no document, saying so", async () => {
    const server = fakeEnlace();
    const doc = createUserDoc({
      app: "notes",
      key: "prefs",
      schema: Schema,
      owner: "bob@example.com",
      fetch: server.fetch,
    });
    expect(await doc.load()).toBeNull();
    expect(doc.get().error).toMatch(/no longer shared/);
  });

  it("notifies subscribers, and stops after unsubscribing", async () => {
    const { doc } = setup({ n: 0, tags: [] });
    const seen: (Doc | null)[] = [];
    const stop = doc.subscribe(() => seen.push(doc.get().value));
    await doc.load();
    await doc.change((d) => ({ ...d, n: 1 }));
    stop();
    await doc.change((d) => ({ ...d, n: 2 }));
    expect(seen.at(-1)).toEqual({ n: 1, tags: [] });
  });
});
