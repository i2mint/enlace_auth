import { describe, expect, it } from "vitest";

import { rebaseJson, sameJson, storedSize } from "../src/index";

describe("sameJson", () => {
  it.each([
    [{ a: 1, b: [1, { c: 2 }] }, { b: [1, { c: 2 }], a: 1 }],
    [{ a: 1, b: undefined }, { a: 1 }],
    [NaN, null],
    [NaN, NaN],
    [new Date(0), new Date(0)],
    [new Date(0), "1970-01-01T00:00:00.000Z"],
    [[undefined], [null]],
  ])("%j is the same as %j", (a, b) => {
    expect(sameJson(a, b)).toBe(true);
    expect(sameJson({ x: [a] }, { x: [b] })).toBe(true);
  });

  it.each([
    [{ a: 1 }, { a: 2 }],
    [{ a: 1 }, { a: 1, b: null }],
    [[1, 2], [2, 1]],
    [[], {}],
    [{}, null],
    [new Date(0), new Date(1)],
    [{ toString: 1 }, {}],
    [1, "1"],
  ])("%j is not the same as %j", (a, b) => {
    expect(sameJson(a, b)).toBe(false);
    expect(sameJson(b, a)).toBe(false);
  });
});

/** An item with an id. */
const t = (id: number, title = "") => ({ id, title });

describe("rebaseJson", () => {
  it.each([
    ["nothing edited: held as it is", { a: 1, new: 2 }, { a: 0 }, { a: 0 }, { a: 1, new: 2 }],
    ["held not changed: the edit", { a: 0 }, { a: 0 }, { a: 5 }, { a: 5 }],
    ["different keys: both", { a: 1, b: 0 }, { a: 0, b: 0 }, { a: 0, b: 5 }, { a: 1, b: 5 }],
    ["the same text: the edit", { t: "theirs" }, { t: "" }, { t: "mine" }, { t: "mine" }],
    ["a key taken out", { a: 1, b: 2, c: 3 }, { a: 1, b: 2 }, { a: 1 }, { a: 1, c: 3 }],
    ["a key put in", { a: 1 }, {}, { b: 2 }, { a: 1, b: 2 }],
    ["an unknown field stays", { a: 1, later: [1] }, { a: 1 }, { a: 2 }, { a: 2, later: [1] }],
    ["a list: out and in", { l: [1, 2, 9] }, { l: [1, 2] }, { l: [2, 3] }, { l: [2, 9, 3] }],
    ["added by both: once", { l: [1, 3] }, { l: [1] }, { l: [1, 3, 4] }, { l: [1, 3, 4] }],
    ["one of two equal items", [1, 1], [1, 1, 2], [1, 2], [1]],
    ["a second of the same", [1, 7], [1], [1, 1], [1, 7, 1]],
    ["one of two, that somebody else took out", [1], [1, 1], [1], [1]],
    ["emptied: what came since stays", { l: [1, 2, 3] }, { l: [1, 2] }, { l: [] }, { l: [3] }],
    // Items with an id of their own: each is one thing, whatever it says.
    ["an item edited here, another there", [t(1, "x"), t(2, "B")], [t(1), t(2)], [t(1, "A"), t(2)], [t(1, "A"), t(2, "B")]],
    ["the same one edited by both: once", [t(1, "x"), t(2)], [t(1), t(2)], [t(1, "y"), t(2)], [t(1, "y"), t(2)]],
    ["two fields of one", [{ id: 1, a: 1, b: 0 }], [{ id: 1, a: 0, b: 0 }], [{ id: 1, a: 0, b: 1 }], [{ id: 1, a: 1, b: 1 }]],
    ["taken out here, edited there: out", [t(1, "x"), t(2)], [t(1), t(2)], [t(2)], [t(2)]],
    ["edited here, taken out there: stays", [t(2)], [t(1), t(2)], [t(1, "x"), t(2)], [t(1, "x"), t(2)]],
    ["taken out there, left alone here: out", [t(2)], [t(1), t(2), t(3)], [t(1), t(2)], [t(2)]],
    ["one put in at the front, one at the end", [t(1), t(9)], [t(1)], [t(3), t(1)], [t(3), t(1), t(9)]],
    ["one put in between", [t(1), t(2), t(9)], [t(1), t(2)], [t(1), t(3), t(2)], [t(1), t(3), t(2), t(9)]],
    ["moved here, one put in there", [t(1), t(9), t(2)], [t(1), t(2)], [t(2), t(1)], [t(2), t(1), t(9)]],
    ["put in by both under one id", [t(1, "x")], [], [t(1, "y")], [t(1, "y")]],
    ["two with one id: told apart by what they say", [t(1), t(1, "x"), t(9)], [t(1), t(1, "x")], [t(1)], [t(1), t(9)]],
    ["two with one id, both kept", [t(1), t(1, "x"), t(9)], [t(1), t(1, "x")], [t(1), t(1, "x"), t(3)], [t(1), t(1, "x"), t(9), t(3)]],
    ["a date is one value", { d: new Date(1) }, { d: new Date(0) }, { d: new Date(2) }, { d: new Date(2) }],
  ])("%s", (_, held, from, to, expected) => {
    const once = rebaseJson<unknown>(held, from, to);
    expect(once).toEqual(expected);
    expect(sameJson(rebaseJson<unknown>(once, from, to), once)).toBe(true);
  });

  it("gives the same twice, and has each side's work, for any lists of items with an id", () => {
    let seed = 7;
    const next = (n: number) => ((seed = (seed * 1664525 + 1013904223) >>> 0), Math.floor((seed / 2 ** 32) * n));
    const some = (from: ReturnType<typeof t>[]) => {
      const list = [...from];
      for (let i = next(5); i > 0; i--) {
        const at = next(list.length + 1);
        const act = next(4);
        if (act === 0) list.splice(at, 1);
        else if (act === 1 && list[at]) list[at] = t(list[at].id, String(next(1e6)));
        else if (act === 2 && list[at]) list.push(...list.splice(at, 1));
        else list.splice(at, 0, t(100 + next(1e6)));
      }
      return list;
    };
    for (let run = 0; run < 2_000; run++) {
      const from = [1, 2, 3, 4].slice(0, next(5)).map((id) => t(id));
      const [held, to] = [some(from), some(from)];
      const once = rebaseJson(held, from, to);
      expect(rebaseJson(once, from, to)).toEqual(once);
      const ids = once.map((x) => x.id);
      expect(new Set(ids).size).toBe(ids.length);
      for (const x of to) if (!sameJson(x, from.find((y) => y.id === x.id))) expect(once).toContainEqual(x);
      for (const x of held) if (!from.some((y) => y.id === x.id)) expect(once).toContainEqual(x);
      for (const x of from) if (!to.some((y) => y.id === x.id)) expect(ids).not.toContain(x.id);
    }
  });

  it("does not modify what it is given", () => {
    const [held, from, to] = [{ l: [1, { a: 1 }] }, { l: [1] }, { l: [2] }];
    const before = JSON.stringify([held, from, to]);
    rebaseJson<unknown>(held, from, to);
    expect(JSON.stringify([held, from, to])).toBe(before);
  });
});

describe("storedSize", () => {
  // Written by Python: [[v, len(json.dumps(v))] for v in …]
  const PYTHON = String.raw`[[null, 4], [true, 4], ["", 2], ["\u00e9", 8], ["\u2603 \ud83d\ude00", 21],
    ["a\"b,c: d\\", 13], ["\n\t\u0001\u007f\u2028", 24],
    [{"a": [1, 2, {"b": "x, y: z"}], "c": {}}, 40], [[], 2], [[[]], 4], [1.5, 3],
    [{"\u00e9": "\\\""}, 18], ["/", 3]]`;
  it.each(JSON.parse(PYTHON) as [unknown, number][])("%j is what Python counts", (value, size) => {
    expect(storedSize(value)).toBe(size);
  });
});
