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
    ["a date is one value", { d: new Date(1) }, { d: new Date(0) }, { d: new Date(2) }, { d: new Date(2) }],
  ])("%s", (_, held, from, to, expected) => {
    const once = rebaseJson<unknown>(held, from, to);
    expect(once).toEqual(expected);
    expect(sameJson(rebaseJson<unknown>(once, from, to), once)).toBe(true);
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
