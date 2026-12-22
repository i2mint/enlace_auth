import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { beforeAll, describe, expect, it } from "vitest";

const FILE = fileURLToPath(new URL("../dist/enlace-store.min.js", import.meta.url));

describe("no-bundler IIFE build", () => {
  beforeAll(() => {
    if (!existsSync(FILE)) {
      execFileSync("npm", ["run", "build:iife"], { cwd: fileURLToPath(new URL("..", import.meta.url)), stdio: "ignore" });
    }
  });

  it("defines the EnlaceStore global in a fresh context, with no imports", () => {
    const fetch = async () => new Response("{}", { status: 404 });
    const ctx: any = vm.createContext({ fetch, Response, Headers, URL, console });
    vm.runInContext(readFileSync(FILE, "utf8"), ctx);
    const E = ctx.EnlaceStore;
    for (const name of ["createStoreClient", "createUserDoc", "createPersonalDoc", "createKeeper", "createUserStoreProvider", "OwnerChanged"]) {
      expect(E[name], name).toBeDefined();
    }
    const p = E.createUserStoreProvider({ app: "x", prefix: "p/" });
    for (const m of ["getList", "create", "update", "delete"]) {
      expect(typeof p[m], m).toBe("function");
    }
  });
});
