/** tsup config for the no-bundler browser build: `npm run build:iife`. */
import { defineConfig } from "tsup";

export default defineConfig({
  entry: { "enlace-store.min": "src/iife.ts" },
  format: ["iife"],
  globalName: "EnlaceStore",
  target: "es2020",
  minify: true,
  dts: false,
  splitting: false,
  clean: false,
  outDir: "dist",
  // @zodal/store is an optional peer for ESM consumers; the IIFE is self-contained.
  noExternal: ["@zodal/store"],
  outExtension: () => ({ js: ".js" }),
});
