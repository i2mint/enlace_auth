/**
 * Entry point of the no-bundler browser build (`dist/enlace-store.min.js`).
 *
 * The IIFE defines one global, `EnlaceStore`, holding every public export of
 * the package: the client, `createUserDoc` and `createPersonalDoc` (from
 * `enlace-store`) and `createUserStoreProvider` with its helpers (from
 * `enlace-store/zodal`).
 * `@zodal/store`'s runtime pieces (`applyQuery`, `WriteConflict`) are bundled in.
 */
export * from "./index.js";
export { createUserStoreProvider, ItemNotFound, newId } from "./zodal.js";
export type { UserStoreProvider, UserStoreProviderOptions } from "./zodal.js";
