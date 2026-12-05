/**
 * enlace-store: the browser client for enlace_auth's per-user store.
 *
 * - {@link createUserDoc}: one JSON document, validated by your schema, with
 *   optimistic changes saved in order and re-applied after a conflict.
 * - {@link createStoreClient}: the routes themselves (get, put, remove, list),
 *   with conditional writes and the CSRF header.
 * - `enlace-store/zodal`: `createUserStoreProvider`, a zodal `DataProvider` over
 *   one key prefix (needs `@zodal/store`).
 */
export {
  checkKey,
  createStoreClient,
  CSRF_FAILED,
  csrfFromEndpoint,
  isPreconditionFailed,
  isStoreError,
  MAX_KEY_LENGTH,
  NO_ACCESS,
  NO_KEY,
  PreconditionFailed,
  StoreError,
} from "./client.js";
export type {
  CsrfSource,
  FetchLike,
  StoreClient,
  StoreClientOptions,
  Stored,
  WriteConditions,
} from "./client.js";
export { createUserDoc, DEFAULT_READ_ONLY_MESSAGE } from "./userDoc.js";
export type { Change, DocSchema, UserDoc, UserDocOptions, UserDocState } from "./userDoc.js";
