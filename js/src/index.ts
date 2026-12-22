/**
 * enlace-store: the browser client for enlace_auth's per-user store.
 *
 * - {@link createUserDoc}: one JSON document, validated by your schema, with
 *   optimistic changes saved in order and re-applied after a conflict.
 * - {@link createPersonalDoc}: the same document for an app where accounts are
 *   optional: on the device for a visitor, in the account once signed in, with an
 *   explicit hand-over between the two.
 * - {@link createKeeper}: keeps an app's own state store (zustand, or anything with
 *   `getState`, `setState` and `subscribe`) and one such document the same.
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
  isOwnerChanged,
  isPreconditionFailed,
  isStoreError,
  MAX_KEY_LENGTH,
  newSaveId,
  NO_ACCESS,
  OWNER_HEADER,
  OwnerChanged,
  NO_KEY,
  PreconditionFailed,
  SAVES_HEADER,
  StoreError,
} from "./client.js";
export type {
  CsrfSource,
  FetchLike,
  Read,
  Saves,
  StoreClient,
  StoreClientOptions,
  Stored,
  WriteConditions,
} from "./client.js";
export { rebaseJson, sameJson, storedSize } from "./json.js";
export { createKeeper } from "./keeper.js";
export type { Keeper, KeeperOptions, KeeperProblem, KeeperState, KeptStore, SignedOut } from "./keeper.js";
export { createPersonalDoc, deviceDocKey } from "./personalDoc.js";
export type {
  DeviceStorage,
  PersonalDoc,
  PersonalDocOptions,
  PersonalDocState,
} from "./personalDoc.js";
export { createUserDoc, DEFAULT_READ_ONLY_MESSAGE } from "./userDoc.js";
export type {
  Change,
  DocSchema,
  LoadOptions,
  UserDoc,
  UserDocOptions,
  UserDocState,
} from "./userDoc.js";
