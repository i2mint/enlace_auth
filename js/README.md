# enlace-store

The browser client for [enlace_auth](https://github.com/i2mint/enlace_auth)'s per-user store: each signed-in user's JSON documents at `/api/{app}/store/{key}`, for any enlace app with `user_store = true`.

```ts
import { z } from "zod";
import { createUserDoc } from "enlace-store";

const Prefs = z.looseObject({ theme: z.enum(["light", "dark"]).default("light") });
const prefs = createUserDoc({ app: "notes", key: "prefs", schema: Prefs });

await prefs.load();                                  // null when signed out
prefs.change((p) => ({ ...p, theme: "dark" }));      // on screen now, saved in the background
prefs.subscribe(() => render(prefs.get().value));
```

## What it takes care of

A change returns a new document and never modifies the one it is given (`(d) => ({ ...d, theme: "dark" })`, not `d.theme = "dark"`): that one may be on screen.

`createUserDoc` keeps one document in sync with the server, and gets the subtle parts right:

- **No lost updates.** Changes are functions (`doc => doc`). When another tab or device saved first, the server answers 412 with its newer copy, and the same function is re-applied to that copy and saved again. No merge UI is needed.
- **Optimistic, in order.** The page shows the confirmed copy with every pending change on top. Saves go one at a time, each starting from the copy the previous one confirmed. A failed save rolls the screen back and sets `error`, which stays until the next `change()` or `load()`, whatever the saves queued behind it do.
- **Never saves what it could not read back.** A change whose result your schema rejects is refused with `error`, and nothing is sent.
- **Never overwrites what it cannot read.** A stored document your schema rejects (written by a newer version of the page, or edited by hand) is shown as defaults, and the document goes `readOnly`: it is never saved over.
- **Refresh without losing anything.** `load()` again takes its turn after the saves already queued, reads the server's copy, and keeps every unsaved change on top of it (they re-apply).
- **One account's change never reaches another.** The server names whose store each reply comes from, and every write says which store it expects. When another account signs in (in another tab, say), this page's next write is refused instead of landing in that account's store. The page then reloads as the new account, and `error` says how many unsaved changes were dropped. A refresh that finds a new account does the same, and so does a sign-out, whether a refresh or a save finds it: the document leaves the screen. When the page itself knows the account changed, `load({ reset: true })` clears the old document from the screen at once.
- **A throwing change cannot wedge the queue.**

The state (`get()`) is `{loaded, value, saving, error, readOnly}`, and `subscribe(listener)` returns an unsubscribe function: the pair React's `useSyncExternalStore` and zustand both consume.

The schema can be any object with `parse` and `safeParse` (zod 3 or 4 fit as they are). `schema.parse({})` must give the empty document, so the schema owns the defaults.

**Use a loose schema, not a plain `z.object`**: `z.looseObject({...})` (`.passthrough()` in zod 3), at every level of the document. A plain `z.object` silently drops the fields it does not know, so a page still open from before an update would erase, at its next save, what the newer page added. A loose schema keeps those fields. A strict one (`z.strictObject`, `.strict()`) is safe too: the older page then shows the document read-only.

## A document for everyone: on the device, or in the account

For a public app where accounts are optional, `createPersonalDoc` keeps a visitor's document on the device and a signed-in person's in their account. It has the same `load`, `change`, `subscribe` and `get` as `createUserDoc` (which does all the account work), so the page is written once:

```ts
import { createPersonalDoc } from "enlace-store";

const Stars = z.looseObject({ ids: z.array(z.string()).default([]) });
const merge = (account, device) => ({
  ...device, ...account, ids: [...new Set([...account.ids, ...device.ids])],
});
const stars = createPersonalDoc({ app: "notes", key: "stars", schema: Stars, merge });

stars.subscribe(() => render(stars.get()));          // .where is "device" or "account"
await stars.load();                                  // again after a sign-in or a sign-out: load({ reset: true })
stars.change((s) => ({ ...s, ids: [...s.ids, "n1"] }));

// After a sign-in, when this device holds something the account does not:
if (stars.get().deviceCopy) showBanner({ add: stars.adoptDeviceCopy, notMine: stars.dismissDeviceCopy });
```

- **Where it lives** is decided at each `load()` by who answers. Signed out (401) or no platform there (local development, offline): the device. A platform that fails (5xx) does not say who is there: `load()` rejects, and `where` stays `null` on a first load. While `where` is `null`, changes are ignored.
- **On the device** the same rules hold as on the server: a copy the schema rejects is `readOnly` and never written over, a failed save (storage full or blocked) sets `error` and leaves the screen on what is stored, and another tab's change shows up. The entry is `enlace-store/device/{app}/{key}` in `localStorage` (`deviceDocKey(app, key)`; pass `storage` for another place), holding `{"value": <document>}`.
- **`adoptDeviceCopy()`** saves `merge(account, device)` as one change, and clears the device copy only once the server has confirmed it. It resolves to whether it was saved; when not, `error` says why and the copy is still there and still offered.
- **`dismissDeviceCopy()`** leaves the account alone and keeps the device copy. The same account is not asked again about that copy; another account is, and so is everyone once the copy changes.
- **`merge`** must not modify its arguments, and merging the same copy twice must give the same result (a union by id, not a sum): it runs again after a conflict, and to see whether the device holds anything new. Start it from `{ ...device, ...account }`, so that fields this page does not know are kept from both sides.

**Privacy.** A device may be shared, so its copy is never assumed to belong to whoever signs in: it enters an account only when the page calls `adoptDeviceCopy()`, and the page should ask first, in words that fit a shared computer ("Add the 3 stars saved on this device to your account?"). Nothing of the account's document is written to the device, and after a sign-out the page is back on the device copy. Two things do stay on the device: a visitor's own document, readable by anyone who uses that browser, and, after a dismissal, the server's opaque tag of the account that declined (never an address). A signed-in person who opens the page offline is shown the device copy, with `error` saying the account could not be reached.

Create the document once per page, not in a component: it listens to `storage` events for as long as the page lives.

## An app that has its own state store: the keeper

When the app's state already lives in a store (zustand, or anything with `getState`, `setState` and `subscribe`), `createKeeper` keeps that store and one personal document the same. The components go on reading and writing the store, and nothing else in the app talks to the network. It needs no state library itself.

```ts
import { createKeeper } from "enlace-store";

const keeper = createKeeper({
  app: "notes", key: "stars", schema: Stars, merge,   // as for createPersonalDoc
  store: useApp,                                      // the zustand store itself
  read: (state) => ({ ids: state.starIds }),          // the part of the state that is kept
  write: (doc) => ({ starIds: doc.ids }),             // and back, every key `read` looks at
});
void keeper.open();                                   // made at module level: one for each document, and no two for one part of the state

keeper.subscribe(() => renderStatus(keeper.get()));   // {where, ready, saving, problem, reason, offer, canSignIn, visit}
```

It takes care of what an app otherwise finds out by losing somebody's work:

- **Edits wait in the store until they are saved.** An account's are saved two seconds after the last one, a visitor's a quarter of a second after. What is typed while a save runs is saved next, and a save that failed is tried again (`problem: "failed"`) with the edit still on screen. An edit is saved as what it changed, put onto the copy the server holds by then, so another tab's or device's work stays. An edit that was saved though its answer never came is not made twice, one that was not saved is not taken for saved because another device made the same, and one that is still on its way cannot arrive after what was saved since: every save has an id, and the server says which ones it stored (`X-Saves`). With an `enlace_auth` that does not say it (0.1.101 and before), the page compares the documents instead, which is right but for rare cases.
- **Give the items of a list an `id`** (`{ id, title }`). Each is then one thing, whatever it says: two devices that edit the same item leave one, not two. In a list of anything else, an item that was edited counts as one taken out and one put in.
- **Before the document has been read** (`ready` is false) the store is empty because nothing was read. What is added then goes through `merge`, where what was saved wins; an emptied list or an overwritten text is not replayed.
- **When the page goes away** what is waiting is saved at once, by a request that outlives the page. Browsers allow that up to 64 KB, all such requests together; a larger document is sent all the same, and may not arrive. What was typed while another save was on its way is not sent, since it has to wait for that one: to be sure, ask before leaving (`beforeunload`) while `saving` is true or `problem` is set.
- **When the sign-in ends under an edit**, the edit stays on screen and `problem` is `"signed-out"`. The same person signing in again gets it saved, in another tab: the edit is only on this page, so open the sign-in page with `target="_blank"`. Anybody else gets their own document, and nothing of the last person's is saved to it, nor written to the device.
- **When somebody else's document comes on screen, `visit` changes.** Drop then what belongs to the last person: an Undo that is offered, text typed in a form (in React, `key={visit}` on the page does it).
- **When nobody answers at the first read**, the page works as for a visitor, on the device, and asks again by itself (`problem: "unreachable"`). If somebody turns out to be signed in, what was done meanwhile is offered to them (`offer`).
- **`canSignIn`** is false when no platform is behind the page (local development), so a sign-in link shows only where it works.
- **A document larger than the account holds** (1 MB; `maxBytes`) is not sent, and `problem` is `"too-large"` until it is edited. It is measured as the server does (`storedSize`): a letter outside ASCII counts as six bytes.

What it offers to the page:

- `undoable(edit)` makes an edit that takes something away and returns its undo, which puts back what that edit removed and leaves alone what came since, here or in another tab. It is `null` before the document has been read, and after `close()`: do not offer a reset then. An undo made before `close()` still works, and is saved.
- `signOut()` saves what is waiting, signs out and takes the document off the screen. It answers `"unsaved"`, having done nothing, when that would lose an edit: ask, then `signOut({ force: true })`. It is for the whole page: every other keeper is saved first and emptied after, also one that is closed. When nothing on screen says why it answers `"unsaved"`, look at `get().problem` of the others. Keep the page from being edited until it answers: what is typed while the request is on its way is gone.
- `close()`, when the page that shows the document is left, saves and stops keeping. The app may then empty that part of its state; what it puts there is not saved. `open()` puts the document back as it was, then reads: an app with a sign-out of its own should call `signOut()` for it, or the last person's document is on screen until that read answers.
- `offer`, `deviceCopy()`, `addDeviceCopy()` and `dismissDeviceCopy()` are the hand-over of `createPersonalDoc`.
- `startAgain()` is the way out of a copy on this device that cannot be read (`problem: "damaged"`), and does nothing otherwise. It returns the text the copy held, so the page can still give it to the person.
- `carryOver: { key, read }` brings over, once, what an earlier version of the app kept under another key of the browser's storage. The old entry stays as it is. Coming from zustand's `persist`, read its entry this way and take `persist` out: the first read replaces what the store starts with.
- `rebase` replaces the default way of putting an edit onto a newer copy (`rebaseJson`: key by key, and lists item by item), for a counter, say.

With a large document, let `read` hand over the state's own lists and objects rather than build new ones (`state.items`, not `state.items.map(...)`): it runs at every change of the store, and two that are the same object need no comparing.

## A collection: the zodal provider

For many items under one key prefix, `enlace-store/zodal` gives a [zodal](https://github.com/i2mint/zodal) `DataProvider` (it needs `@zodal/store` installed):

```ts
import { createUserStoreProvider } from "enlace-store/zodal";

const notes = createUserStoreProvider<Note>({ app: "notes", prefix: "note/", schema: Note });
await notes.create({ title: "first" });               // stored at note/<uuid>, If-None-Match: *
await notes.update(id, { title: "edited" });          // If-Match; re-merged after a 412
const { data, total } = await notes.getList({ search: "first", sort: [{ id: "title", desc: false }] });
```

Listing reads the whole prefix in one request and filters, searches, sorts and pages in the browser with zodal's `applyQuery`. When the server returns only part of the collection (its per-listing item cap), the provider warns on the console and calls `onTruncated`, and `total` counts only what came back. The ETag is exposed as zodal's version (`getVersioned`, `updateIfVersion`, `deleteIfVersion`), for callers who would rather get a `WriteConflict` than have their change re-applied. Items the schema rejects are left out of lists, and are never written over. Here too, use a loose schema (or a strict one), so that an update keeps the fields a newer page added.

Writes name the account whose store the view last read. When another account signs in (in another tab, say), a write from a form drawn for the old one, or a `getOne` that finds the new account's store, is refused with `OwnerChanged` (exported from `enlace-store/zodal`) instead of touching the new account's data. To recover, call `getList()` again: writes then follow the new account. List before the first write: `create` and `deleteIfVersion` made before any read has answered are not guarded, and the other writes only from their own first read on.

**A record kept per account on the device** (which local items were already copied up, say) needs a key that says whose it is. `await notes.ownerReady()` asks the server: an opaque tag, never an address, one per account, app and store. When another account signed in since the last listing it rejects with `OwnerChanged` rather than give either one's key. `notes.owner()` is the same tag as the page last saw it, without asking; check it before each write, because a listing made meanwhile moves the page to the new account's store:

```ts
const who = await notes.ownerReady();
if (who !== null) {                       // null: the reply did not say; keep no record
  const done = readRecord(who);           // yours: a Set kept in localStorage[`copied/${who}`]
  for (const item of localItems) {
    if (done.has(item.id)) continue;
    let there = true;                     // already there, maybe edited since: leave it
    try {
      await notes.getOne(item.id);
    } catch (e) {
      if (!(e instanceof ItemNotFound)) throw e;   // exported by enlace-store/zodal
      there = false;
    }
    if (notes.owner() !== who) break;     // after the read, right before the write
    if (!there) await notes.create(item);
    saveRecord(who, done.add(item.id));
  }
}
```

Make what the record guards safe to repeat, as above: the tag changes if the server's signing key is rotated, and the record is then empty (an item deleted from the account since is then copied again). An `upsert` in that loop would put the old local copy back over newer edits.

## The routes themselves

`createStoreClient({ app })` is the layer both build on: `get(key)`, `put(key, value, { ifMatch | ifNoneMatch: "*" })`, `remove(key)` and `list(prefix)`. A lost conditional write rejects with `PreconditionFailed`, whose `current` holds the server's `{value, etag}`. Any other refusal rejects with `StoreError`, which carries the `status` and the server's `detail`. Test for them with `isPreconditionFailed` and `isStoreError`, which also recognise errors from the CommonJS build of the other entry point.

Keys are checked before any request is sent (`checkKey`), with the server's rules plus one more: no empty, `.` or `..` segment. Browsers resolve dot segments in a URL before sending it, so an unchecked `../other/store/k` would leave the store with the CSRF token attached. A key built from user input is therefore safe to pass.

**Which write was that?** An ETag says what a value is, not who wrote it, nor whether it was something else in between. When that matters (a `put` whose answer was lost, say), give the write an id: `read(key)` returns the ids of the last writes in `saves`, and `put(key, value, { ifMatch, saveId: newSaveId(), after: saves[saves.length - 1] })` is stored only if that write is still the last. In a later `saves`, the id is there: it was stored. The `after` is there and the id is not: it was not, and once `after` is no longer the last it never will be. Neither is there, or the list is empty: the server does not know. Send them only to a server that says `saves`. `createKeeper` does all of this; the other two document functions send the ids, and drop an edit whose answer was lost with an error, as they always did. (An edit taken back while its save is in doubt makes `createKeeper` save once more, which can store a document of defaults for somebody who had none.)

The version of a value is the `etag` in the response body, not the `ETag` header, because a compressing proxy may rewrite the header.

## Options every entry point shares

| Option | Default | What for |
|---|---|---|
| `owner` | the signed-in user | (Not for `createPersonalDoc`, nor `createKeeper`.) Work on a store someone shared with you (`?owner=`); a revoked share reads as `no_access`. |
| `fetch` | the global `fetch` | Tests, or a fetch that adds headers. |
| `csrf` | reads `GET /auth/csrf` once, refreshes once on a 403 | Another token source (enlace's double-submit CSRF). |
| `client` | built from the options above | Share one client between several documents. |

## Testing

`npm test` runs the unit tests against an in-memory copy of the server's routes, plus zodal's own `providerContract` cases for the provider. To run the same client against a real enlace gateway, start one with `python js/scripts/live_server.py` (from the repo root, with `enlace_auth` installed) and set `ENLACE_STORE_LIVE_URL` to the URL it prints.

## No bundler: vendor one file

For a plain page with classic `<script>` tags there is a self-contained browser build. `npm run build:iife` writes `dist/enlace-store.min.js` (about 30 KB, 12 KB gzipped, ES2020), an IIFE that defines the global `EnlaceStore` with every export of `enlace-store` and `enlace-store/zodal` (`createStoreClient`, `createUserDoc`, `createPersonalDoc`, `createKeeper`, `createUserStoreProvider`, `OwnerChanged`, ...). `@zodal/store`'s `applyQuery` and `WriteConflict` are bundled in, so nothing else needs loading.

```html
<script src="vendor/enlace-store.min.js"></script>
<script>
  const notes = EnlaceStore.createUserStoreProvider({ app: "notes", prefix: "note/" });
</script>
```

The file is not committed: build it here and copy it into your app, noting the source commit next to it. ESM and CommonJS consumers are unaffected.
