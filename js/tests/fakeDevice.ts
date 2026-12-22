import type { DeviceStorage } from "../src/index";

/** One device: entries shared by its tabs; a write in one tab fires `storage` in the others. */
export function fakeDevice(key: string) {
  const entries = new Map<string, string>();
  const tabs: DeviceStorage[] = [];
  const broken = { read: false, write: false, remove: false };
  function tab(): DeviceStorage {
    const tellOthers = (key: string) => {
      for (const other of tabs.filter((t) => t !== self)) {
        globalThis.dispatchEvent(Object.assign(new Event("storage"), { key, storageArea: other }));
      }
    };
    const self: DeviceStorage = {
      getItem(k) {
        if (broken.read) throw new Error("storage is blocked");
        return entries.get(k) ?? null;
      },
      setItem(k, v) {
        if (broken.write) throw new Error("the quota has been exceeded");
        entries.set(k, v);
        tellOthers(k);
      },
      removeItem(k) {
        if (broken.remove) throw new Error("storage is blocked");
        entries.delete(k);
        tellOthers(k);
      },
    };
    tabs.push(self);
    return self;
  }
  return {
    entries,
    broken,
    tab,
    put: (value: unknown) => entries.set(key, JSON.stringify({ value })),
    value: () => (entries.has(key) ? JSON.parse(entries.get(key)!).value : undefined),
  };
}

export type Device = ReturnType<typeof fakeDevice>;
