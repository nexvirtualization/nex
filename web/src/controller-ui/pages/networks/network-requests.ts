// SPDX-License-Identifier: AGPL-3.0-only
type Slot = "network" | "network-parent";
type Pending = { payload: string; id: string };

const inMemory = new Map<string, Partial<Record<Slot, Pending>>>();

function read(key: string): Partial<Record<Slot, Pending>> {
  const fallback = inMemory.get(key);
  if (fallback) return { ...fallback };
  try {
    return JSON.parse(sessionStorage.getItem(key) || "{}") || {};
  } catch {
    return {};
  }
}

export function networkRequests(account: string, clusterID: string) {
  const key = `nex-pending/${account}/${clusterID}`;
  return {
    get(slot: Slot) {
      const saved = read(key)[slot];
      return typeof saved?.payload === "string" && typeof saved.id === "string" ? saved : undefined;
    },
    set(slot: Slot, value?: Pending, expectedID?: string) {
      const requests = read(key);
      if (expectedID && requests[slot]?.id !== expectedID) return;
      if (value) requests[slot] = value;
      else delete requests[slot];
      try {
        if (Object.keys(requests).length) sessionStorage.setItem(key, JSON.stringify(requests));
        else sessionStorage.removeItem(key);
        inMemory.delete(key);
      } catch {
        inMemory.set(key, requests);
      }
    },
  };
}
