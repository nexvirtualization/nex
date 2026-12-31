// SPDX-License-Identifier: AGPL-3.0-only
import type { RecoveryRepository } from "../../../types";

// Recovery selects storage by repository ID. Core reports a ZFS repository several hosts share an
// ID of once per host, so its hosts are one choice.
export type RecoveryStorage = {
  id: string;
  name: string;
  kind: string;
  hosts: RecoveryRepository[];
  usableHosts: number;
};

export function usableRecord(repository: RecoveryRepository): boolean {
  return repository.record === "ok" || repository.record === "stale";
}

// A readable record that names no VM waiting to be recovered, such as the one an import has just written.
export function emptyRecord(repository: RecoveryRepository): boolean {
  return repository.record === "ok" && repository.vms === 0;
}

export function recoveryStorage(repositories: RecoveryRepository[]): RecoveryStorage[] {
  const byID = new Map<string, RecoveryStorage>();
  for (const repository of repositories) {
    const { id, name, kind } = repository;
    const storage = byID.get(id) ?? { id, name, kind, hosts: [], usableHosts: 0 };
    storage.hosts.push(repository);
    if (usableRecord(repository)) storage.usableHosts++;
    byID.set(id, storage);
  }
  return [...byID.values()];
}

export function usableStorageIDs(repositories: RecoveryRepository[]): string[] {
  return recoveryStorage(repositories)
    .filter((storage) => storage.usableHosts > 0)
    .map((storage) => storage.id);
}
