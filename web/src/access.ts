// SPDX-License-Identifier: AGPL-3.0-only
// Every account uses the same console. An account without full access sees what the Controller scopes to
// its entries and is offered only what they allow; the Controller enforces each request regardless.
import { createContext } from "react";
import type { AccessScope, Data, Permission, Place, Session } from "./types";

export type Access = Pick<Session, "full_access" | "access">;
// No session, or one not loaded yet, may do nothing.
export const noAccess: Access = { full_access: false, access: [] };
export const sessionAccess = (session?: Session | null): Access => session ?? noAccess;
// The permission catalogue, read once after sign-in.
export const PermissionsContext = createContext<Permission[]>([]);

// The place of an object in a cluster: the cluster and its site, so site entries cover it too.
export const clusterPlace = (data: Pick<Data, "clusters">, clusterID: string): Place =>
  ({ cluster_id: clusterID, site_id: data.clusters.find(c => c.id === clusterID)?.site_id });

// An empty place matches global entries only.
const inScope = (scope: AccessScope, place: Place) => scope.global === true
  || Boolean(scope.site_id && scope.site_id === place.site_id) || Boolean(scope.cluster_id && scope.cluster_id === place.cluster_id);
export const covers = (access: Access, place: Place) => access.full_access || access.access.some(entry => inScope(entry.scope, place));
// Whether the account holds permission at place, or in any entry when no place is given.
// "full_access" names what only a full-access account may do.
export function allows(access: Access, permission: string, place?: Place) {
  const holding = { full_access: access.full_access, access: access.access.filter(entry => entry.permissions.includes(permission)) };
  return place ? covers(holding, place) : holding.full_access || holding.access.length > 0;
}
export const refusal = (what: string) => `You don't have permission to ${what}.`;

const pagePermissions: Record<string, string> = { apps: "app.read", accounts: "full_access", settings: "controller.update" };
// Page access uses the working cluster when one is selected. Updates needs a global entry.
export function pageAllowed(access: Access, page: string, working?: Place) {
  if (page === "backups") {
    const place = working?.cluster_id ? working : undefined;
    return ["backup.configure", "backup.run", "restore.new", "restore.overwrite", "snapshot.policy"]
      .some(permission => allows(access, permission, place));
  }
  const permission = pagePermissions[page];
  return !permission || allows(access, permission, page === "settings" ? {} : working?.cluster_id ? working : undefined);
}

export const canDeleteSite = (access: Access, id: string) =>
  allows(access, "site.manage", { site_id: id }) && allows(access, "cluster.delete", { site_id: id });

// Whether the account may act on a VM: the Controller VM also needs controller.appliance from a global entry.
export const vmAllows = (access: Access, permission: string, place: Place, protectedVM = false) =>
  allows(access, permission, place) && (!protectedVM || allows(access, "controller.appliance", {}));
