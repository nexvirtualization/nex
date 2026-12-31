// SPDX-License-Identifier: AGPL-3.0-only
// Frozen shared page and navigation contracts for the Controller UI.
import type { ShellContext } from "../shell-types";

export type RouteId =
  | "overview"
  | "workloads"
  | "vms"
  | "hosts"
  | "storage"
  | "networks"
  | "backups"
  | "apps"
  | "activity"
  | "settings";

export type DrawerKind =
  | "vm"
  | "host"
  | "storage"
  | "network"
  | "app"
  | "backup"
  | "cluster"
  | "site";

export type DrawerTarget = {
  kind: DrawerKind;
  id: string;
  clusterID?: string;
  tab?: string;
  section?: string;
};

export type ToastTone = "info" | "success" | "warning" | "error";

export type ToastAction = {
  label: string;
  onClick?: () => void;
  href?: string;
};

export type ToastMessage = {
  message: string;
  tone?: ToastTone;
  operationID?: string;
  /** Shown in place of the message once the operation succeeds. */
  done?: string;
  action?: ToastAction;
};

export type AttentionCondition = {
  tone: "ok" | "warn" | "bad" | "info" | "neutral";
  title: string;
  detail: string;
  href: string;
};

export type ControllerPageProps = {
  ctx: ShellContext;
  /** Selected cluster ID, or "" / "*" for all clusters. */
  clusterID: string;
  onSelectCluster: (clusterID: string) => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
  route: RouteId;
  routeParams: URLSearchParams;
  onNavigate: (route: RouteId, params?: Record<string, string>) => void;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
  onOpenConsole: (kind: "vm" | "host" | "app", id: string, clusterID?: string) => void;
  drawerTarget: DrawerTarget | null;
  onOpenDrawer: (target: DrawerTarget | null) => void;
  conditions: AttentionCondition[];
  onDismissCondition: (id: string) => void;
  onClearConditions: (clusterID: string) => void;
};
