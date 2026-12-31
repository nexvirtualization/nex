// SPDX-License-Identifier: AGPL-3.0-only
// Frozen public barrel for the Controller UI foundation.
export type {
  AttentionCondition,
  DrawerKind,
  DrawerTarget,
  ControllerPageProps,
  RouteId,
  ToastAction,
  ToastMessage,
  ToastTone,
} from "./page-types";

export {
  nexBlue,
  nexCssVariablesResolver,
  nexTheme,
  pastelCoral,
  pastelMint,
} from "./theme";

export { NexBrandMark } from "./NexBrandMark";
export { StatusBadge, statusColor, statusTone, type StatusTone } from "./StatusBadge";
export { ConfirmModal } from "./ConfirmModal";
export { InlineAlert, type InlineAlertProps, type InlineAlertTone } from "./InlineAlert";
export { KpiCard } from "./KpiCard";
export { MetricStrip, type MetricStripAccent, type MetricStripItem } from "./MetricStrip";
export { EmptyOrStaleState } from "./EmptyOrStaleState";
export {
  DrawerTitleRename,
  type DrawerRenameBase,
  type DrawerTitleRenameProps,
} from "./DrawerTitleRename";
export { ResizableDrawer, type ResizableDrawerProps } from "./ResizableDrawer";
export {
  ClusterTelemetryChart,
  HostLoadBarChart,
  MetricAreaChart,
  WorkloadDonutChart,
  type DonutSegment,
  type MetricSeries,
  type StackedBarItem,
  type TelemetryPoint,
} from "./charts";
