// SPDX-License-Identifier: AGPL-3.0-only
// Compact themed wrapper around Alert for consistent error/warn/info/ok banners.
import type { ReactNode } from "react";
import { Alert, type AlertProps } from "@mantine/core";
import { IconInformation, IconSuccess, IconWarning } from "../icons";

export type InlineAlertTone = "error" | "warn" | "info" | "ok";

export type InlineAlertProps = Omit<AlertProps, "children"> & {
  tone?: InlineAlertTone;
  children?: ReactNode;
};

const TONE_COLOR: Record<InlineAlertTone, string> = {
  error: "red",
  warn: "orange",
  info: "nexBlue",
  ok: "teal",
};

function defaultIcon(tone: InlineAlertTone): ReactNode {
  if (tone === "ok") return <IconSuccess size={16} aria-hidden="true" />;
  if (tone === "info") return <IconInformation size={16} aria-hidden="true" />;
  return <IconWarning size={16} aria-hidden="true" />;
}

export function InlineAlert({
  tone = "error",
  color,
  variant = "light",
  radius = "md",
  icon,
  role,
  children,
  ...rest
}: InlineAlertProps) {
  return (
    <Alert
      color={color ?? TONE_COLOR[tone]}
      variant={variant}
      radius={radius}
      icon={icon === undefined ? defaultIcon(tone) : icon}
      role={role ?? (tone === "error" ? "alert" : undefined)}
      {...rest}
    >
      {children}
    </Alert>
  );
}
