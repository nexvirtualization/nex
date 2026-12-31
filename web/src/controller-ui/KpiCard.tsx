// SPDX-License-Identifier: AGPL-3.0-only
import type { ReactNode } from "react";
import { Badge, Card, Group, Text, UnstyledButton } from "@mantine/core";
import { IconTrendDown, IconTrendUp } from "../icons";

export type KpiCardProps = {
  label: string;
  value: ReactNode;
  badge?: string;
  badgeColor?: string;
  delta?: string;
  deltaTone?: "positive" | "negative" | "neutral";
  deltaVariant?: "pill";
  caption?: string;
  onClick?: () => void;
};

export function KpiCard({
  label,
  value,
  badge,
  badgeColor = "nexBlue",
  delta,
  deltaTone = "neutral",
  deltaVariant,
  caption,
  onClick,
}: KpiCardProps) {
  const interactive = typeof onClick === "function";

  const deltaColor =
    deltaTone === "positive"
      ? "var(--nex-delta-positive)"
      : deltaTone === "negative"
        ? "var(--nex-delta-negative)"
        : "var(--nex-text-muted)";

  const body = (
    <>
      <Group justify="space-between" align="center" wrap="nowrap" gap={6} mb={10}>
        <Text className="nex-kpi-label" truncate>
          {label}
        </Text>
        {badge && (
          <Badge
            variant="filled"
            color={badgeColor}
            size="xs"
            radius="sm"
            style={{
              fontSize: 9.5,
              fontWeight: 700,
              letterSpacing: "0.04em",
              flexShrink: 0,
            }}
          >
            {badge}
          </Badge>
        )}
      </Group>

      <Group align={deltaVariant ? "center" : "baseline"} gap={8} wrap={deltaVariant ? "wrap" : "nowrap"}>
        <Text
          fz={22}
          fw={700}
          lh={1.1}
          style={{ color: "var(--nex-text)", whiteSpace: "nowrap" }}
        >
          {value}
        </Text>
        {delta && (deltaVariant ? (
          <Badge
            variant="light"
            color={deltaTone === "positive" ? "teal" : deltaTone === "negative" ? "red" : "gray"}
            size="sm"
            radius="sm"
            style={{ textTransform: "none", letterSpacing: 0 }}
          >
            {delta}
          </Badge>
        ) : (
          <Group gap={2} wrap="nowrap" align="center">
            <Text
              fz={11.5}
              fw={700}
              style={{ color: deltaColor, whiteSpace: "nowrap" }}
            >
              {delta}
            </Text>
            {deltaTone === "positive" && (
              <IconTrendUp size={13} style={{ color: deltaColor }} aria-hidden="true" />
            )}
            {deltaTone === "negative" && (
              <IconTrendDown size={13} style={{ color: deltaColor }} aria-hidden="true" />
            )}
          </Group>
        ))}
      </Group>

      {caption && (
        <Text
          size="11.5px"
          mt={8}
          lh={1.3}
          truncate
          style={{ color: "var(--nex-text-muted)" }}
        >
          {caption}
        </Text>
      )}
    </>
  );

  if (interactive) {
    return (
      <UnstyledButton
        type="button"
        className="nex-card nex-card-hover"
        onClick={onClick}
        style={{
          display: "block",
          width: "100%",
          textAlign: "left",
          padding: "var(--mantine-spacing-md)",
          cursor: "pointer",
        }}
      >
        {body}
      </UnstyledButton>
    );
  }

  return (
    <Card className="nex-card" radius="md" padding="md">
      {body}
    </Card>
  );
}
