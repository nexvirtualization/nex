// SPDX-License-Identifier: AGPL-3.0-only
// Shared charts for Controller telemetry and workload views.
import { AreaChart, BarChart, DonutChart } from "@mantine/charts";
import { Box, Center, Stack, Text, useComputedColorScheme } from "@mantine/core";

export type TelemetryPoint = {
  label: string;
  cpu: number | null;
  memory: number | null;
};

export type ClusterTelemetryChartProps = {
  data: TelemetryPoint[];
  height?: number;
  primaryLabel?: string;
  secondaryLabel?: string;
  emptyMessage?: string;
};

export type DonutSegment = {
  name: string;
  value: number;
  color: string;
};

export type WorkloadDonutChartProps = {
  data: DonutSegment[];
  totalLabel?: string;
  totalValue?: string | number;
  size?: number;
  activeSegment?: string | null;
  onActiveSegmentChange?: (name: string | null) => void;
};

export type StackedBarItem = {
  label: string;
  primary: number | null;
  secondary: number | null;
};

export type HostLoadBarChartProps = {
  data: StackedBarItem[];
  primaryLabel?: string;
  secondaryLabel?: string;
  height?: number;
  unit?: string;
  grouped?: boolean;
};

export type MetricSeries = {
  name: string;
  label?: string;
  color: string;
};

export type MetricAreaChartProps = {
  data: Record<string, string | number | null | undefined>[];
  dataKey?: string;
  series: MetricSeries[];
  unit?: string;
  height?: number;
  live?: boolean;
  // For a short chart whose heading names its lines: these marks on the scale, few times and no legend.
  marks?: number[];
  valueFormatter?: (value: number) => string;
  emptyMessage?: string;
};

function EmptyChartState({ height, message }: { height: number; message: string }) {
  return (
    <Center h={height} px="md">
      <Text size="xs" ta="center" style={{ color: "var(--nex-text-muted)" }}>
        {message}
      </Text>
    </Center>
  );
}

const overviewLegendStyles = {
  legend: { justifyContent: "center", flexWrap: "wrap" },
  legendItemName: { fontSize: 11, color: "var(--nex-chart-text)" },
  legendItemColor: { width: 8, height: 8 },
} as const;

export function ClusterTelemetryChart({
  data,
  height = 224,
  primaryLabel = "CPU utilization",
  secondaryLabel = "Memory utilization",
  emptyMessage = "No cluster telemetry samples available yet.",
}: ClusterTelemetryChartProps) {
  if (!data.some((point) => point.cpu !== null || point.memory !== null)) {
    return <EmptyChartState height={height} message={emptyMessage} />;
  }

  return (
    <AreaChart
      h={height}
      style={{ flex: 1, minHeight: height }}
      data={data}
      dataKey="label"
      series={[
        { name: "memory", label: secondaryLabel, color: "var(--nex-chart-memory)", strokeDasharray: "6 3" },
        { name: "cpu", label: primaryLabel, color: "var(--nex-chart-cpu)" },
      ]}
      curveType="monotone"
      withGradient
      fillOpacity={0.32}
      strokeWidth={2.25}
      withDots
      dotProps={{ r: data.length <= 24 ? 2.75 : 1.5 }}
      activeDotProps={{ fill: "var(--nex-surface)" }}
      connectNulls={false}
      withLegend
      legendProps={{ verticalAlign: "bottom", height: 32 }}
      styles={overviewLegendStyles}
      areaChartProps={{ accessibilityLayer: true, margin: { top: 8, right: 14 } }}
      gridAxis="x"
      strokeDasharray="0"
      tickLine="none"
      unit="%"
      yAxisProps={{ domain: [0, 100], width: 50 }}
      xAxisProps={{ padding: data.length === 1 ? { left: 20, right: 20 } : undefined, minTickGap: 18 }}
      gridColor="var(--nex-chart-grid)"
      textColor="var(--nex-chart-text)"
      tooltipAnimationDuration={0}
    />
  );
}

export function WorkloadDonutChart({
  data,
  totalLabel = "Total",
  totalValue,
  size = 152,
  activeSegment,
  onActiveSegmentChange,
}: WorkloadDonutChartProps) {
  const nonZero = data.filter((segment) => segment.value > 0);
  const sum = nonZero.reduce((acc, segment) => acc + segment.value, 0);

  if (data.length === 0 || sum <= 0) {
    return <EmptyChartState height={size} message="No active workloads reported." />;
  }

  const displayTotal = totalValue !== undefined ? totalValue : sum;
  const thickness = Math.max(14, Math.round(size * 0.14));
  const highlightSegment = nonZero.some((segment) => segment.name === activeSegment);

  return (
    <Center>
      <Box pos="relative" w={size} h={size}>
        <DonutChart
          data={nonZero}
          size={size}
          thickness={thickness}
          paddingAngle={nonZero.length > 1 ? 3 : 0}
          strokeColor="var(--nex-surface)"
          strokeWidth={nonZero.length > 1 ? 2 : 0}
          startAngle={90}
          endAngle={-270}
          withTooltip
          tooltipDataSource="segment"
          tooltipAnimationDuration={0}
          cellProps={highlightSegment ? (segment) => ({
            fillOpacity: segment.name === activeSegment ? 1 : 0.5,
          }) : undefined}
          pieProps={onActiveSegmentChange ? {
            cornerRadius: 2,
            onMouseEnter: (_, index) => onActiveSegmentChange(nonZero[index].name),
            onMouseLeave: () => onActiveSegmentChange(null),
          } : undefined}
        />
        <Stack
          gap={0}
          align="center"
          justify="center"
          style={{
            position: "absolute",
            inset: 0,
            pointerEvents: "none",
          }}
        >
          <Text
            size="10.5px"
            fw={600}
            lh={1.15}
            style={{ color: "var(--nex-text-muted)" }}
          >
            {totalLabel}
          </Text>
          <Text
            fz={22}
            fw={700}
            lh={1.15}
            style={{ color: "var(--nex-text)" }}
          >
            {displayTotal}
          </Text>
        </Stack>
      </Box>
    </Center>
  );
}

export function HostLoadBarChart({
  data,
  primaryLabel = "VMs",
  secondaryLabel = "Apps & I/O",
  height = 205,
  unit = "%",
  grouped = false,
}: HostLoadBarChartProps) {
  if (!data.some((item) => item.primary !== null || item.secondary !== null)) {
    return <EmptyChartState height={height} message="No host load metrics available yet." />;
  }

  return (
    <BarChart
      h={height}
      data={data}
      dataKey="label"
      type={grouped ? "default" : "stacked"}
      series={[
        { name: "primary", label: primaryLabel, color: "var(--nex-chart-cpu)" },
        { name: "secondary", label: secondaryLabel, color: "var(--nex-chart-memory)" },
      ]}
      unit={unit}
      withLegend
      legendProps={{ verticalAlign: "bottom", height: 32 }}
      styles={grouped ? overviewLegendStyles : undefined}
      gridAxis="x"
      strokeDasharray={grouped ? "0" : undefined}
      tickLine="none"
      maxBarWidth={24}
      barChartProps={grouped ? { accessibilityLayer: true } : undefined}
      yAxisProps={grouped ? { domain: [0, 100], width: 50 } : { width: 42 }}
      gridColor="var(--nex-chart-grid)"
      textColor="var(--nex-chart-text)"
      tooltipAnimationDuration={0}
      barProps={{ radius: [3, 3, 0, 0] }}
    />
  );
}

export function MetricAreaChart({
  data,
  dataKey = "label",
  series,
  unit = "",
  height = 200,
  live = false,
  marks,
  valueFormatter,
  emptyMessage = "No metric samples available yet.",
}: MetricAreaChartProps) {
  const colorScheme = useComputedColorScheme("light", { getInitialValueInEffect: true });
  const isDark = colorScheme === "dark";

  if (data.length === 0 || series.length === 0) {
    return <EmptyChartState height={height} message={emptyMessage} />;
  }

  return (
    <AreaChart
      h={height}
      data={data}
      dataKey={dataKey}
      series={series}
      curveType="monotone"
      withGradient
      fillOpacity={isDark ? 0.26 : 0.22}
      strokeWidth={2}
      withDots={!live && data.length <= 24}
      connectNulls={false}
      withLegend={series.length > 1 && !marks}
      legendProps={series.length > 1 ? { verticalAlign: "bottom", height: 32 } : undefined}
      gridAxis="x"
      tickLine="none"
      unit={unit || undefined}
      valueFormatter={valueFormatter}
      yAxisProps={marks ? { width: 58, ticks: marks, domain: [0, marks[marks.length - 1]], interval: 0 } : { width: 48 }}
      xAxisProps={marks ? { minTickGap: 90 } : undefined}
      gridColor="var(--nex-chart-grid)"
      textColor="var(--nex-chart-text)"
      tooltipAnimationDuration={0}
      areaProps={live ? { isAnimationActive: false } : undefined}
    />
  );
}
