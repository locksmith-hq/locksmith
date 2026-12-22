// The bars of the KMS usage chart, apart from ./kms-parts.tsx: the shell uses the pager there, and must not load the
// chart library for it.
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";

const USAGE_CHART: ChartConfig = {
  ok: { label: "Succeeded", color: "var(--chart-1)" },
  refused: { label: "Refused", color: "var(--chart-5)" },
};
const axis = { tickLine: false, axisLine: false, tickMargin: 8 } as const;

export function UsageBars({ data }: { data: { label: string; ok: number; refused: number }[] }) {
  return (
    <ChartContainer config={USAGE_CHART} className="h-44 w-full">
      <BarChart data={data} margin={{ left: 0, right: 8, top: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="label" {...axis} minTickGap={24} />
        <YAxis allowDecimals={false} width={28} {...axis} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
        <Bar dataKey="ok" stackId="a" fill="var(--color-ok)" maxBarSize={18} />
        <Bar dataKey="refused" stackId="a" fill="var(--color-refused)" radius={[3, 3, 0, 0]} maxBarSize={18} />
      </BarChart>
    </ChartContainer>
  );
}
