// Home's charts, in a module of their own: the chart library is the largest part of the console's code, so it loads
// after the page around it (see ./Dashboard.tsx).
import { Bar, BarChart, CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";

const axis = { tickLine: false, axisLine: false, tickMargin: 8 } as const;
const one = (label: string): ChartConfig => ({ count: { label, color: "var(--chart-1)" } });

export function PerDay({ rows }: { rows: { day: string; count: number }[] }) {
  return (
    <ChartContainer config={one("Sessions")} className="h-48 w-full">
      <LineChart data={rows} margin={{ left: 0, right: 28, top: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="day" {...axis} minTickGap={32} padding={{ right: 12 }} />
        <YAxis allowDecimals={false} width={28} {...axis} />
        <ChartTooltip content={<ChartTooltipContent indicator="line" />} />
        <Line
          dataKey="count"
          type="monotone"
          stroke="var(--color-count)"
          strokeWidth={2}
          dot={false}
          activeDot={{ r: 4 }}
        />
      </LineChart>
    </ChartContainer>
  );
}

export function Ages({ rows }: { rows: { name: string; count: number }[] }) {
  return (
    <ChartContainer config={one("Secrets")} className="h-48 w-full">
      <BarChart data={rows} margin={{ left: 0, right: 8, top: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="name" {...axis} interval={0} />
        <YAxis allowDecimals={false} width={28} {...axis} />
        <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} maxBarSize={56} />
      </BarChart>
    </ChartContainer>
  );
}

/** A horizontal bar per name, longest first: one series, so no legend; the panel title names it. */
export function Ranked({ rows, label }: { rows: { name: string; count: number }[]; label: string }) {
  return (
    <ChartContainer config={one(label)} className="w-full" style={{ height: Math.max(120, rows.length * 34 + 24) }}>
      <BarChart data={rows} layout="vertical" margin={{ left: 0, right: 12 }}>
        <CartesianGrid horizontal={false} />
        <XAxis type="number" allowDecimals={false} {...axis} />
        <YAxis
          type="category"
          dataKey="name"
          // Wide enough for the longest name in the mono axis font (about 7.5px a letter), up to 180px.
          width={Math.min(180, 16 + 7.5 * Math.max(0, ...rows.map((r) => r.name.length)))}
          {...axis}
        />
        <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={4} maxBarSize={20} />
      </BarChart>
    </ChartContainer>
  );
}
