import { BadgeCheck, CircleHelp, Info, OctagonAlert, ShieldAlert, TriangleAlert, type LucideIcon } from "lucide-react";
import { severityOf } from "./severity";
import type { Finding } from "./store";

interface Look {
  icon: LucideIcon;
  /** How many of the bars are lit. */
  lit: number;
  card: string;
  text: string;
  bar: string;
}

// Each level has its own icon and number of bars, so the colour is never the only sign.
const SEVERITY: Record<ReturnType<typeof severityOf>["name"], Look> = {
  Critical: {
    icon: OctagonAlert,
    lit: 4,
    card: "border-(--agent-border) bg-(--agent-weak)/45",
    text: "text-(--agent-text)",
    bar: "bg-(--agent)",
  },
  High: {
    icon: ShieldAlert,
    lit: 3,
    card: "border-(--destructive-border) bg-(--destructive-weak)",
    text: "text-(--destructive-text)",
    bar: "bg-(--destructive)",
  },
  Medium: {
    icon: TriangleAlert,
    lit: 2,
    card: "border-(--warning-border) bg-(--warning-weak)",
    text: "text-(--warning-text)",
    bar: "bg-(--warning)",
  },
  Low: {
    icon: Info,
    lit: 1,
    card: "border-border bg-muted",
    text: "text-muted-foreground",
    bar: "bg-muted-foreground",
  },
};
const SURE: Look = {
  icon: BadgeCheck,
  lit: 2,
  card: "border-(--brand-border) bg-(--brand-weak)/45",
  text: "text-(--brand-text)",
  bar: "bg-(--brand)",
};
const LIKELY: Look = {
  icon: CircleHelp,
  lit: 1,
  card: "border-(--info-border) bg-(--info-weak)/45",
  text: "text-(--info-text)",
  bar: "bg-(--info)",
};

function Rating({ level, of, bars, why, look }: { level: string; of: string; bars: number; why: string; look: Look }) {
  const Icon = look.icon;
  return (
    <div className={`flex items-start gap-3.5 rounded-lg border p-4 ${look.card}`}>
      <Icon className={`mt-0.5 size-6 flex-none ${look.text}`} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
          <h2 className="text-base leading-6 font-semibold">
            <span className={look.text}>{level}</span> {of}
          </h2>
          <span className="flex gap-1" aria-hidden="true">
            {Array.from({ length: bars }, (_, i) => (
              <span key={i} className={`h-1.5 w-7 rounded-xs ${i < look.lit ? look.bar : "bg-input"}`} />
            ))}
          </span>
        </div>
        <p className="mt-1 text-sm text-foreground/80">{why}</p>
      </div>
    </div>
  );
}

/** How bad a finding is, and how sure it is that it is a key. */
export function Ratings({ finding: { rule, sure } }: { finding: Finding }) {
  const { name, why } = severityOf(rule);
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Rating level={name} of="severity" bars={4} why={why} look={SEVERITY[name]} />
      <Rating
        level={sure ? "High" : "Medium"}
        of="confidence"
        bars={2}
        why={sure ? "Only this type of key has this format" : "It looks like a secret, and so does its name"}
        look={sure ? SURE : LIKELY}
      />
    </div>
  );
}
