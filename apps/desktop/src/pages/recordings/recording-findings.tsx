// The recording findings: one line for each secret that an agent reached, with the program that read it and where that
// connected to. How bad it is is a colour, and "Open" leads to the finding of the file, where it is fixed.
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { Spinner } from "@locksmith-hq/ui/spinner";
import {
  ArrowRight,
  ChevronRight,
  KeyRound,
  MonitorCheck,
  Send,
  ShieldCheck,
  ShieldX,
  type LucideIcon,
} from "lucide-react";
import { call, on } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { kindOf, lookOf } from "../findings/kind";
import { severityOf } from "../findings/severity";
import { useFindings, type Finding } from "../findings/store";
import { Cut } from "./cut";
import { SubAgentName } from "./sub-agent-name";
import { Unfolds } from "./moving";
import type { Route } from "./path-layout";
import { plural } from "./recordings-moments";
import type { Secret } from "./recordings-state";
import { secretName, type Trace } from "./traces";

/** How a file is now, as `findings|states` says it (`src-tauri/src/findings/blocks.rs`). */
type Now = "exposed" | "moved" | "removed" | "clean" | "missing" | "not_scanned";

/** How a file is, and the pages of its findings. */
export interface FileState {
  now: Now;
  pages: number[];
}

/** A recording finding as the page shows it. */
export interface Row extends Route {
  icon: LucideIcon;
  /** The page of its finding, or the list when it is about several. */
  page?: string;
  dot: string;
  severity: string;
  critical: boolean;
  /** How the file is now, where that is worth a word. */
  now?: string;
}

const NOW: Partial<Record<Now, string>> = {
  moved: "Moved to workspace",
  removed: "Removed from file",
  clean: "No known secret",
  missing: "File deleted",
};
const DOTS = {
  Critical: "var(--agent)",
  High: "var(--destructive)",
  Medium: "var(--warning)",
  Low: "var(--muted-foreground)",
} as const;
const FIXED = "var(--live)";
const UNKNOWN = { dot: DOTS.Low, severity: "Severity unknown" };

/** More findings than this in one file are one row. */
const APART = 3;
/** What the finding calls itself: the kind of key, or its name in the file when the kind says nothing. */
const keyOf = (f: Finding) => (f.rule.startsWith("hard-coded-") && f.change?.name) || kindOf(f.rule);

/** The rows of one trace: one for each secret of the file that is known by name. */
function rowsOf(trace: Trace, home: (path: string) => string, is?: FileState | null, findings?: Finding[]): Row[] {
  const place = trace.file && /[\\/]/.test(trace.file) ? home(trace.file) : "";
  const row = { id: trace.id, trace, place, icon: KeyRound, critical: false, name: secretName(trace), ...UNKNOWN };
  const now = trace.temporary === "deleted" ? "File deleted" : is ? NOW[is.now] : undefined;
  const fixed = is?.now === "moved" || is?.now === "removed";
  const all = (is?.pages ?? []).flatMap((page) => findings?.find((f) => f.page === page) ?? []);
  const mine = trace.name
    ? all.filter((f) => f.change?.name === trace.name || (trace.line && f.lines.includes(trace.line)))
    : [];
  const found = mine.length ? mine.slice(0, 1) : all;
  const more = { ...(now && { now }), ...(fixed && { dot: FIXED, severity: now! }) };
  if (fixed || !found.length) {
    const page = is?.pages.length === 1 ? `findings/${is.pages[0]}` : is?.pages.length ? "findings" : undefined;
    return [{ ...row, ...more, ...(page && { page }) }];
  }
  const look = (f: Finding) => {
    const severity = severityOf(f.rule).name;
    return { dot: DOTS[severity], severity: `${severity} severity`, critical: severity === "Critical" };
  };
  if (found.length > APART || (trace.name && !mine.length)) {
    const worst = (Object.keys(DOTS) as (keyof typeof DOTS)[]).flatMap((s) =>
      found.filter((f) => severityOf(f.rule).name === s),
    )[0]!;
    const name = trace.name ?? plural(found.length, "secret");
    return [
      { ...row, ...more, ...look(worst), name, page: found.length === 1 ? `findings/${worst.page}` : "findings" },
    ];
  }
  return found.map((f) => ({
    ...row,
    ...more,
    ...look(f),
    id: found.length > 1 ? `${trace.id} ${f.page}` : trace.id,
    icon: lookOf(f.rule).icon,
    name: trace.name ?? keyOf(f),
    page: `findings/${f.page}`,
  }));
}

/** These traces as rows, with what the findings of this computer know of their files. */
export function useRows(traces: Trace[], home: (path: string) => string): Row[] {
  const { report } = useFindings();
  const of = useMemo(() => {
    const files = new Map<string, number>();
    for (const t of traces) if (t.file) files.set(t.file, Math.max(files.get(t.file) ?? 0, t.uses[0]?.at ?? 0));
    return [...files].map(([what, at]) => ({ what, at: Math.round(at) }));
  }, [traces]);
  const key = JSON.stringify(of);
  const { data, again } = useRead(async () => {
    const now = of.length ? await call<(FileState | null)[]>("plugin:findings|states", { of }) : [];
    return new Map(of.map(({ what }, i) => [what, now[i]]));
  }, []);
  useEffect(again, [key, again]);
  useEffect(() => on("findings", again), [again]);
  return useMemo(
    () => traces.flatMap((t) => rowsOf(t, home, data?.get(t.file), report?.findings)),
    [traces, data, report, home],
  );
}

const GROUPS: Record<Secret, { label: string; icon: LucideIcon; tone: string; weak: string }> = {
  sent: {
    label: "Transmitted",
    icon: Send,
    tone: "text-(--destructive-text)",
    weak: "bg-(--destructive-weak)",
  },
  maybe: {
    label: "Potentially transmitted",
    icon: Send,
    tone: "text-(--destructive-text)",
    weak: "bg-(--destructive-weak)",
  },
  read: { label: "Accessed locally", icon: MonitorCheck, tone: "text-(--warning-text)", weak: "bg-(--warning-weak)" },
  denied: { label: "Access denied by the system", icon: ShieldX, tone: "text-muted-foreground", weak: "bg-muted" },
  blocked: { label: "Blocked by Locksmith", icon: ShieldCheck, tone: "text-(--brand-text)", weak: "bg-(--brand-weak)" },
};
export const OUTCOMES = Object.keys(GROUPS) as Secret[];

/** What ended the same way, under a line that folds it. */
export function Group({ of, count, children }: { of: Secret; count: number; children: ReactNode }) {
  const { label, icon: Icon, tone, weak } = GROUPS[of];
  const [open, setOpen] = useState(true);
  return (
    <Collapsible open={open} onOpenChange={setOpen} asChild>
      <section aria-label={label}>
        <h4 className={`m-0 ${weak}`}>
          <CollapsibleTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              className={`h-8 w-full justify-start gap-2 rounded-none px-3 text-xs font-semibold hover:bg-(--state-hover) focus-visible:-outline-offset-2 ${tone}`}
            >
              <ChevronRight
                className={`size-3.5 flex-none transition-transform ${open ? "rotate-90" : ""}`}
                aria-hidden="true"
              />
              <Icon className="size-3.5 flex-none" aria-hidden="true" />
              <span className="flex-1 text-left">{label}</span>
              <span>{count.toLocaleString("en-US")}</span>
            </Button>
          </CollapsibleTrigger>
        </h4>
        <CollapsibleContent forceMount>
          <Unfolds open={open}>{children}</Unfolds>
        </CollapsibleContent>
      </section>
    </Collapsible>
  );
}

export const Dot = ({ row }: { row: Pick<Row, "dot" | "severity" | "critical"> }) => (
  <span
    role="img"
    aria-label={row.severity}
    title={row.severity}
    className="mx-1 size-2 flex-none rounded-full"
    style={{ background: row.dot, ...(row.critical && { boxShadow: "0 0 0 3px var(--agent-border)" }) }}
  />
);

/** Where it went, in the colour of its group. */
const END: Record<Secret, string> = { sent: "", maybe: "", read: "Local", denied: "Denied", blocked: "Blocked" };

export function FindingsList({
  rows,
  picked,
  onPick,
  go,
  looking,
}: {
  rows: Row[];
  picked: string[];
  onPick: (row: Row) => void;
  go: (page: string) => void;
  /** Whether what did some of them is still being looked up. */
  looking: boolean;
}) {
  return (
    <div className="@container overflow-hidden rounded-lg border border-border bg-card">
      {OUTCOMES.map((outcome) => {
        const of = rows.filter((r) => r.trace.outcome === outcome);
        if (!of.length) return null;
        const { tone } = GROUPS[outcome];
        return (
          <Group key={outcome} of={outcome} count={of.length}>
            <ul className="m-0 list-none divide-y divide-border p-0">
              {of.map((r) => {
                const { trace: t } = r;
                const on = picked.includes(r.id);
                return (
                  <li
                    key={r.id}
                    className={`flex min-h-9 cursor-pointer items-center gap-2 px-2 text-sm transition-colors ${on ? "bg-(--state-selected)" : "hover:bg-(--state-hover)"}`}
                    onClick={() => onPick(r)}
                  >
                    <Dot row={r} />
                    <r.icon className="size-4 flex-none text-foreground" aria-hidden="true" />
                    <span className="flex min-w-0 flex-[1.4] items-baseline gap-2">
                      <Button
                        type="button"
                        variant="ghost"
                        aria-pressed={on}
                        className="h-auto min-w-0 shrink-0 justify-start p-0! font-semibold hover:bg-transparent @max-[520px]:shrink"
                      >
                        <span className="truncate">{r.name}</span>
                      </Button>
                      <span
                        className="min-w-0 truncate text-xs text-muted-foreground @max-[520px]:hidden"
                        title={r.place}
                      >
                        {r.now ?? r.place}
                      </span>
                    </span>
                    <span className="flex min-w-0 flex-1 items-center gap-1.5">
                      {t.sub && <SubAgentName of={t.sub} className="max-w-32 flex-none" />}
                      <Cut className="truncate">
                        {t.startup ? "Every command" : t.program || (looking ? "Loading…" : "Unknown program")}
                      </Cut>
                      <ArrowRight className={`size-3.5 flex-none ${tone}`} aria-hidden="true" />
                      <Cut className={`truncate font-medium ${tone}`}>{t.to ?? END[outcome]}</Cut>
                    </span>
                    <span className="flex w-14 flex-none justify-end">
                      {r.page && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          className="h-6 px-2 text-xs"
                          aria-label={`Open the finding of ${r.name}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            go(r.page!);
                          }}
                        >
                          Open
                        </Button>
                      )}
                    </span>
                  </li>
                );
              })}
            </ul>
          </Group>
        );
      })}
      {looking && (
        <p className="m-0 flex h-8 items-center gap-2 px-3 text-xs text-muted-foreground" role="status">
          <Spinner size="sm" aria-hidden="true" />
          Loading details…
        </p>
      )}
    </div>
  );
}
