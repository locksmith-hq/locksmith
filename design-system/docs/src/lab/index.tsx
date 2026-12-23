// The component lab: candidates for the console, live, each with a Keep, Maybe or Drop. Open #/lab.
// None of this is in the kit. A kept one moves to ui/src/<id>/index.tsx with its test and docs page; the rest go.
import { useEffect, useState } from "react";
import { cn } from "cn";
import { Check, Copy } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { AUDIT } from "./audit";
import { FORMS } from "./forms";
import { GATEWAY } from "./gateway";
import { SECRETS } from "./secrets";
import { SHELL } from "./shell";
import { TABLES } from "./tables";
import { quiet, small } from "./parts";
import type { Candidate } from "./parts";
import "./lab.css";

export const LAB: [group: string, items: Candidate[]][] = [
  ["Agent gateway", GATEWAY],
  ["Secrets", SECRETS],
  ["Audit and activity", AUDIT],
  ["Tables and lists", TABLES],
  ["Forms and safety", FORMS],
  ["Navigation and guidance", SHELL],
];
const ALL = LAB.flatMap(([, items]) => items);

type Verdict = "keep" | "maybe" | "drop";
type Picks = Record<string, { verdict?: Verdict; note?: string }>;
const VERDICTS: [Verdict, string][] = [
  ["keep", "Keep"],
  ["maybe", "Maybe"],
  ["drop", "Drop"],
];
const KEY = "ls-lab-picks";

/** The picks as text to paste into the thread: ids by verdict, then the notes. */
export function report(picks: Picks): string {
  const of = (v?: Verdict) => ALL.filter((c) => picks[c.id]?.verdict === v).map((c) => c.id);
  const notes = ALL.filter((c) => picks[c.id]?.note?.trim()).map((c) => `- ${c.id}: ${picks[c.id].note!.trim()}`);
  return [
    ...[...VERDICTS, [undefined, "Undecided"] as const].map(
      ([v, label]) => `${label} (${of(v).length}): ${of(v).join(", ") || "none"}`,
    ),
    ...(notes.length ? ["Notes:", ...notes] : []),
  ].join("\n");
}

function load(): Picks {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? "{}") as Picks;
  } catch {
    return {};
  }
}

export function Lab() {
  const [picks, setPicks] = useState(load);
  const [group, setGroup] = useState("all");
  const [show, setShow] = useState("all");
  const [copied, setCopied] = useState<"" | "ok" | "fail">("");
  useEffect(() => {
    try {
      localStorage.setItem(KEY, JSON.stringify(picks));
    } catch {
      /* storage blocked: the picks last as long as the page */
    }
  }, [picks]);
  const set = (id: string, change: Picks[string]) => setPicks((p) => ({ ...p, [id]: { ...p[id], ...change } }));
  const count = (v?: Verdict) => ALL.filter((c) => picks[c.id]?.verdict === v).length;
  const shown = LAB.filter(([g]) => group === "all" || g === group)
    .map(([g, items]) => [g, items.filter((c) => show === "all" || (picks[c.id]?.verdict ?? "open") === show)] as const)
    .filter(([, items]) => items.length);
  return (
    <div className="lab">
      <header className="demo-intro">
        <h1>Component lab</h1>
        <p>
          {ALL.length} candidates for the console, built on the kit and live. Mark each one, then copy your picks into
          the thread. They are saved in this browser.
        </p>
      </header>
      <div className="lab-bar">
        <Select value={group} onValueChange={setGroup}>
          <SelectTrigger size="sm" aria-label="Group" className="w-56">
            <SelectValue />
          </SelectTrigger>
          <SelectContent position="popper">
            <SelectItem value="all">All groups</SelectItem>
            {LAB.map(([g, items]) => (
              <SelectItem key={g} value={g}>
                {g} ({items.length})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <ToggleGroup
          type="single"
          value={show}
          onValueChange={(v) => v && setShow(v)}
          aria-label="Show"
          className="max-w-full flex-wrap"
        >
          <ToggleGroupItem value="all">All</ToggleGroupItem>
          <ToggleGroupItem value="open">To decide {count()}</ToggleGroupItem>
          {VERDICTS.map(([v, label]) => (
            <ToggleGroupItem key={v} value={v}>
              {label} {count(v)}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <Button
          size="sm"
          className="lg:ml-auto"
          disabled={count() === ALL.length}
          onClick={() =>
            void (navigator.clipboard?.writeText(report(picks)) ?? Promise.reject()).then(
              () => setCopied("ok"),
              () => setCopied("fail"),
            )
          }
          onBlur={() => setCopied("")}
        >
          {copied === "ok" ? <Check aria-hidden /> : <Copy aria-hidden />}
          <span aria-live="polite">
            {copied === "ok" ? "Copied" : copied === "fail" ? "Copy failed" : "Copy my picks"}
          </span>
        </Button>
      </div>
      {shown.map(([g, items]) => (
        <section key={g} aria-label={g}>
          <h2 className="lab-group">{g}</h2>
          {items.map((c) => (
            <article key={c.id} id={`lab-${c.id}`} aria-label={c.name} className="lab-item">
              <div className="lab-about">
                <h3>{c.name}</h3>
                <p className={cn(quiet, "mt-0.5")}>{c.where}</p>
                <p className={cn("mt-3", small)}>{c.why}</p>
                {c.replaces && <p className={cn("mt-2 text-muted-foreground", small)}>Would replace: {c.replaces}</p>}
                <ToggleGroup
                  type="single"
                  className="mt-4"
                  value={picks[c.id]?.verdict ?? ""}
                  onValueChange={(v) => set(c.id, { verdict: (v || undefined) as Verdict | undefined })}
                  aria-label={`Your pick for ${c.name}`}
                >
                  {VERDICTS.map(([v, label]) => (
                    <ToggleGroupItem key={v} value={v} data-verdict={v}>
                      {label}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
                {(picks[c.id]?.verdict || picks[c.id]?.note) && (
                  <Input
                    className="mt-2 h-8"
                    aria-label={`Note on ${c.name}`}
                    placeholder="What to change (optional)"
                    value={picks[c.id]?.note ?? ""}
                    onChange={(e) => set(c.id, { note: e.target.value })}
                  />
                )}
              </div>
              <div className="lab-stage">{c.demo()}</div>
            </article>
          ))}
        </section>
      ))}
      {!shown.length && <p className="py-16 text-center text-muted-foreground">Nothing here with this pick yet.</p>}
    </div>
  );
}
