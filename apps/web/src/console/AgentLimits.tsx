// What an agent may call through the gateway, by method, upstream host and path: each rule allows (at most so many
// calls a second, minute or hour), asks for approval first, or denies. The panel shows the rules; the form is a centred
// modal (AGENTS.md, UI rules). The first rule that matches a call decides; with any rule set, a call that matches
// none is refused.
import { useState, type ReactNode } from "react";
import { Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import type { LimitRule, Limits } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

type Effect = LimitRule["effect"];
type Per = NonNullable<LimitRule["rate"]>["per"];

const EFFECT: Record<Effect, string> = { allow: "Allow", approve: "Ask for approval first", deny: "Deny" };
const PER: Record<Per, string> = { second: "a second", minute: "a minute", hour: "an hour" };

/** One rule as the form holds it: lists as comma-separated text, the rate as text until saved. */
export interface Row {
  effect: Effect;
  methods: string;
  hosts: string;
  paths: string;
  max: string;
  per: Per;
}

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const blank = (): Row => ({ effect: "allow", methods: "", hosts: "", paths: "", max: "", per: "minute" });
const list = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);

export const toRow = (r: LimitRule): Row => ({
  effect: r.effect,
  methods: (r.methods ?? []).join(", "),
  hosts: (r.hosts ?? []).join(", "),
  paths: (r.paths ?? []).join(", "),
  max: r.rate ? String(r.rate.max) : "",
  per: r.rate?.per ?? "minute",
});

/** The rule a row saves as, or what is wrong with it. */
export function toRule(row: Row): LimitRule | string {
  const methods = list(row.methods).map((m) => m.toUpperCase());
  const hosts = list(row.hosts).map((h) => h.toLowerCase());
  const paths = list(row.paths);
  if (methods.some((m) => !METHODS.includes(m))) return `A method is one of ${METHODS.join(", ")}.`;
  if (hosts.some((h) => h.includes("/") || h.includes(":")))
    return "A host is a name like api.github.com, with no path.";
  if (paths.some((p) => !p.startsWith("/"))) return "A path starts with /, like /repos/*.";
  const rule: LimitRule = { effect: row.effect, methods, hosts, paths };
  if (row.effect === "allow" && row.max.trim() !== "") {
    const max = Number(row.max);
    if (!Number.isInteger(max) || max < 1 || max > 100_000) return "At most is a whole number from 1 to 100,000.";
    rule.rate = { max, per: row.per };
  }
  return rule;
}

/** "Allow GET, POST to api.github.com on /repos/*, at most 60 a minute". */
export function ruleLine(r: LimitRule): string {
  const any = (xs: string[] | undefined, word: string) => (xs && xs.length ? xs.join(", ") : word);
  const what = r.methods && r.methods.length ? `${r.methods.join(", ")} calls` : "Any call";
  const line = `${EFFECT[r.effect]}: ${what} to ${any(r.hosts, "any host")} on ${any(r.paths, "any path")}`;
  return r.rate ? `${line}, at most ${r.rate.max} ${PER[r.rate.per]}` : line;
}

/** The Limits part of an agent's panel: the rules it has, and the button to change them. */
export function AgentLimits({
  agent,
  logo,
  limits,
  onSave,
}: {
  agent: string;
  /** The agent's logo, 32px, for the title of the limits window. */
  logo?: ReactNode;
  limits: Limits | null | undefined;
  /** Saves new limits, or `null` to take them off; resolves when saved, rejects with the API's words. */
  onSave: (limits: Limits | null) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const rules = limits?.rules ?? [];
  return (
    <section aria-labelledby="agent-limits" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="flex items-start justify-between gap-3">
        <div className="grid gap-0.5">
          <h3 id="agent-limits" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
            Limits
            {limits && <Badge variant="secondary">{rules.length}</Badge>}
          </h3>
          <p className="m-0 text-muted-foreground">
            {limits
              ? "The first rule that matches a call decides. A call that matches none is refused."
              : "None: it can make any call its access reaches."}
          </p>
        </div>
        <Button variant="outline" size="sm" type="button" onClick={() => setOpen(true)}>
          <SlidersHorizontal />
          {limits ? "Change limits" : "Limit what this agent can do"}
        </Button>
      </header>
      {rules.length > 0 && (
        <ol className="m-0 grid list-none gap-1 p-0" aria-label={`Limits of ${agent}`}>
          {rules.map((r, i) => (
            <li key={i} className="rounded-[10px] border border-border px-3 py-2">
              {ruleLine(r)}
            </li>
          ))}
        </ol>
      )}
      {open && (
        <LimitsModal agent={agent} logo={logo} limits={limits ?? null} onSave={onSave} onClose={() => setOpen(false)} />
      )}
    </section>
  );
}

function LimitsModal({
  agent,
  logo,
  limits,
  onSave,
  onClose,
}: {
  agent: string;
  logo: ReactNode;
  limits: Limits | null;
  onSave: (limits: Limits | null) => Promise<void>;
  onClose: () => void;
}) {
  const [rows, setRows] = useState<Row[]>(() => (limits ? limits.rules.map(toRow) : [blank()]));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const checked = rows.map(toRule);
  const problem = checked.find((r): r is string => typeof r === "string");
  const set = (i: number, patch: Partial<Row>) => setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const save = async (next: Limits | null) => {
    setSaving(true);
    setError(null);
    try {
      await onSave(next);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal wide onClose={onClose}>
      <ModalHeader icon={logo} iconTone="plain">
        <ModalTitle>Limit what {agent} can do</ModalTitle>
        <ModalDescription>
          Each rule matches calls by method, host and path; leave a field empty to match any. The first rule that
          matches decides, and a call that matches none is refused. The gateway applies a change within 10 seconds.
        </ModalDescription>
      </ModalHeader>
      <form
        id="agent-limits-form"
        className="contents"
        onSubmit={(e) => {
          e.preventDefault();
          if (problem || rows.length === 0) return;
          void save({ v: 1, rules: checked as LimitRule[] });
        }}
      >
        <ModalBody className="grid gap-3">
          <ol className="m-0 grid list-none gap-3 p-0">
            {rows.map((row, i) => (
              <li key={i} className="grid gap-3 rounded-[10px] border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold">Rule {i + 1}</span>
                  <Button
                    variant="ghost"
                    size="sm"
                    type="button"
                    aria-label={`Remove rule ${i + 1}`}
                    disabled={rows.length === 1}
                    onClick={() => setRows((rs) => rs.filter((_, j) => j !== i))}
                  >
                    <Trash2 />
                  </Button>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor={`limit-effect-${i}`}>Then</Label>
                    <Select value={row.effect} onValueChange={(v) => set(i, { effect: v as Effect })}>
                      <SelectTrigger id={`limit-effect-${i}`} className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(Object.keys(EFFECT) as Effect[]).map((e) => (
                          <SelectItem key={e} value={e}>
                            {EFFECT[e]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor={`limit-methods-${i}`}>Methods</Label>
                    <Input
                      id={`limit-methods-${i}`}
                      placeholder="Any, or GET, POST"
                      value={row.methods}
                      onChange={(e) => set(i, { methods: e.target.value })}
                    />
                  </div>
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor={`limit-hosts-${i}`}>Hosts</Label>
                    <Input
                      id={`limit-hosts-${i}`}
                      placeholder="Any, or api.github.com, *.slack.com"
                      value={row.hosts}
                      onChange={(e) => set(i, { hosts: e.target.value })}
                    />
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor={`limit-paths-${i}`}>Paths</Label>
                    <Input
                      id={`limit-paths-${i}`}
                      placeholder="Any, or /repos/*"
                      value={row.paths}
                      onChange={(e) => set(i, { paths: e.target.value })}
                    />
                  </div>
                </div>
                {row.effect === "allow" && (
                  <div className="grid grid-cols-[120px_160px] items-end gap-3">
                    <div className="grid gap-1.5">
                      <Label htmlFor={`limit-max-${i}`}>At most</Label>
                      <Input
                        id={`limit-max-${i}`}
                        inputMode="numeric"
                        placeholder="No cap"
                        value={row.max}
                        onChange={(e) => set(i, { max: e.target.value })}
                      />
                    </div>
                    <Select value={row.per} onValueChange={(v) => set(i, { per: v as Per })}>
                      <SelectTrigger aria-label={`Calls per, rule ${i + 1}`} className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {(Object.keys(PER) as Per[]).map((p) => (
                          <SelectItem key={p} value={p}>
                            calls {PER[p]}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}
              </li>
            ))}
          </ol>
          <Button
            variant="outline"
            size="sm"
            type="button"
            className="justify-self-start"
            disabled={rows.length >= 32}
            onClick={() => setRows((rs) => [...rs, blank()])}
          >
            <Plus />
            Add a rule
          </Button>
          {(problem || error) && (
            <p role="alert" className="m-0 text-[13px] text-(--destructive-text)">
              {problem ?? error}
            </p>
          )}
        </ModalBody>
      </form>
      <ModalFooter className="flex-wrap">
        {limits && (
          <Button
            variant="ghost"
            type="button"
            className="mr-auto text-(--destructive-text)"
            disabled={saving}
            onClick={() => void save(null)}
          >
            Remove all limits
          </Button>
        )}
        {/* The same order as every form: Cancel, then the action at the right end. */}
        <Button variant="outline" type="button" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" form="agent-limits-form" disabled={saving || !!problem}>
          Save limits
        </Button>
      </ModalFooter>
    </Modal>
  );
}
