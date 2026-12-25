// What an agent may call through the gateway, by method, upstream host and path: each rule allows (at most so many
// calls a second, minute or hour), asks for approval first, or denies. Git, databases and servers, cloud credentials and MCP servers
// have no method or path, so each has one choice of its own. The panel shows the limits; the form is a centred modal
// (AGENTS.md, UI rules). The first rule that matches a call decides; with any rule set, a call that matches none is
// refused.
import { useState, type ReactNode } from "react";
import { Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import type { LimitRule, Limits } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { FormSteps, type FormStep } from "./FormSteps";
import { Modal, ModalDescription, ModalTitle } from "./Modal";

type Effect = LimitRule["effect"];
type Per = NonNullable<LimitRule["rate"]>["per"];

const EFFECT: Record<Effect, string> = { allow: "Allow", approve: "Ask for approval first", deny: "Deny" };
const PER: Record<Per, string> = { second: "a second", minute: "a minute", hour: "an hour" };

/** What an agent may do beside HTTP calls. */
export type Access = { [K in "git" | "databases" | "cloud" | "mcp"]: NonNullable<Limits[K]> };
const OPEN: Access = { git: "allow", databases: "allow", cloud: "allow", mcp: "rules" };
/** Each kind's name and its choices, the loosest first. */
const ACCESS: { [K in keyof Access]: { name: string; choices: Record<Access[K], string> } } = {
  git: {
    name: "Git",
    choices: {
      allow: "Allow",
      approve_delete: "Ask before deletes and force pushes",
      approve_push: "Ask before every push",
      deny: "Deny, cloning included",
    },
  },
  databases: {
    name: "Databases and servers",
    choices: { allow: "Allow", approve: "Ask before it connects", deny: "Deny" },
  },
  cloud: {
    name: "Cloud credentials",
    choices: { allow: "Allow", approve: "Ask before they are issued", deny: "Deny" },
  },
  mcp: {
    name: "MCP servers",
    choices: { rules: "Follow each server's access rules", deny: "Deny" },
  },
};
const KINDS = Object.keys(ACCESS) as (keyof Access)[];

/** What limits say of each kind. Limits saved before there was a choice refuse them all once they have a rule. */
export function accessOf(limits: Limits | null | undefined): Access {
  if (!limits || (limits.v === 1 && limits.rules.length === 0)) return OPEN;
  return {
    git: limits.git ?? "deny",
    databases: limits.databases ?? "deny",
    cloud: limits.cloud ?? "deny",
    mcp: limits.mcp ?? "deny",
  };
}

/** A choice that fits most agents, saved as ordinary limits. */
export type Preset = "everything" | "read_only" | "deletes" | "every_time";
export const PRESETS: Record<Preset, { name: string; about: string; rules: LimitRule[]; access: Access }> = {
  everything: { name: "Everything", about: "Nothing waits for approval.", rules: [], access: OPEN },
  read_only: {
    name: "Read only, ask before changes",
    about: "Only GET, HEAD and OPTIONS calls, git clone and git fetch go through.",
    rules: [{ effect: "allow", methods: ["GET", "HEAD", "OPTIONS"] }, { effect: "approve" }],
    access: { git: "approve_push", databases: "approve", cloud: "approve", mcp: "rules" },
  },
  deletes: {
    name: "Ask before deletes",
    about: "DELETE calls, deleting or forced pushes, databases, SSH logins and cloud credentials wait.",
    rules: [{ effect: "approve", methods: ["DELETE"] }, { effect: "allow" }],
    access: { git: "approve_delete", databases: "approve", cloud: "approve", mcp: "rules" },
  },
  every_time: {
    name: "Ask every time",
    about: "Every HTTP call, push, database connection, SSH login and cloud credential waits for approval.",
    rules: [{ effect: "approve" }],
    access: { git: "approve_push", databases: "approve", cloud: "approve", mcp: "rules" },
  },
};
/** The choices that ask leave MCP tool calls to the servers' own rules, so say it wherever one is shown. */
const MCP_HINT = "MCP servers follow their own access rules.";
const PRESET_KEYS = Object.keys(PRESETS) as Preset[];

/** The choice that limits are, or `custom` when they are none of them. */
export function presetOf(limits: Limits | null | undefined): Preset | "custom" {
  const access = accessOf(limits);
  const rules = (limits?.rules ?? []).map(sameRule);
  const is = (p: Preset) =>
    KINDS.every((kind) => access[kind] === PRESETS[p].access[kind]) &&
    rules.join() === PRESETS[p].rules.map(sameRule).join();
  return PRESET_KEYS.find(is) ?? "custom";
}

/** The name of the choice that limits are. */
export function choiceName(limits: Limits | null | undefined): string {
  const preset = presetOf(limits);
  return preset === "custom" ? "Custom rules" : PRESETS[preset].name;
}

/** A rule as text that is the same for two rules that match the same calls. */
const sameRule = (r: LimitRule) =>
  JSON.stringify([r.effect, [...(r.methods ?? [])].sort(), r.hosts ?? [], r.paths ?? [], r.rate ?? null]);

/** "Git: Ask before every push". */
const accessLine = <K extends keyof Access>(kind: K, access: Access) =>
  `${ACCESS[kind].name}: ${(ACCESS[kind].choices as Record<Access[K], string>)[access[kind]]}`;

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
  const access = accessOf(limits);
  const preset = presetOf(limits);
  const custom = preset === "custom";
  return (
    <section aria-labelledby="agent-limits" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="flex items-start justify-between gap-3">
        <div className="grid gap-0.5">
          <h3 id="agent-limits" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
            Limits
            {custom && rules.length > 0 && <Badge variant="secondary">{rules.length}</Badge>}
          </h3>
          <p className="m-0 text-muted-foreground">
            {preset === "everything"
              ? "None: it can make any call its access reaches."
              : preset !== "custom"
                ? `${PRESETS[preset].name}. ${PRESETS[preset].about} ${MCP_HINT}`
                : rules.length > 0
                  ? "The first rule that matches an HTTP call decides. A call that matches none is refused."
                  : "Any HTTP call its access reaches is allowed."}
          </p>
        </div>
        <Button variant="outline" size="sm" type="button" onClick={() => setOpen(true)}>
          <SlidersHorizontal />
          {limits ? "Change limits" : "Limit what this agent can do"}
        </Button>
      </header>
      {custom && rules.length > 0 && (
        <ol className="m-0 grid list-none gap-1 p-0" aria-label={`Limits of ${agent}`}>
          {rules.map((r, i) => (
            <li key={i} className="rounded-[10px] border border-border px-3 py-2">
              {ruleLine(r)}
            </li>
          ))}
        </ol>
      )}
      {custom && (
        <ul className="m-0 grid list-none gap-1 p-0" aria-label={`Other access of ${agent}`}>
          {KINDS.map((kind) => (
            <li key={kind} className="rounded-[10px] border border-border px-3 py-2">
              {accessLine(kind, access)}
            </li>
          ))}
        </ul>
      )}
      {open && (
        <LimitsModal
          title={`Limit what ${agent} can do`}
          about="These apply on top of the agent's access, and the stricter of the two wins."
          logo={logo}
          limits={limits ?? null}
          onSave={onSave}
          onClose={() => setOpen(false)}
        />
      )}
    </section>
  );
}

function AccessChoice<K extends keyof Access>({
  kind,
  value,
  onChange,
}: {
  kind: K;
  value: Access[K];
  onChange: (value: Access[K]) => void;
}) {
  const { name, choices } = ACCESS[kind] as { name: string; choices: Record<string, string> };
  return (
    <div className="grid min-w-0 gap-1.5">
      <Label htmlFor={`limit-${kind}`}>{name}</Label>
      <Select value={value} onValueChange={(v) => onChange(v as Access[K])}>
        <SelectTrigger id={`limit-${kind}`} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {Object.entries(choices).map(([v, label]) => (
            <SelectItem key={v} value={v}>
              {label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

/** The form that sets limits, of an agent or of an environment. */
export function LimitsModal({
  title,
  about,
  logo,
  limits,
  more,
  onSave,
  onClose,
}: {
  title: string;
  /** What the limits apply on top of. */
  about: string;
  logo?: ReactNode;
  limits: Limits | null;
  /** One more step, there once something is limited. */
  more?: FormStep;
  onSave: (limits: Limits | null) => Promise<void>;
  onClose: () => void;
}) {
  const [rows, setRows] = useState<Row[]>(() => (limits?.rules ?? []).map(toRow));
  const [access, setAccess] = useState<Access>(() => accessOf(limits));
  const [choice, setChoice] = useState<Preset | "custom">(() => presetOf(limits));
  // Custom rules start from the choice they replace.
  const choose = (next: Preset | "custom") => {
    setChoice(next);
    if (next === "custom") return;
    setRows(PRESETS[next].rules.map(toRow));
    setAccess(PRESETS[next].access);
  };
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const checked = rows.map(toRule);
  const problem = checked.find((r): r is string => typeof r === "string");
  const set = (i: number, patch: Partial<Row>) => setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const send = async (next: Limits | null) => {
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
  const save = () => {
    // Nothing limited is the same as no limits.
    const open = rows.length === 0 && KINDS.every((kind) => access[kind] === OPEN[kind]);
    if (open && !limits) onClose();
    else void send(open ? null : { v: 2, rules: checked as LimitRule[], ...access });
  };
  const steps: FormStep[] = [
    {
      name: "Choice",
      body: (
        <>
          <FieldSet>
            <FieldLegend variant="label">What goes through without asking</FieldLegend>
            <RadioGroup
              value={choice}
              onValueChange={(v) => choose(v as Preset | "custom")}
              aria-label="What goes through without asking"
            >
              {[
                ...PRESET_KEYS.map((p) => [p, PRESETS[p].name, PRESETS[p].about] as const),
                ["custom", "Custom rules", "Your own rules by method, host and path, with rates."] as const,
              ].map(([v, name, about]) => (
                <FieldLabel key={v} htmlFor={`limits-choice-${v}`}>
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldTitle>{name}</FieldTitle>
                      <FieldDescription>{about}</FieldDescription>
                    </FieldContent>
                    <RadioGroupItem value={v} id={`limits-choice-${v}`} />
                  </Field>
                </FieldLabel>
              ))}
            </RadioGroup>
          </FieldSet>
          {choice !== "custom" && choice !== "everything" && (
            <p className="m-0 text-[13px] text-muted-foreground">
              A method is a hint: some services change things on GET, and many read with POST. For those, use custom
              rules. {MCP_HINT}
            </p>
          )}
        </>
      ),
    },
    ...(choice === "custom"
      ? [
          {
            name: "Other access",
            body: (
              <div className="grid gap-3 sm:grid-cols-2">
                {KINDS.map((kind) => (
                  <AccessChoice
                    key={kind}
                    kind={kind}
                    value={access[kind]}
                    onChange={(v) => setAccess((a) => ({ ...a, [kind]: v }))}
                  />
                ))}
              </div>
            ),
          },
          {
            name: "HTTP calls",
            body: (
              <>
                <p className="m-0 text-[13px] text-muted-foreground">
                  {rows.length === 0
                    ? "Any call is allowed. Add a rule to limit them."
                    : "Leave a field empty to match any. The first rule that matches decides, and a call that matches none is refused."}
                </p>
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
              </>
            ),
          },
        ]
      : []),
    ...(more && choice !== "everything" ? [more] : []),
  ];
  return (
    <Modal wide onClose={onClose}>
      <FormSteps
        label="Limits"
        icon={logo}
        iconTone="plain"
        header={
          <>
            <ModalTitle>{title}</ModalTitle>
            <ModalDescription>{about} The gateway applies a change within 10 seconds.</ModalDescription>
          </>
        }
        steps={steps}
        submit="Save limits"
        busy={saving}
        disabled={!!problem}
        error={problem ?? error}
        editing={!!limits}
        className="gap-3"
        onSubmit={save}
      />
    </Modal>
  );
}
