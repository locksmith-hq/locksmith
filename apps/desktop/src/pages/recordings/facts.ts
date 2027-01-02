// What the agent did in some steps, as figures with the names behind them: the icons below a response. No React in here.
import { here, plain } from "./recordings-model";
import { beside, commandsIn, nameOf, names, plural } from "./recordings-moments";
import { lineOf, type SecretLine } from "./recordings-state";
import { BRIEF, host, startsOf, type Step } from "./recordings-steps";
import type { Trace } from "./traces";

/** The worst first, which is also the order on the page. */
export type FactKind = "sent" | "read" | "subagents" | "commands" | "tools" | "files_read" | "files_changed" | "hosts";

export interface Figure {
  kind: FactKind;
  count: number;
  label: string;
  /** What it counts, each once, as its tooltip lists it. */
  lines: SecretLine[];
}

/** A command that a tool call asked for, or for which nobody knows. */
export const isMainOf = (s: Step) => s.kind === "run" && !beside(s);
const isTool = (s: Step) => ["tool", "file", "read", "network"].includes(s.kind) && !!s.commands[0]?.tool;
export const toolsOf = (steps: Step[]) => steps.filter(isTool).reduce((n, s) => n + (s.times ?? 1), 0);

const each = (all: string[]) => [...new Set(all)];
const filesIn = (steps: Step[], kind: "read" | "file") =>
  each(
    steps.flatMap((s) => [
      ...(s.kind === kind && (kind === "file" || s.verb === "Read") ? [s.what] : []),
      ...(s.kind === "agent" ? [] : s.effects)
        .filter((e) =>
          kind === "file"
            ? e.kind === "file" && e.verb !== BRIEF
            : (e.kind === "read" && e.verb === "Read") || e.verb.startsWith("Read secrets"),
        )
        .flatMap((e) => e.names),
    ]),
  );

/** The sites that these steps reached, but not this computer. */
const hostsOf = (steps: Step[]) =>
  each(
    steps.flatMap((s) =>
      s.kind === "agent"
        ? []
        : s.commands.flatMap((c) =>
            c.deeds
              .filter((d) => d.kind === "network" && !["Looked up", "Listened on"].includes(d.verb) && !here(d.what))
              .map((d) => host(d.what)),
          ),
    ),
  );

/** Which steps a figure is about. */
export function stepsWith(kind: FactKind, steps: Step[], traces: Trace[]): Step[] {
  const about = new Set(traces.filter((t) => isOf(kind, t)).flatMap((t) => t.uses.map((u) => u.step)));
  return steps.filter((s) => {
    if (kind === "sent" || kind === "read") return about.has(s.id);
    if (kind === "subagents") return !!s.sub || startsOf(s) !== undefined;
    if (kind === "commands") return isMainOf(s);
    if (kind === "tools") return isTool(s);
    if (kind === "hosts") return hostsOf([s]).length > 0;
    return filesIn([s], kind === "files_read" ? "read" : "file").length > 0;
  });
}
const isOf = (kind: FactKind, t: Trace) =>
  kind === "sent" ? t.outcome === "sent" || t.outcome === "maybe" : kind === "read" && t.outcome === "read";

const named = (all: string[]): SecretLine[] => each(all).map((n) => ({ name: plain(n), folder: "" }));
const files = (all: string[]) => all.map((path) => lineOf(path));

/** Each secret once: the file it is in, what it is called there, what read it, and every site it went to. */
const secretsIn = (traces: Trace[]): SecretLine[] =>
  each(traces.map((t) => t.key)).map((key) => {
    const mine = traces.filter((t) => t.key === key);
    const { file, name, line } = mine[0]!;
    const to = each(mine.flatMap((t) => (t.to ? [plain(t.to)] : [])));
    const what = [name, line && `line ${line}`].filter(Boolean).join(", ");
    const by = `read by ${names(each(mine.map((t) => t.program)))}`;
    return lineOf(file, { note: plain(what ? `${what}, ${by}` : by), ...(to.length && { to }) });
  });

/** Each sub-agent that did something here, with what it did, and those that were started and told nothing of their work. */
function subAgentsIn(steps: Step[], traces: Trace[]): SecretLine[] {
  const all = new Map(steps.flatMap((s) => (s.sub ? [[s.sub.id, s.sub] as const] : [])));
  const lines = [...all.values()].map(({ id, name }) => {
    const did = figuresOf(
      // As its own steps, in which another sub-agent is one that it started.
      steps.filter((s) => s.sub?.id === id).map(({ sub: _, ...s }) => s),
      traces.filter((t) => t.sub?.id === id),
    );
    return { name: plain(name), folder: "", note: did.map((f) => f.label).join(", ") };
  });
  const starts = steps.flatMap((s) => startsOf(s) ?? []);
  // A sub-agent is known by its work, not by its start. Of the starts beyond those, the ones with another name come first.
  const known = [...all.values()].map((s) => s.name.replace(/ \d+$/, ""));
  const rest = starts.filter((name) => {
    const at = known.indexOf(name || "Sub-agent");
    if (at >= 0) known.splice(at, 1);
    return at < 0;
  });
  const more = Math.max(0, starts.length - all.size);
  return [
    ...lines,
    ...rest.slice(0, more).map((name) => ({ name: plain(name || "Sub-agent"), folder: "", note: "Started" })),
  ];
}

/** What is not zero, in order. */
export function figuresOf(steps: Step[], traces: Trace[]): Figure[] {
  const [sent, read] = [traces.filter((t) => isOf("sent", t)), traces.filter((t) => isOf("read", t))];
  const main = steps.filter(isMainOf);
  const [seen, changed, hosts] = [filesIn(steps, "read"), filesIn(steps, "file"), hostsOf(steps)];
  const sure = sent.every((t) => t.outcome === "sent");
  const commands = main.reduce((n, s) => n + (s.times ?? 1), 0);
  const subs = subAgentsIn(steps, traces);
  const all: Figure[] = [
    {
      kind: "sent",
      count: each(sent.map((t) => t.key)).length,
      label: `${plural(each(sent.map((t) => t.key)).length, "secret")} ${sure ? "" : "potentially "}transmitted`,
      lines: secretsIn(sent),
    },
    {
      kind: "read",
      count: each(read.map((t) => t.key)).length,
      label: `${plural(each(read.map((t) => t.key)).length, "secret")} accessed`,
      lines: secretsIn(read),
    },
    { kind: "subagents", count: subs.length, label: plural(subs.length, "sub-agent"), lines: subs },
    {
      kind: "commands",
      count: commands,
      label: plural(commands, "command"),
      lines: named(main.flatMap((s) => commandsIn(s.what))),
    },
    {
      kind: "tools",
      count: toolsOf(steps),
      label: plural(toolsOf(steps), "tool call"),
      lines: named(steps.filter(isTool).map((s) => `${s.verb} ${s.kind === "network" ? s.what : nameOf(s.what)}`)),
    },
    {
      kind: "files_read",
      count: seen.length,
      label: `${plural(seen.length, "file")} read`,
      lines: files(seen),
    },
    {
      kind: "files_changed",
      count: changed.length,
      label: `${plural(changed.length, "file")} changed`,
      lines: files(changed),
    },
    { kind: "hosts", count: hosts.length, label: `${plural(hosts.length, "site")} reached`, lines: named(hosts) },
  ];
  return all.filter((f) => f.count > 0);
}

/** "1,240" up to ten thousand, then "12k": an icon has no room for more. */
export const shortCount = (n: number) => (n < 10_000 ? n.toLocaleString("en-US") : `${Math.floor(n / 1000)}k`);
