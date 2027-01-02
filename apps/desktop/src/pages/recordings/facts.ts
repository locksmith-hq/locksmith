// What the agent did in some steps, as figures with the names behind them: the icons below a response. No React in here.
import { here } from "./recordings-model";
import { beside, commandsIn, nameOf, plural } from "./recordings-moments";
import { BRIEF, host, type Step } from "./recordings-steps";
import type { Trace } from "./traces";

/** The worst first, which is also the order on the page. */
export type FactKind = "sent" | "read" | "commands" | "tools" | "files_read" | "files_changed" | "hosts";

export interface Figure {
  kind: FactKind;
  count: number;
  label: string;
  /** What it counts, each once. */
  names: string[];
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
    if (kind === "commands") return isMainOf(s);
    if (kind === "tools") return isTool(s);
    if (kind === "hosts") return hostsOf([s]).length > 0;
    return filesIn([s], kind === "files_read" ? "read" : "file").length > 0;
  });
}
const isOf = (kind: FactKind, t: Trace) =>
  kind === "sent" ? t.outcome === "sent" || t.outcome === "maybe" : kind === "read" && t.outcome === "read";

/** What is not zero, in order. */
export function figuresOf(steps: Step[], traces: Trace[]): Figure[] {
  const [sent, read] = [traces.filter((t) => isOf("sent", t)), traces.filter((t) => isOf("read", t))];
  const main = steps.filter(isMainOf);
  const [files, changed, hosts] = [filesIn(steps, "read"), filesIn(steps, "file"), hostsOf(steps)];
  const sure = sent.every((t) => t.outcome === "sent");
  const secret = (t: Trace) => `${t.name ? `${t.name} in ` : ""}${nameOf(t.file)}`;
  const commands = main.reduce((n, s) => n + (s.times ?? 1), 0);
  const all: Figure[] = [
    {
      kind: "sent",
      count: each(sent.map((t) => t.key)).length,
      label: `${plural(each(sent.map((t) => t.key)).length, "secret")} ${sure ? "" : "potentially "}transmitted`,
      names: each(sent.map((t) => `${secret(t)} to ${t.to}`)),
    },
    {
      kind: "read",
      count: each(read.map((t) => t.key)).length,
      label: `${plural(each(read.map((t) => t.key)).length, "secret")} accessed`,
      names: each(read.map(secret)),
    },
    {
      kind: "commands",
      count: commands,
      label: plural(commands, "command"),
      names: each(main.flatMap((s) => commandsIn(s.what))),
    },
    {
      kind: "tools",
      count: toolsOf(steps),
      label: plural(toolsOf(steps), "tool call"),
      names: each(steps.filter(isTool).map((s) => `${s.verb} ${s.kind === "network" ? s.what : nameOf(s.what)}`)),
    },
    {
      kind: "files_read",
      count: files.length,
      label: `${plural(files.length, "file")} read`,
      names: files.map(nameOf),
    },
    {
      kind: "files_changed",
      count: changed.length,
      label: `${plural(changed.length, "file")} changed`,
      names: changed.map(nameOf),
    },
    { kind: "hosts", count: hosts.length, label: `${plural(hosts.length, "site")} reached`, names: hosts },
  ];
  return all.filter((f) => f.count > 0);
}

/** "1,240" up to ten thousand, then "12k": an icon has no room for more. */
export const shortCount = (n: number) => (n < 10_000 ? n.toLocaleString("en-US") : `${Math.floor(n / 1000)}k`);
