// A recording at a glance: the steps of recordings-steps.ts, put together into a few plain moments ("Read 4 files", "Ran
// git commit and npm test"). What a reader must not miss (a secret that left, a program nobody asked for) always stands
// alone. No React in here.
import { EARLIER, GIT, here, type SubAgent } from "./recordings-model";
import { BRIEF, startsOf, type Effect, type Step } from "./recordings-steps";

export type MomentKind =
  | "asked"
  | "agent"
  | "secret"
  | "server"
  | "command"
  | "git"
  | "test"
  | "package"
  | "container"
  | "edit"
  | "read"
  | "web"
  | "tool"
  | "subagent"
  | "program";

export interface Moment {
  id: string;
  kind: MomentKind;
  title: string;
  /** What it was about, by name. */
  detail?: string;
  /** When its first step began, in seconds, as `latest` and `until`. */
  t: number;
  /** When its last step began. */
  latest: number;
  until?: number;
  /** How many of its steps failed. */
  failed: number;
  /** Files it changed and sites it reached beyond what the title says. */
  files: string[];
  sites: string[];
  steps: Step[];
  /** The sub-agent that did it. */
  sub?: SubAgent;
  /** What ran meanwhile, the agent's hooks mostly: no tool call is known to have asked for it. */
  itself: Step[];
}

export const plural = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** Whether these say the same, so that what is drawn can stay: a recording that goes on is told anew each time. */
export function sameMoment(a: Moment, b: Moment): boolean {
  const list = (x: readonly string[], y: readonly string[]) => x.length === y.length && x.every((v, i) => v === y[i]);
  // Its own fields only: a command also names the one that started it.
  const size = (s: Step) => {
    let n = 0;
    for (const c of s.commands) {
      n += 1 + c.text.length;
      for (const d of c.deeds)
        n +=
          1 +
          d.times +
          (d.bytes ?? 0) +
          (d.text?.length ?? 0) +
          (d.secret ? 1 : 0) +
          (d.secretsOf?.length ?? 0) +
          (d.maybe?.length ?? 0) +
          (d.held?.length ?? 0);
    }
    return n;
  };
  const step = (x: Step, y: Step) =>
    x.id === y.id &&
    x.verb === y.verb &&
    x.what === y.what &&
    x.failed === y.failed &&
    x.times === y.times &&
    x.effects.length === y.effects.length &&
    x.effects.every((e, i) => e.verb === y.effects[i]!.verb && list(e.names, y.effects[i]!.names)) &&
    size(x) === size(y);
  return (
    a.id === b.id &&
    a.kind === b.kind &&
    a.title === b.title &&
    a.sub?.name === b.sub?.name &&
    a.detail === b.detail &&
    a.t === b.t &&
    a.latest === b.latest &&
    a.until === b.until &&
    a.failed === b.failed &&
    list(a.files, b.files) &&
    list(a.sites, b.sites) &&
    a.steps.length === b.steps.length &&
    a.steps.every((s, i) => step(s, b.steps[i]!)) &&
    a.itself.length === b.itself.length &&
    a.itself.every((s, i) => step(s, b.itself[i]!))
  );
}

/** The last part of a path, or the whole text when it is none. */
export const nameOf = (path: string) =>
  path
    .replace(/[\\/]+$/, "")
    .split(/[\\/]/)
    .at(-1) || path;

/** A path in the user's own folder starts with "~". */
export const home = (text: string) => text.replace(/(^| )(\/Users|\/home)\/[^/\s]+(?=\/)/g, "$1~");

/** "a, b and 3 more": never a long list. */
export function names(all: string[], most = 3): string {
  const some = [...new Set(all)];
  if (some.length > most) return `${some.slice(0, most).join(", ")} and ${some.length - most} more`;
  return some.length < 2 ? (some[0] ?? "") : `${some.slice(0, -1).join(", ")} and ${some.at(-1)}`;
}

/** Programs that do many things, so the next word says which. */
const WITH_WORD =
  /^(git|npm|npx|pnpm|yarn|bun|bunx|deno|cargo|docker|podman|just|make|gh|kubectl|helm|go|uv|uvx|pip|pip3|brew|apt|apt-get|aws|gcloud|az|tofu|terraform|python|python3|node|bash|sh|zsh|systemctl|launchctl|smith)$/;
/** What a shell does around a command, which says nothing about it. */
const AROUND =
  /^(cd|export|set|unset|echo|printf|sleep|wait|true|false|for|done|fi|case|esac|source|local|read|exit|trap|return|break|continue|pushd|popd|\.|:|\[|\[\[|\{|\}|\(|\))$/;
/** Programs that only start another one. */
const BEFORE =
  /^(do|if|then|elif|else|while|until|!|sudo|env|time|command|exec|nohup|nice|timeout|xargs|builtin|\d+[smh]?|\w+=.*)$/;
/** Options that take the next word with them. */
const TAKES = /^(-[CceEpwu]|--prefix|--cwd|--manifest-path|--workdir|--name|--env)$/;

/** What only shortens or sorts the output of the command before it in a pipe. */
const FILTER = /^(head|tail|grep|egrep|rg|sort|uniq|wc|cut|tr|sed|awk|jq|cat|less|more|column|fold)$/;

/** The words of each command in a line of shell, without its quotes, here-documents and redirections. */
function parts(text: string): string[][] {
  const line = text
    .replace(/<<-?\s*(["']?)(\w+)\1[^]*?(\n\s*\2(?=\s|$)|$)/g, " ")
    .replaceAll("Application Support/", "Application_Support/")
    .replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, (s) => (/\s/.test(s) ? "…" : s.slice(1, -1)))
    .replace(/\d*[<>]+&?\s*[^\s;|&]*/g, " ");
  return line.split(/&&|\|\||[;\n&]/).flatMap((pipeline) =>
    pipeline
      .split("|")
      .map((x) =>
        x
          .replace(/^[\s({]+/, "")
          .split(/\s+/)
          .filter(Boolean),
      )
      .filter((x, i) => x.length > 0 && !(i > 0 && FILTER.test(nameOf(x[0]!)))),
  );
}

/** What one command is, in one or two words: "git commit", "npm run test", "server.mjs". */
function brief(words: string[]): string {
  const from = words.findIndex((w) => !BEFORE.test(w) && !w.startsWith("-"));
  if (from < 0) return "";
  const program = nameOf(words[from]!);
  if (AROUND.test(program) || !/^[\w@][\w.@+-]*$/.test(program)) return "";
  if (!WITH_WORD.test(program)) return program;
  const rest: string[] = [];
  for (let i = from + 1; i < words.length && rest.length < 2; i++) {
    const w = words[i]!;
    if (TAKES.test(w)) i++;
    else if (!w.startsWith("-")) rest.push(nameOf(w));
  }
  const [word, next] = rest.filter((w) => /^[\w@][\w.:@+-]*$/.test(w));
  if (!word) return program;
  return `${program} ${word === "run" && next ? `run ${next}` : word}`;
}

/** The commands in a line of shell, by name. */
export function commandsIn(text: string): string[] {
  if (text === EARLIER) return [text];
  const all = parts(text);
  const said = [...new Set(all.map(brief).filter(Boolean))];
  return said.length > 0 ? said : [nameOf(all[0]?.[0] ?? text)];
}

const LAUNCHERS = /^(docker|podman|npx|npm|node|bun|bunx|deno|uv|uvx|python|python3)$/;
const MCP = /(^|[^a-z])mcp([^a-z]|$)/i;

/** The MCP server a command starts, by name: agents start theirs as they open. */
export function serverIn(step: Step): string | undefined {
  if (step.kind !== "run" || step.commands[0]?.tool) return undefined;
  const words = parts(step.what)[0] ?? [];
  const program = nameOf(words[0] ?? "");
  const word = words.find((w) => MCP.test(w) && !w.startsWith("-") && !w.includes("://"));
  if (!word || !(LAUNCHERS.test(program) || word === words[0])) return undefined;
  const name = nameOf(word).replace(/^(.[^@=:]*)(@|==|:).*$/, "$1");
  if (MCP.test(name)) return name;
  // "design-system/mcp/server.mjs" is known by its folder.
  return word.split("/").slice(0, 2).join("/");
}

/** The picture for a command, by the first of its programs that has one. */
function commandKind(said: string[]): MomentKind {
  for (const c of said) {
    if (/\b(test|vitest|jest|pytest|playwright|nextest)\b/.test(c)) return "test";
    if (/^(git|gh)\b/.test(c)) return "git";
    if (/^(docker|podman|kubectl|helm)\b/.test(c)) return "container";
    if (/^(brew|apt|apt-get|pip|pip3)\b|^(npm|pnpm|yarn|bun|uv) (install|i|ci|add|sync)$/.test(c)) return "package";
  }
  return "command";
}

/** The agent's own start. While that is not loaded, a step of this kind is what it did itself. */
const started = (s: Step) => s.kind === "agent" && s.verb === "Started";
const sends = (s: Step) => s.kind === "secret" || s.effects.some((e) => e.kind === "secret");

/** One moment covers no more of the clock than this, in seconds, so that hours of commands are not one line. */
const WINDOW = 120;
/** A command that no tool call is known to have asked for: a hook mostly. */
export const beside = (s: Step) => s.kind === "run" && !!(s.unasked || s.meanwhile);
/** What the agent ran by itself. It stands with the work it ran beside. */
const ITSELF = "itself";

/** Steps of one group that follow each other are one moment. The ones with no group stand alone. */
function groupOf(s: Step): string | undefined {
  if (sends(s) || ["asked", "agent", "program"].includes(s.kind)) return undefined;
  if (serverIn(s)) return "server";
  if (beside(s)) return ITSELF;
  return `${startsOf(s) === undefined ? s.kind : "starts"} ${s.sub?.id ?? ""}`;
}

const distinct = (steps: Step[], kind: Effect["kind"]) => [
  ...new Set(
    steps.flatMap((s) => s.effects.filter((e) => e.kind === kind && e.verb !== "Looked up").flatMap((e) => e.names)),
  ),
];

const site = (what: string) => {
  try {
    return new URL(what).host || what;
  } catch {
    return what;
  }
};

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** The title, and what it was about when the title does not say. */
function words(steps: Step[]): Pick<Moment, "kind" | "title" | "detail"> {
  const first = steps[0]!;
  if (sends(first)) {
    const leak = first.effects.find((e) => e.kind === "secret");
    // Several files are a number, and their names stand under it.
    if (leak && leak.names.length > 1 && leak.names.every((n) => /[\\/]/.test(n)))
      return {
        kind: "secret",
        title: `${leak.verb} ${leak.names.length} files`,
        detail: names(leak.names.map(nameOf)),
      };
    const title = leak
      ? `${leak.verb.replace(/ from (.*) to$/, (_, from: string) => ` from ${names(from.split(" and ").map(nameOf))} to`)} ${names(leak.names.map(nameOf))}`
      : `${first.verb} ${first.what}`;
    const by =
      first.kind === "run" || first.kind === "program"
        ? names(commandsIn(first.what))
        : leak && first.kind === "secret" && "the agent itself";
    return { kind: "secret", title, ...(by && { detail: `By ${by}` }) };
  }
  if (first.kind === "asked") return { kind: "asked", title: first.what };
  if (first.kind === "agent")
    return { kind: "agent", title: started(first) ? `${first.what || "The agent"} started` : first.what };
  if (first.kind === "program") {
    return {
      kind: "program",
      title: `${names(commandsIn(first.what))} ran`,
      detail: "The agent did not start it, but it opened a file the agent wrote",
    };
  }
  const servers = steps.map(serverIn);
  if (servers[0]) {
    const all = [...new Set(servers as string[])];
    return all.length === 1
      ? { kind: "server", title: `Started the MCP server ${all[0]}` }
      : { kind: "server", title: `Started ${all.length} MCP servers`, detail: names(all) };
  }
  if (first.kind === "file") {
    const files = [...new Set(steps.map((s) => s.what))];
    if (files.length === 1) return { kind: "edit", title: `${steps.at(-1)!.verb} ${nameOf(files[0]!)}` };
    return { kind: "edit", title: `Edited ${files.length} files`, detail: names(files.map(nameOf)) };
  }
  if (first.kind === "read") {
    const files = [...new Set(steps.filter((s) => s.verb !== "Searched for").map((s) => s.what))];
    const searches = steps.filter((s) => s.verb === "Searched for");
    const said = [
      files.length === 1 ? `read ${nameOf(files[0]!)}` : files.length > 0 && `read ${files.length} files`,
      searches.length === 1 && files.length === 0
        ? `searched for ${searches[0]!.what}`
        : searches.length > 0 && `searched ${searches.length === 1 ? "once" : `${searches.length} times`}`,
    ].filter(Boolean);
    return {
      kind: "read",
      title: capital(said.join(" and ")),
      ...(files.length > 1 && { detail: names(files.map(nameOf)) }),
    };
  }
  if (first.kind === "network") {
    const sites = [...new Set(steps.map((s) => site(s.what)))];
    return sites.length === 1
      ? { kind: "web", title: `Opened ${sites[0]}` }
      : { kind: "web", title: `Opened ${sites.length} sites`, detail: names(sites) };
  }
  const starts = steps.map(startsOf);
  if (starts[0] !== undefined) {
    if (steps.length === 1) return { kind: "subagent", title: `${first.verb} ${first.what}` };
    const said = (starts as string[]).filter(Boolean);
    return {
      kind: "subagent",
      title: `Started ${steps.length} sub-agents`,
      ...(said.length > 0 && { detail: names(said) }),
    };
  }
  if (first.kind === "tool") {
    const tools = [...new Set(steps.map((s) => s.what))];
    return tools.length === 1
      ? { kind: "tool", title: `Used ${tools[0]}` }
      : { kind: "tool", title: `Used ${tools.length} tools`, detail: names(tools) };
  }
  const said = [...new Set(steps.flatMap((s) => commandsIn(s.what)))];
  const kind = commandKind(said);
  if (steps.length === 1 || said.length < 3) return { kind, title: `Ran ${names(said)}` };
  return { kind, title: `Ran ${steps.length} commands`, detail: names(said, 4) };
}

/** A command that is too long to be a title is told by its programs. */
const SHORT = 60;

/** The picture and the title of one step, whatever it led to. `code`: the command itself, when the title does not say it. */
export function headOf(step: Step): { kind: MomentKind; title: string; code?: string; whole?: boolean } {
  const { kind, title } = words([{ ...step, effects: [] }]);
  if (step.kind !== "run" && step.kind !== "program") return { kind, title: `${step.verb} ${step.what}`.trim() };
  const code = step.what.trim();
  return code.length <= SHORT && !code.includes("\n")
    ? { kind, title: step.verb, code, whole: true }
    : { kind, title, code };
}

/** Files the agent meant to change: not what Git writes for itself, or what was gone again at once. */
const changed = (steps: Step[]) =>
  distinct(
    steps.map((s) => ({ ...s, effects: s.effects.filter((e) => e.verb !== BRIEF) })),
    "file",
  ).filter((f) => !GIT.test(f));

/** The moments of a recording, from its start. */
export function momentsOf(steps: Step[]): Moment[] {
  const groups: { key?: string; window: number; steps: Step[]; itself: Step[] }[] = [];
  const latest = new Map<string | undefined, (typeof groups)[number]>();
  for (const s of steps) {
    const key = groupOf(s);
    // By the clock and not from the first step: that one is another when older steps come.
    const window = Math.floor(s.t / WINDOW);
    const own = key === ITSELF;
    // Sub-agents work side by side: each goes on with its own line, however their steps follow each other.
    const last = own ? groups.at(-1) : (latest.get(s.sub?.id) ?? groups.at(-1));
    if (key && last?.key && last.window === window && (own || last.key === key || last.key === ITSELF)) {
      if (!own) last.key = key;
      last[own ? "itself" : "steps"].push(s);
    } else {
      const group = { ...(key && { key }), window, steps: own ? [] : [s], itself: own ? [s] : [] };
      groups.push(group);
      latest.set(s.sub?.id, group);
    }
  }
  const moments = groups.map((g) => {
    // Nothing but what no tool call asked for: that is what the line is about then.
    const alone = g.steps.length === 0;
    const all = alone ? g.itself : g.steps;
    const aside = alone ? [] : g.itself;
    const ends = all.map((s) => s.until);
    const until = ends.every((x) => x !== undefined) ? Math.max(...(ends as number[])) : undefined;
    const own = started(all[0]!) || all[0]!.kind === "asked";
    const said = words(all);
    return {
      id: all[0]!.id,
      ...said,
      ...(all[0]!.sub && { sub: all[0]!.sub }),
      ...(alone && all.every((s) => s.unasked) && { title: `The agent itself ${said.title.replace(/^Ran/, "ran")}` }),
      t: all[0]!.t,
      latest: Math.max(...all.map((s) => s.latest ?? s.t)),
      ...(until !== undefined && { until }),
      failed: all.filter((s) => s.failed).length,
      // What nobody asked for is not hidden when it changed files or reached a site.
      files: own ? [] : changed([...all, ...aside]),
      sites: own || all.some(sends) ? [] : distinct([...all, ...aside], "network").filter((x) => !here(x)),
      steps: all,
      itself: aside,
    };
  });
  // As their times say: what two sub-agents did side by side ends in another order than it began.
  return latest.size > 1 ? moments.sort((a, b) => a.latest - b.latest) : moments;
}
