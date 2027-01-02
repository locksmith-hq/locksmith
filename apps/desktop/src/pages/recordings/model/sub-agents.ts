// The sub-agents of a recording: agents that the agent started for a part of its work. Who made a call is told by the
// call itself, in the hook or in the agent's own file of its session, and not every agent says it in both.
import type { Row } from "./types";
import { str } from "./words";
import { grouped, type Call } from "./under";

/** A sub-agent. */
export interface SubAgent {
  /** The agent's own id for it. */
  id: string;
  /** What the agent calls it, its kind mostly ("Explore"), with a number where several have that name. */
  name: string;
}

/** Tools with which an agent starts a sub-agent. */
const STARTS = /^(agent|task|invoke_agent|\w*spawn_(agent|teammate)|((run|use|start|invoke|launch)_?)?sub_?agents?)$/i;
const isStart = (tool: string) => STARTS.test(tool);

/** What the row of a call says: which sub-agent made it, and which one it starts. */
export function saidOfSubAgents(r: Row): Pick<Call, "by_sub" | "starts"> {
  const { id, kind, starts } = (r.sub ?? {}) as Record<string, unknown>;
  return { ...(str(id) && { by_sub: { id: str(id), name: str(kind) } }), ...(str(starts) && { starts: str(starts) }) };
}

/** Names that say no more than that it is one. */
const PLAIN = /^(default|sub-?agent|agent|worker)?$/i;

/** Two sources tell of one call within this, in seconds: some agents write theirs when the call is over. */
const NEAR = 30;
const key = (c: Call) => JSON.stringify([c.session, c.tool, c.asks]);

/** Says of each call which sub-agent made it. `others`: the calls of the sources that the story is not told from. */
export function nameSubAgents(calls: Call[], others: Call[]) {
  const byId = new Map(others.flatMap((c) => (c.id ? [[JSON.stringify([c.session, c.id]), c] as const] : [])));
  const alike = new Map<string, Call[]>();
  for (const c of others) alike.set(key(c), [...(alike.get(key(c)) ?? []), c]);
  for (const c of calls) {
    let same = c.id ? byId.get(JSON.stringify([c.session, c.id])) : undefined;
    if (!same) {
      // The main agent may run the same words at the same moment, so each is taken once, the nearest first.
      const some = alike.get(key(c)) ?? [];
      const near = some.filter((x) => Math.abs(x.t - c.t) < NEAR && !(x.id && c.id));
      same = near.sort((a, b) => Math.abs(a.t - c.t) - Math.abs(b.t - c.t))[0];
      if (same) some.splice(some.indexOf(same), 1);
    }
    if (!same) continue;
    c.by_sub ??= same.by_sub;
    c.starts ||= same.starts;
  }
  const kinds = new Map<string, string>();
  for (const { by_sub: sub } of [...calls, ...others])
    if (sub && !(kinds.get(sub.id) ?? "")) kinds.set(sub.id, PLAIN.test(sub.name) ? "" : sub.name);
  // Gemini CLI does not say what one is called, only what was started. That is its name when nothing else was at work.
  for (const [id, kind] of kinds) {
    if (kind) continue;
    const { t, session } = calls.find((c) => c.by_sub?.id === id) ?? others.find((c) => c.by_sub?.id === id)!;
    const open = calls.filter((c) => c.session === session && c.t <= t && c.until >= t && isStart(c.tool));
    const all = new Set(open.map((c) => (PLAIN.test(c.starts ?? "") ? "" : c.starts!)));
    if (all.size === 1) kinds.set(id, [...all][0]!);
  }
  const many = grouped([...kinds], ([, kind]) => kind || "Sub-agent");
  const named = new Map<string, SubAgent>();
  for (const [name, of] of many)
    for (const [i, [id]] of of.entries()) named.set(id, { id, name: of.length > 1 ? `${name} ${i + 1}` : name });
  for (const c of calls) {
    if (c.by_sub) c.sub = named.get(c.by_sub.id)!;
    if (isStart(c.tool) || c.starts) c.starts = PLAIN.test(c.starts ?? "") ? "" : c.starts!;
  }
}
