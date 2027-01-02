// A recording as a conversation: each prompt of the user with the agent's response to it, and what the agent did in between.
// No React in here.
import { isMainOf, toolsOf } from "./facts";
import type { Word } from "./recordings-model";
import { serverIn } from "./recordings-moments";
import type { Step } from "./recordings-steps";

/** A prompt, and everything until the next one. */
export interface Exchange {
  /** The same however much older is loaded, except for what came before the first prompt that is. */
  id: string;
  /** In seconds, as `until`. */
  t: number;
  until: number;
  /** None while the prompt is further back than what is loaded. */
  prompt?: Pick<Word, "text" | "chars"> & { t: number };
  reply?: Word;
  steps: Step[];
}

/** How the agent's process started says nothing of a conversation by itself. */
const opens = (s: Step) => s.kind === "agent" || !!serverIn(s) || !(isMainOf(s) || toolsOf([s]) || s.kind === "secret");

/** The exchanges of what is loaded, the oldest first. `steps` are in order, as `talk` is. */
export function exchangesOf(talk: Word[], steps: Step[]): Exchange[] {
  // What the agent's own program wrote to it starts nothing: the agent goes on with the same work.
  const prompts = talk.filter((w) => w.by === "user" && !w.automatic);
  const asked = steps.find((s) => s.kind === "asked");
  const starts: { t: number; prompt?: Exchange["prompt"] }[] = prompts.map((w) => ({
    t: w.t,
    prompt: { t: w.t, text: w.text, ...(w.chars && { chars: w.chars }) },
  }));
  // A request that was given as the agent started. Its hook tells of the same one later.
  if (asked && !prompts.length) starts.push({ t: -Infinity, prompt: { t: asked.t, text: asked.what } });
  else starts.unshift({ t: -Infinity });
  const all = starts.map(({ prompt }): Exchange => ({
    id: prompt ? `at ${prompt.t}` : "before",
    t: prompt?.t ?? 0,
    until: prompt?.t ?? 0,
    ...(prompt && { prompt }),
    steps: [],
  }));
  /** The last one that began by then. */
  const at = (t: number) => all[Math.max(0, starts.filter((s) => s.t <= t).length - 1)]!;
  for (const s of steps) if (s !== asked) at(s.t).steps.push(s);
  for (const w of talk) if (w.by === "agent" && w.text) at(w.t).reply = w;
  const [first, second] = all;
  if (first && second && !first.prompt && !first.reply && first.steps.every(opens)) {
    second.steps.unshift(...first.steps);
    all.shift();
  }
  for (const x of all) {
    x.t = x.prompt?.t ?? x.steps.find((s) => s.kind !== "agent")?.t ?? x.reply?.t ?? x.steps[0]?.t ?? 0;
    const ends = x.steps.map((s) => s.until ?? s.latest ?? s.t);
    x.until = x.reply?.t ?? ends.reduce((a, b) => Math.max(a, b), x.t);
  }
  return all.filter((x) => x.prompt || x.reply || x.steps.length > 0);
}
