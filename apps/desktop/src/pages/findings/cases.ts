// The recording findings of one finding's file: every way in which agents came to it, over the recordings of this computer.
// The same way in several recordings is one case.
import { useEffect, useMemo, useRef, useState } from "react";
import { short, type useActivity } from "../home/overview";
import { tracesAbout, type Recorded } from "../recordings/list";
import { bare, worstFirst, type Named, type Trace } from "../recordings/traces";

export interface Case {
  id: string;
  trace: Trace;
  agent: string;
  /** In milliseconds, the last time. */
  at: number;
  /** The conversations it happened in, the newest first. */
  recordings: string[];
}

/** So many recordings are opened for it, the newest. */
const MOST = 10;

interface Did {
  recording: string;
  agent: string;
  at: number;
  named: (Named & { at: number })[];
}

/** What the recordings' summaries say was done with a file, the newest first. */
function didTo(file: string, recorded: Recorded[]): Did[] {
  return recorded
    .flatMap((r) => {
      const all = new Map<string, Named & { at: number }>();
      for (const { outcome, what, from, at } of r.secrets) {
        const files = outcome === "sent" ? from : [what];
        if (!files.some((f) => short(f) === file)) continue;
        const key = `${outcome} ${what}`;
        if ((all.get(key)?.at ?? 0) < at) all.set(key, { kind: outcome, what, at });
      }
      const named = [...all.values()];
      return named.length ? [{ recording: r.id, agent: r.agent, at: Math.max(...named.map((n) => n.at)), named }] : [];
    })
    .sort((a, b) => b.at - a.at);
}

/** The traces of this file in one recording. What the lines do not tell, its summary does. */
async function tracesIn(file: string, { recording, agent, named }: Did): Promise<Trace[]> {
  const asked = named.map(({ kind, what }) => ({ kind, what }));
  const found = (await tracesAbout(recording, asked).catch(() => [])).filter((t) => short(t.file) === file);
  const left = named.filter(
    (n) =>
      !found.some((t) =>
        n.kind === "sent"
          ? t.outcome === "sent" && t.to === n.what
          : t.outcome === n.kind || (n.kind === "read" && (t.outcome === "sent" || t.outcome === "maybe")),
      ),
  );
  return [...found, ...left.map((n) => ({ ...bare(n, agent), file }))];
}

/** Undefined while nothing is known yet; null when this computer is not recorded. `name`: what the file calls the secret. */
export function useCases(
  { file, name }: { file: string; name?: string | null },
  { data }: ReturnType<typeof useActivity>,
): { cases?: Case[] | null; loading: boolean; left: number } {
  const recorded = data?.recorded;
  const did = useMemo(() => recorded && didTo(file, recorded), [file, recorded]);
  const [known, setKnown] = useState<ReadonlyMap<string, Trace[]>>(() => new Map());
  const asked = useRef(new Set<string>());
  const keyOf = (d: Did) => `${file} ${d.recording} ${d.at}`;
  useEffect(() => {
    void (async () => {
      for (const d of did?.slice(0, MOST) ?? []) {
        const key = `${file} ${d.recording} ${d.at}`;
        if (asked.current.has(key)) continue;
        asked.current.add(key);
        const traces = await tracesIn(file, d);
        setKnown((had) => new Map(had).set(key, traces));
      }
    })();
  }, [file, did]);
  if (!did) return { cases: data ? null : undefined, loading: !data, left: 0 };
  const shown = did.slice(0, MOST);
  const all = new Map<string, Case>();
  for (const d of shown)
    for (const trace of known.get(keyOf(d)) ?? []) {
      // Another secret of the same file has a finding of its own.
      if (trace.name && name && trace.name !== name) continue;
      const id = JSON.stringify([trace.id, d.agent]);
      const had = all.get(id);
      const at = trace.uses[0]?.at ?? d.named.find((n) => n.what === trace.to || n.kind === trace.outcome)?.at ?? d.at;
      if (had) had.recordings.push(d.recording);
      else all.set(id, { id, trace, agent: d.agent, at, recordings: [d.recording] });
    }
  return {
    cases: [...all.values()].sort((a, b) => worstFirst(a.trace, b.trace) || b.at - a.at),
    loading: shown.some((d) => !known.has(keyOf(d))),
    left: did.length - shown.length,
  };
}
