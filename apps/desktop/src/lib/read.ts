import { useCallback, useEffect, useRef, useState } from "react";
import { messageOf, on, remembered } from "./bridge";

/**
 * What the server says has changed (`GET /v1/live/stream`). The last one comes from the recorder on this computer, in a
 * build that has it: it wrote something down.
 */
export type Topic = "inbox" | "connect" | "sessions" | "syncs" | "approvals" | "holds" | "access" | "recordings";

/** Whether only the recorder on this computer said so, which tells nothing about the server. */
export const fromRecorder = (topics: readonly Topic[]) => topics.length > 0 && topics.every((t) => t === "recordings");

export interface Read<T> {
  /** The last good answer; undefined until there is one. It stays while a newer one loads or fails. */
  data?: T;
  /** Why the last read failed. */
  error?: string;
  again: () => void;
}

/**
 * Reads something and keeps it fresh: again when one of `topics` changes, when the live stream opens, and when the
 * window comes to the front. Never on a timer. `read` is told whether only the recorder on this computer had news, which
 * can be often: then the server has nothing new to be asked for. `keep` names the answer to show at once on the next visit,
 * until the new one is there.
 */
export function useRead<T>(read: (local: boolean) => Promise<T>, topics: readonly Topic[], keep?: string): Read<T> {
  const [state, setState] = useState<{ data?: T; error?: string }>(() =>
    keep && remembered().has(keep) ? { data: remembered().get(keep) as T } : {},
  );
  const kept = useRef(keep);
  kept.current = keep;
  const latest = useRef(read);
  latest.current = read;
  const wanted = useRef(topics);
  wanted.current = topics;
  const turn = useRef(0);
  const reads = useRef(false);
  /** What came meanwhile: from the recorder only, or from elsewhere too. */
  const missed = useRef<"local" | "any">(undefined);
  const go = useCallback((local: boolean) => {
    const mine = ++turn.current;
    reads.current = true;
    missed.current = undefined;
    const done = (next: (s: { data?: T; error?: string }) => { data?: T; error?: string }) => {
      if (mine !== turn.current) return;
      reads.current = false;
      setState(next);
      if (missed.current) go(missed.current === "local");
    };
    const memory = remembered();
    latest.current(local).then(
      (data) => {
        if (kept.current && mine === turn.current) memory.set(kept.current, data);
        done(() => ({ data }));
      },
      (e: unknown) => done((s) => ({ ...s, error: messageOf(e) })),
    );
  }, []);
  const again = useCallback(() => go(false), [go]);
  useEffect(() => {
    again();
    const stop = on<Topic[]>("live", (changed) => {
      if (changed.length && !changed.some((t) => wanted.current.includes(t))) return;
      // News can come faster than an answer: the one on its way is shown, and then what came since is read.
      const local = fromRecorder(changed);
      if (reads.current) missed.current = local && missed.current !== "any" ? "local" : "any";
      else go(local);
    });
    window.addEventListener("focus", again);
    return () => {
      turn.current++;
      stop();
      window.removeEventListener("focus", again);
    };
  }, [again, go]);
  return { ...state, again };
}
