import { useCallback, useEffect, useRef, useState } from "react";
import { messageOf, on } from "./bridge";

/**
 * What the server says has changed (`GET /v1/live/stream`). The last two come from the recorder on this computer, in a
 * build that has it: it wrote something down, and the server took some of it.
 */
export type Topic =
  | "inbox"
  | "connect"
  | "sessions"
  | "syncs"
  | "approvals"
  | "holds"
  | "access"
  | "recordings"
  | "recordings_sent";

/** Whether only the recorder on this computer said so, which tells nothing about the server. */
export const fromRecorder = (topics: readonly Topic[]) =>
  topics.length > 0 && topics.every((t) => t === "recordings" || t === "recordings_sent");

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
 * can be often: then the server has nothing new to be asked for.
 */
export function useRead<T>(read: (local: boolean) => Promise<T>, topics: readonly Topic[]): Read<T> {
  const [state, setState] = useState<{ data?: T; error?: string }>({});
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
    latest.current(local).then(
      (data) => done(() => ({ data })),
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
