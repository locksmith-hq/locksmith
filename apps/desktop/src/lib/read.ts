import { useCallback, useEffect, useRef, useState } from "react";
import { messageOf, on } from "./bridge";

/** What the server says has changed (`GET /v1/live/stream`). */
export type Topic = "inbox" | "connect" | "sessions" | "syncs" | "approvals" | "holds" | "access";

export interface Read<T> {
  /** The last good answer; undefined until there is one. It stays while a newer one loads or fails. */
  data?: T;
  /** Why the last read failed. */
  error?: string;
  again: () => void;
}

/**
 * Reads something and keeps it fresh: again when one of `topics` changes, when the live stream opens, and when the
 * window comes to the front. Never on a timer.
 */
export function useRead<T>(read: () => Promise<T>, topics: readonly Topic[]): Read<T> {
  const [state, setState] = useState<{ data?: T; error?: string }>({});
  const latest = useRef(read);
  latest.current = read;
  const turn = useRef(0);
  const again = useCallback(() => {
    const mine = ++turn.current;
    latest.current().then(
      (data) => mine === turn.current && setState({ data }),
      (e: unknown) => mine === turn.current && setState((s) => ({ ...s, error: messageOf(e) })),
    );
  }, []);
  const key = topics.join();
  useEffect(() => {
    again();
    const stop = on<Topic[]>("live", (changed) => {
      if (!changed.length || changed.some((t) => key.split(",").includes(t))) again();
    });
    window.addEventListener("focus", again);
    return () => {
      turn.current++;
      stop();
      window.removeEventListener("focus", again);
    };
  }, [again, key]);
  return { ...state, again };
}
