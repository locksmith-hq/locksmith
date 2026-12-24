// Live updates: the server says that something changed ("sessions"), and what is on screen reads it again. One
// connection per visible tab. A message carries no data, so a page reads through the API as it always does, and a
// message that is missed costs nothing: everything on screen is read again whenever the connection opens.
import { createParser } from "eventsource-parser";
import { useEffect, useRef, useSyncExternalStore } from "react";

/** What the server can say has changed (`Topic` in services/control-plane/src/live.rs). */
export type Topic = "inbox" | "connect" | "sessions" | "syncs" | "approvals" | "holds" | "access";

/** A re-read waits up to this long, at random, so many open consoles do not all read at the same moment. */
const SPREAD_MS = 1_000;
/** One part of the page reads again at most this often. */
const FLOOR_MS = 5_000;
/** A hidden tab keeps its connection this long: a browser opens few of them to one address, and other tabs need one. */
const HIDDEN_MS = 15_000;
/** The server sends something every 15 seconds; a connection silent for this long is dead (a laptop that slept). */
const SILENT_MS = 45_000;
const RETRY_MS = 1_000;
const RETRY_MAX_MS = 60_000;
/** A connection that ends sooner than this counts as a failed try, so a proxy that cuts each one is not hammered. */
const STEADY_MS = 10_000;
/** A connection missing for this long is worth telling the user about. */
const LOST_MS = 20_000;
/** A page nobody has touched for this long reads nothing, so the API's database can sleep. */
export const IDLE_MS = 10 * 60_000;

let lastInput = Date.now();
let watching = false;

function watch(): void {
  if (watching || typeof document === "undefined") return;
  watching = true;
  const touched = () => {
    lastInput = Date.now();
    readMissed();
  };
  for (const e of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    document.addEventListener(e, touched, { passive: true, capture: true });
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      touched();
      link?.shown();
    } else link?.hidden();
  });
  window.addEventListener("online", () => link?.retry());
}

/** True while the page is visible and someone used it in the last {@link IDLE_MS}. */
export function inUse(now = Date.now()): boolean {
  if (typeof document === "undefined") return false;
  watch();
  return document.visibilityState === "visible" && now - lastInput < IDLE_MS;
}

// ---- what reads again ----

interface Reader {
  read: () => void;
  /** When it last read because of a message. */
  at: number;
  waiting?: ReturnType<typeof setTimeout>;
  /** Something changed while nobody was at the page: read at the next touch. */
  missed: boolean;
}

const readers = new Map<Topic, Set<Reader>>();

function due(r: Reader): void {
  if (!inUse()) {
    r.missed = true;
    return;
  }
  if (r.waiting) return; // the read to come sees this change too
  const wait = Math.max(r.at + FLOOR_MS - Date.now(), 0) + Math.random() * SPREAD_MS;
  r.waiting = setTimeout(() => {
    r.waiting = undefined;
    if (!inUse()) {
      r.missed = true;
      return;
    }
    r.at = Date.now();
    r.missed = false;
    r.read();
  }, wait);
}

function readMissed(): void {
  for (const set of readers.values()) for (const r of set) if (r.missed) due(r);
}

function readAll(): void {
  for (const set of readers.values()) for (const r of set) due(r);
}

/** Calls `read` when the server says `topic` changed. Returns what stops it. Nothing calls it without live updates. */
export function onLive(topic: Topic, read: () => void): () => void {
  const reader: Reader = { read, at: 0, missed: false };
  const set = readers.get(topic) ?? new Set();
  readers.set(topic, set.add(reader));
  return () => {
    clearTimeout(reader.waiting);
    set.delete(reader);
  };
}

/** Reads `topic` again as if the server had said it changed, for what changes by time alone. */
export function changed(topic: Topic): void {
  readers.get(topic)?.forEach(due);
}

/** {@link onLive} for as long as the component shows (and `on`). */
export function useLive(topic: Topic, read: () => void, on = true): void {
  const latest = useRef(read);
  useEffect(() => {
    latest.current = read;
  });
  useEffect(() => (on ? onLive(topic, () => latest.current()) : undefined), [topic, on]);
}

// ---- the connection ----

/** Opens the server's stream of events; it ends when `signal` is aborted. */
export type OpenStream = (signal: AbortSignal) => Promise<Response>;

type State = "off" | "on" | "lost";
let state: State = "off";
const listeners = new Set<() => void>();
function setState(next: State): void {
  if (state === next) return;
  state = next;
  for (const l of listeners) l();
}

interface Link {
  shown(): void;
  hidden(): void;
  retry(): void;
  stop(): void;
}
let link: Link | undefined;

function connect(open: OpenStream): Link {
  let current: AbortController | undefined;
  let again: ReturnType<typeof setTimeout> | undefined;
  let leaving: ReturnType<typeof setTimeout> | undefined;
  let losing: ReturnType<typeof setTimeout> | undefined;
  let failures = 0;
  let upAt = 0;

  const drop = () => {
    clearTimeout(again);
    current?.abort();
    current = undefined;
  };
  const stop = () => {
    drop();
    clearTimeout(leaving);
    clearTimeout(losing);
    losing = undefined;
    setState("off");
  };
  const up = () => {
    upAt = Date.now();
    clearTimeout(losing);
    losing = undefined;
    setState("on");
    readAll();
  };
  const down = () => {
    if (upAt && Date.now() - upAt > STEADY_MS) failures = 0;
    upAt = 0;
    const wait = Math.min(RETRY_MS * 2 ** failures++, RETRY_MAX_MS);
    clearTimeout(again);
    again = setTimeout(() => void run(), wait * (0.5 + Math.random() / 2));
  };

  const run = async () => {
    if (current || document.visibilityState !== "visible") return;
    const mine = new AbortController();
    current = mine;
    if (state !== "lost") losing ??= setTimeout(() => setState("lost"), LOST_MS);
    let silent: ReturnType<typeof setTimeout> | undefined;
    const heard = () => {
      clearTimeout(silent);
      silent = setTimeout(() => mine.abort(), SILENT_MS);
    };
    let greeted = false;
    try {
      heard();
      const res = await open(mine.signal);
      // The server has none after all (404), or the sign-in ended (401): trying again changes neither.
      if (res.status === 404 || res.status === 401) {
        if (link === self) link = undefined;
        // It may be this user who is no longer let in: the console looks at their own access once.
        changed("access");
        return stop();
      }
      if (!res.ok || !res.body) throw new Error(`live updates: status ${res.status}`);
      const parser = createParser({
        onEvent: ({ data }) => {
          if (!greeted) {
            greeted = true;
            up();
          }
          const { topics } = JSON.parse(data) as { topics: Topic[] };
          topics.forEach(changed);
        },
      });
      const text = new TextDecoder();
      const body = res.body.getReader();
      for (;;) {
        const { done, value } = await body.read();
        if (done) break;
        heard();
        parser.feed(text.decode(value, { stream: true }));
      }
    } catch {
      // Refused, cut off or silent: `down` tries again.
    } finally {
      clearTimeout(silent);
      // Still the open one: it ended by itself. Otherwise the tab was hidden or the console moved on.
      if (current === mine) {
        current = undefined;
        down();
      }
    }
  };

  const self: Link = {
    shown() {
      clearTimeout(leaving);
      clearTimeout(again);
      void run();
    },
    hidden() {
      clearTimeout(losing);
      losing = undefined;
      clearTimeout(leaving);
      leaving = setTimeout(drop, HIDDEN_MS);
    },
    retry() {
      failures = 0;
      clearTimeout(again);
      void run();
    },
    stop,
  };
  void run();
  return self;
}

/** The server offers live updates: connect, and stay connected while the tab is visible. */
export function startLive(open: OpenStream): void {
  watch();
  link?.stop();
  link = connect(open);
}

/** The server offers none. */
export function stopLive(): void {
  link?.stop();
  link = undefined;
}

/** True where the server tells the console what changed, so nothing here asks on a timer. */
export const liveOffered = (): boolean => link !== undefined;

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => void listeners.delete(l);
};

/** True when the server offers live updates and this page has not had them for a while. */
export const useLiveLost = (): boolean => useSyncExternalStore(subscribe, () => state === "lost");

/** Reads everything on screen again now, and tries the connection again. */
export function refreshNow(): void {
  link?.retry();
  for (const set of readers.values()) {
    for (const r of set) {
      r.at = Date.now();
      r.missed = false;
      r.read();
    }
  }
}
