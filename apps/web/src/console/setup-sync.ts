// Locksmith Setup progress on the server (`/v1/me/setup`), so it follows the user to every browser. `load` in
// live.ts reads it once per page load; the panel keeps a copy in this browser and sends each change back. On sample
// data there is no server, and the browser copy is all there is.

/** The caller's progress in this workspace, as `GET /v1/me/setup` returns it. */
export interface SetupProgress {
  track: "workspace" | "member" | "viewer" | "personal";
  panel: "open" | "folded" | "off";
  chapter: number;
  celebrated: string[];
  tours: string[];
  audit_opened_at: string | null;
}

/** A change to it: ids are only ever added on the server. */
export interface SetupPatch {
  panel?: SetupProgress["panel"];
  chapter?: number;
  celebrated?: string[];
  tours?: string[];
  audit_opened?: boolean;
}

type Send = (patch: SetupPatch) => Promise<unknown>;

let send: Send | undefined;
let scope = "";
let progress: SetupProgress | null = null;

// Changes not yet saved, per workspace: a save that failed (a hold, the network) is sent again with the next one and
// at the next page load, and until then it stands over the server's copy.
const PENDING = "locksmith.console.setup-pending";
const pendingAll = (): Record<string, SetupPatch> => {
  try {
    return (JSON.parse(localStorage.getItem(PENDING) ?? "null") as Record<string, SetupPatch>) ?? {};
  } catch {
    return {};
  }
};
function setPending(p: SetupPatch | undefined) {
  const all = pendingAll();
  if (p) all[scope] = p;
  else delete all[scope];
  try {
    localStorage.setItem(PENDING, JSON.stringify(all));
  } catch {
    // a private window: nothing to keep it in
  }
}

const union = (a: string[] = [], b: string[] = []) => [...new Set([...a, ...b])];
/** `a` then `b`: the later panel and chapter win, ids add up, and an audit visit stays. */
export function mergePatch(a: SetupPatch, b: SetupPatch): SetupPatch {
  const out: SetupPatch = { ...a, ...b };
  if (a.celebrated || b.celebrated) out.celebrated = union(a.celebrated, b.celebrated);
  if (a.tours || b.tours) out.tours = union(a.tours, b.tours);
  if (a.audit_opened || b.audit_opened) out.audit_opened = true;
  return out;
}

/**
 * Called by `load` with the API connection, the workspace's id and what it read (null when the read failed). Changes
 * this browser could not save last time stand over what was read, and are sent again.
 */
export function connectSetup(to: Send, workspaceId: string, read: SetupProgress | null) {
  send = to;
  scope = workspaceId;
  const waiting = pendingAll()[scope];
  progress =
    read && waiting
      ? {
          ...read,
          panel: waiting.panel ?? read.panel,
          chapter: waiting.chapter ?? read.chapter,
          celebrated: union(read.celebrated, waiting.celebrated),
          tours: union(read.tours, waiting.tours),
          audit_opened_at: read.audit_opened_at ?? (waiting.audit_opened ? new Date().toISOString() : null),
        }
      : read;
  if (waiting) saveSetup({});
}

// The track the panel shows on this page. The server picks its own from the role; while the two differ (the API does
// not tell viewers apart yet), the panel keeps its progress in this browser only, so one track never takes another's.
let showing: SetupProgress["track"] | "viewer" | undefined;
export function showingTrack(track: "workspace" | "member" | "viewer") {
  showing = track;
}
const sameTrack = () =>
  progress !== null &&
  (showing === undefined || progress.track === showing || (showing === "workspace" && progress.track === "personal"));

/** What the server holds for this page load's workspace and track; null on sample data, a failed read, or a track the server does not keep. */
export const serverSetup = (): SetupProgress | null => (sameTrack() ? progress : null);

/** True when the server has nothing saved yet: every field is still its default. */
export const blankSetup = (s: SetupProgress) =>
  s.panel === "open" && s.chapter === 0 && !s.celebrated.length && !s.tours.length && !s.audit_opened_at;

let sending = 0;
/** Send a change, together with any earlier one that did not save; it stays waiting until a save goes through. */
export function saveSetup(patch: SetupPatch) {
  if (!send || (progress && !sameTrack())) return;
  const all = mergePatch(pendingAll()[scope] ?? {}, patch);
  setPending(all);
  const mine = ++sending;
  void send(all).then(
    () => {
      // A later save carries everything this one did, so only the last one to start clears the list.
      if (mine === sending) setPending(undefined);
    },
    () => undefined,
  );
}
