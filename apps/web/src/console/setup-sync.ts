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
let progress: SetupProgress | null = null;

/** Called by `load` with the API connection and what it read (null when the read failed). */
export function connectSetup(to: Send, read: SetupProgress | null) {
  send = to;
  progress = read;
}

/** What the server holds for this page load's workspace; null on sample data or when the read failed. */
export const serverSetup = (): SetupProgress | null => progress;

/** True when the server has nothing saved yet: every field is still its default. */
export const blankSetup = (s: SetupProgress) =>
  s.panel === "open" && s.chapter === 0 && !s.celebrated.length && !s.tours.length && !s.audit_opened_at;

/** Send a change. A failed save is dropped: the browser copy still holds it, and the next change sends again. */
export function saveSetup(patch: SetupPatch) {
  if (!send) return;
  void send(patch).catch(() => undefined);
}
