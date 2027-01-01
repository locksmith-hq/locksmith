// Whether Agent Audit goes on after the user quits the app, and the times it did not (`src-tauri/src/recordings/open.rs`).
import { useEffect, useState } from "react";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { call } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import type { Pause } from "./pauses";

export interface AfterQuit {
  on: boolean;
  /** The workspace keeps it on. */
  locked: boolean;
}

/** `always`: whether the workspace's plan keeps recordings, undefined while that is not known. Rust remembers it for when
 * the user quits. Null when nothing records here, or a recorder from before anybody could choose. */
export const readAfterQuit = (always?: boolean) =>
  call<AfterQuit | null>("plugin:recordings|recorder_after_quit", { always });

const NAME = "Keep recording after you quit";

/** In Settings, only while Agent Audit is turned on. */
export function KeepRecording({
  always,
  run,
}: {
  always?: boolean;
  run: (action: Promise<unknown>, then: () => void) => void;
}) {
  const { data, again } = useRead(() => readAfterQuit(always), []);
  const [asks, setAsks] = useState(false);
  if (!data) return null;
  const { on, locked } = data;
  const set = (next: boolean) => {
    const done = call<void>("plugin:recordings|recorder_after_quit_set", { on: next });
    run(done, again);
    return done;
  };
  return (
    <>
      <SettingRow
        title={NAME}
        about={
          on
            ? `${locked ? "Your workspace keeps this on. " : ""}Agent Audit records agents on this computer while Locksmith is closed.`
            : "Recording stops when you quit Locksmith and starts again when you open it. Agents already at work are recorded until they finish."
        }
      >
        <Switch
          aria-label={NAME}
          checked={on}
          disabled={locked}
          onCheckedChange={(next) => (next ? void set(true).catch(() => {}) : setAsks(true))}
        />
      </SettingRow>
      <ConfirmDialog
        open={asks}
        onClose={() => setAsks(false)}
        // Why it did not work stands on top of the page.
        onConfirm={() => set(false).catch(() => {})}
        title="Stop recording when you quit?"
        confirmLabel="Stop when I quit"
      >
        What agents start doing while Locksmith is closed is not recorded. Your computer asks for an administrator's
        password once.
      </ConfirmDialog>
    </>
  );
}

/** `state`: what the recorder is. The last pause ends as it starts, which is a moment after the app opens. */
export function usePauses(state?: string): Pause[] {
  const { data, again } = useRead(() => call<Pause[] | null>("plugin:recordings|recorder_pauses"), []);
  useEffect(() => {
    if (state) again();
  }, [state, again]);
  return data ?? [];
}
