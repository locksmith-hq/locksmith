// The message at the first Quit (`src-tauri/src/quit`), a window of its own: Agent Audit goes on recording, and where to
// change that. Closing it, or Escape, keeps the app open.
import { useAppearance } from "@locksmith-hq/ui/appearance";
import { Button } from "@locksmith-hq/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { MonitorDot } from "lucide-react";
import { call } from "../lib/bridge";
import { useRead } from "../lib/read";
import type { AfterQuit } from "../pages/recordings/after-quit";

const run = (command: "leave" | "stay" | "open_settings") => void call<void>(`plugin:quit|${command}`);

export function Quit() {
  useAppearance({ storageKey: "locksmith.appearance" });
  const { data } = useRead(() => call<AfterQuit | null>("plugin:recordings|recorder_after_quit"), []);
  const locked = data?.locked === true;
  return (
    <Dialog open onOpenChange={() => run("stay")}>
      {/* The window is the dialog: it has its size, and nothing around it. */}
      <DialogContent className="top-0 left-0 h-svh w-full translate-x-0 translate-y-0 grid-rows-[1fr_auto] rounded-none shadow-none">
        <DialogHeader icon={<MonitorDot />}>
          <DialogTitle>Recording continues after you quit</DialogTitle>
          <DialogDescription>
            Agent Audit still records what agents do on this computer while Locksmith is closed.{" "}
            {locked ? "Your workspace keeps this on." : "You can change this in Settings."}
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          {!locked && (
            <Button type="button" variant="outline" onClick={() => run("open_settings")}>
              Open Settings
            </Button>
          )}
          <Button type="button" autoFocus onClick={() => run("leave")}>
            Quit Locksmith
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
