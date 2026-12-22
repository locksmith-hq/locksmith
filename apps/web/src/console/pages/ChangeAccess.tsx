// Change access (change m2-hub-authorize): narrow what an app authorized on the Authorize page may do, from Connect AI
// tools › Clients. The console only takes access away: giving an app more is the person's own Authorize, from the app,
// so the levels offered stop at what the app has now and an environment can only be removed.
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Lock } from "lucide-react";
import { useState, type ReactNode } from "react";
import type { ClientAccess } from "./platform-store";

const AREAS: { area: string; title: string }[] = [
  { area: "projects", title: "Projects and environments" },
  { area: "secrets", title: "Secrets" },
  { area: "agent_access", title: "Agent access" },
  { area: "agent_setup", title: "Agent setup" },
  { area: "users", title: "Users" },
  { area: "audit_log", title: "Audit log" },
];
const LABEL: Record<string, string> = {
  none: "No access",
  view: "View",
  change_only: "Change only",
  change: "View and change",
};

/** The levels at or below `had`: the console narrows, never widens. */
export function narrower(had: string): string[] {
  switch (had) {
    case "change":
      return ["none", "view", "change_only", "change"];
    case "change_only":
      return ["none", "change_only"];
    case "view":
      return ["none", "view"];
    default:
      return ["none"];
  }
}

export function ChangeAccess({
  label,
  logo,
  access,
  onSave,
  onClose,
}: {
  label: string;
  /** The app's logo, for the title. */
  logo?: ReactNode;
  access: ClientAccess;
  onSave: (levels: Record<string, string>, places: { project: string; environment: string }[]) => Promise<void>;
  onClose: () => void;
}) {
  const [levels, setLevels] = useState<Record<string, string>>(access.levels);
  const [kept, setKept] = useState<Set<string>>(new Set(access.places.map((p) => p.environment)));
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string>();
  const shown = AREAS.filter((a) => (access.levels[a.area] ?? "none") !== "none");
  const anyLevel = Object.values(levels).some((l) => l !== "none");
  const ready = anyLevel && kept.size > 0 && !busy;

  const save = async () => {
    setBusy(true);
    setFailure(undefined);
    try {
      await onSave(
        Object.fromEntries(Object.entries(levels).filter(([, l]) => l !== "none")),
        access.places
          .filter((p) => kept.has(p.environment))
          .map((p) => ({ project: p.project, environment: p.environment })),
      );
      onClose();
    } catch (e) {
      setFailure(e instanceof Error ? e.message : "Locksmith could not change the access. Try again.");
      setBusy(false);
    }
  };

  return (
    <Dialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader icon={logo}>
          <DialogTitle>Change access for {label}</DialogTitle>
          <DialogDescription>
            {access.mine
              ? "Take away what this app no longer needs. To give it more, authorize it again from the app."
              : "You can narrow what this app may do. Only the user who authorized it can give it more."}
          </DialogDescription>
        </DialogHeader>
        <section aria-labelledby="ca-what" className="flex flex-col gap-2">
          <h3 id="ca-what" className="m-0 text-sm font-semibold">
            What it may do
          </h3>
          <ul className="m-0 list-none divide-y divide-border rounded-lg border border-border p-0">
            {shown.map((a) => (
              <li key={a.area} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                <span>{a.title}</span>
                <Select value={levels[a.area] ?? "none"} onValueChange={(v) => setLevels({ ...levels, [a.area]: v })}>
                  <SelectTrigger aria-label={`${a.title} access`} className="w-[170px]">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {narrower(access.levels[a.area] ?? "none").map((l) => (
                      <SelectItem key={l} value={l}>
                        {LABEL[l]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </li>
            ))}
          </ul>
        </section>
        <section aria-labelledby="ca-where" className="flex flex-col gap-2">
          <h3 id="ca-where" className="m-0 text-sm font-semibold">
            Where it may work
          </h3>
          <ul className="m-0 flex max-h-56 list-none flex-col gap-1.5 overflow-y-auto p-0">
            {access.places.map((p) => (
              <li key={p.environment}>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={kept.has(p.environment)}
                    onCheckedChange={() => {
                      const next = new Set(kept);
                      if (next.has(p.environment)) next.delete(p.environment);
                      else next.add(p.environment);
                      setKept(next);
                    }}
                  />
                  {p.label}
                  {p.production && <Lock aria-label="Production" className="size-3.5 text-muted-foreground" />}
                </label>
              </li>
            ))}
          </ul>
        </section>
        {!anyLevel || kept.size === 0 ? (
          <p className="m-0 text-[13px] text-muted-foreground">
            An app keeps at least one area and one environment. To take everything away, disconnect it instead.
          </p>
        ) : null}
        {failure && (
          <p className="m-0 text-[13px] text-(--destructive-text)" role="alert">
            {failure}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!ready} onClick={() => void save()}>
            {busy ? "Saving…" : "Save access"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
