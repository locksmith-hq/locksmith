// Settings > Workspace controls: what is paused in the workspace and why, and the admin's own pause. In the code and
// the API a pause is a hold (services/control-plane/src/holds.rs); the page says pause and resume, never hold. A hold
// stops changes, agents or relayed requests until it is lifted; it never stops signing in, reading, export or unlock.
// Agents are stopped from one control, Pause all agents on Agent Gateway > Policies; its hold is listed here.
// Only `admin.*` holds are the admins' to lift: a billing suspension or a security quarantine belongs to the service
// that placed it, so it is listed without a button.
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Input } from "@locksmith-hq/ui/input";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { useState } from "react";
import { ADMIN_PAUSE, STOPS, adminHold } from "./holds";
import { localDateTime, warn } from "./kit";
import { send, type remote } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

/** The key of the hold an admin places from this card. The agent pause (`admin.agents`) has the header's button. */
const CONSOLE_HOLD = "admin.hold";
const REASON_MAX = 500;

const stopLabel = (id: string) => STOPS.find((s) => s.id === id)?.label ?? id;

export function HoldsCard({
  holds,
  setHolds,
  canManage,
  say,
}: {
  holds: WorkspaceHold[];
  setHolds: (items: WorkspaceHold[]) => void;
  canManage: boolean;
  say: (note: string) => void;
}) {
  const mine = holds.find((h) => h.key === CONSOLE_HOLD);
  const [stops, setStops] = useState<string[]>(mine?.stops ?? ["changes"]);
  const [reason, setReason] = useState(mine?.reason ?? "");
  const [busy, setBusy] = useState(false);
  // Placing or changing the hold is a form, so it opens in a centred modal.
  const [editing, setEditing] = useState(false);
  const ready = stops.length > 0 && reason.trim().length > 0 && !busy;
  // Stopping every agent is Pause all agents on Agent Gateway > Policies, one control for it. A hold placed earlier
  // that stops agents keeps the choice, so it can still be taken off.
  const offered = STOPS.filter((s) => s.id !== "agents" || mine?.stops.includes("agents"));
  // Every opening starts from the hold in force, so edits from a cancelled form never come back.
  const open = () => {
    setStops(mine?.stops ?? ["changes"]);
    setReason(mine?.reason ?? "");
    setEditing(true);
  };

  const run = (call: (r: typeof remote) => Promise<WorkspaceHold[]>, local: () => WorkspaceHold[], note: string) => {
    setBusy(true);
    send(call).then(
      (now) => {
        setBusy(false);
        setEditing(false);
        setHolds(now ?? local());
        say(note);
      },
      (e: unknown) => {
        setBusy(false);
        warn(e instanceof Error ? e.message : String(e));
      },
    );
  };
  const place = () =>
    run(
      (r) => r.placeHold(CONSOLE_HOLD, stops, reason.trim()),
      () => [
        ...holds.filter((h) => h.key !== CONSOLE_HOLD),
        {
          key: CONSOLE_HOLD,
          stops,
          reason: reason.trim(),
          placed_at: new Date().toISOString(),
          placed_by: "user",
        },
      ],
      mine ? "Pause changed" : "Activity paused",
    );
  const lift = (key: string) =>
    run(
      (r) => r.liftHold(key),
      () => holds.filter((h) => h.key !== key),
      key === ADMIN_PAUSE ? "Agents resumed" : "Activity resumed",
    );

  return (
    <Card variant="panel" className="panel block" role="region" aria-label="Workspace controls">
      {holds.length === 0 ? (
        <SettingRow title="Nothing is paused" about="Everything in this workspace is running." />
      ) : (
        holds.map((h) => (
          <SettingRow
            key={h.key}
            title={h.reason}
            about={`Paused since ${localDateTime(h.placed_at, { zone: true })}`}
            badge={
              <span className="inline-flex flex-wrap gap-1">
                {h.stops.map((s) => (
                  <Badge key={s} variant="outline">
                    {stopLabel(s)}
                  </Badge>
                ))}
              </span>
            }
          >
            {canManage && adminHold(h.key) ? (
              <Button variant="outline" size="sm" type="button" disabled={busy} onClick={() => lift(h.key)}>
                {h.key === ADMIN_PAUSE ? "Resume agents" : "Resume"}
              </Button>
            ) : (
              <span className="text-muted-foreground text-sm">
                {adminHold(h.key) ? "Owners and admins can resume it" : "Resumed by Locksmith"}
              </span>
            )}
          </SettingRow>
        ))
      )}
      {canManage && (
        <SettingRow
          title={mine ? "Change what is paused" : "Pause activity"}
          about="Stop changes or relayed requests until someone resumes them. Everyone in the workspace sees the reason. To stop agents, use Pause all agents in Agent Gateway policies."
        >
          <Button type="button" variant="outline" size="sm" disabled={busy} onClick={open}>
            {mine ? "Change" : "Pause activity"}
          </Button>
        </SettingRow>
      )}
      {editing && (
        <Modal onClose={() => setEditing(false)} label={mine ? "Change what is paused" : "Pause activity"}>
          <form
            className="contents"
            onSubmit={(e) => {
              e.preventDefault();
              if (ready) place();
            }}
          >
            <ModalHeader>
              <ModalTitle>{mine ? "Change what is paused" : "Pause activity"}</ModalTitle>
              <ModalDescription>
                Choose what to pause. Everyone in the workspace sees the reason. Signing in, reading, export and unlock
                keep working.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-5">
              <fieldset className="m-0 grid gap-3 border-0 p-0">
                <legend className="mb-2 p-0 text-sm font-medium">What to pause</legend>
                {offered.map((s) => (
                  <label key={s.id} className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-2.5 gap-y-0.5">
                    <Checkbox
                      className="mt-0.5"
                      checked={stops.includes(s.id)}
                      onCheckedChange={(on) =>
                        setStops((xs) => (on === true ? [...xs, s.id] : xs.filter((x) => x !== s.id)))
                      }
                    />
                    <span className="text-sm font-medium">{s.label}</span>
                    <span className="col-start-2 text-[13px] text-muted-foreground">{s.about}</span>
                  </label>
                ))}
              </fieldset>
              <p className="m-0 text-[13px] text-muted-foreground">
                To stop every agent at once, use{" "}
                <a href="#/access/settings" className="underline underline-offset-2">
                  Pause all agents
                </a>{" "}
                in Agent Gateway policies.
              </p>
              <Label className="grid gap-1.5">
                <span>
                  Reason
                  <RequiredMark />
                </span>
                <Input
                  placeholder="Reason for the pause"
                  value={reason}
                  maxLength={REASON_MAX}
                  onChange={(e) => setReason(e.target.value)}
                  autoComplete="off"
                  required
                />
              </Label>
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={() => setEditing(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={!ready}>
                {mine ? "Save changes" : "Pause"}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
    </Card>
  );
}
