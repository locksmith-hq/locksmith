// Settings > Holds: what is stopped in the workspace and why, and the admin's own holds placed and lifted. A hold
// stops changes, agents or relayed requests until it is lifted; it never stops signing in, reading, export or unlock.
// Only `admin.*` holds are the admins' to lift: a billing suspension or a security quarantine belongs to the service
// that placed it, so it is listed without a button.
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Input } from "@locksmith-hq/ui/input";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { useState } from "react";
import { ADMIN_PAUSE, STOPS, adminHold } from "./holds";
import { localDateTime, warn } from "./kit";
import { send, type remote } from "./live";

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
  const ready = stops.length > 0 && reason.trim().length > 0 && !busy;

  const run = (call: (r: typeof remote) => Promise<WorkspaceHold[]>, local: () => WorkspaceHold[], note: string) => {
    setBusy(true);
    send(call).then(
      (now) => {
        setBusy(false);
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
      mine ? "Hold changed" : "Hold placed",
    );
  const lift = (key: string) =>
    run(
      (r) => r.liftHold(key),
      () => holds.filter((h) => h.key !== key),
      key === ADMIN_PAUSE ? "Agents resumed" : "Hold lifted",
    );

  return (
    <Card variant="panel" className="panel block" role="region" aria-labelledby="set-holds">
      <h2 id="set-holds">Holds</h2>
      <p className="mb-2 text-muted-foreground">
        A hold stops changes, agents or relayed requests until it is lifted. Signing in, reading, export and unlock keep
        working.
      </p>
      {holds.length === 0 ? (
        <SettingRow title="Nothing is held" about="Everything in this workspace is running." />
      ) : (
        holds.map((h) => (
          <SettingRow
            key={h.key}
            title={h.reason}
            about={`Placed ${localDateTime(Date.parse(h.placed_at) / 1000)}`}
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
                {h.key === ADMIN_PAUSE ? "Resume agents" : "Lift"}
              </Button>
            ) : (
              <span className="text-muted-foreground text-sm">
                {adminHold(h.key) ? "Owners and admins lift it" : "Lifted by Locksmith"}
              </span>
            )}
          </SettingRow>
        ))
      )}
      {canManage && (
        <>
          <SettingRow
            title={mine ? "Change your hold" : "Place a hold"}
            about="Choose what it stops. Everyone in the workspace sees the reason."
          >
            <span className="flex flex-col gap-2">
              {STOPS.map((s) => (
                <label key={s.id} className="inline-flex items-center gap-2 text-sm" title={s.about}>
                  <Checkbox
                    checked={stops.includes(s.id)}
                    onCheckedChange={(on) =>
                      setStops((xs) => (on === true ? [...xs, s.id] : xs.filter((x) => x !== s.id)))
                    }
                  />
                  {s.label}
                </label>
              ))}
            </span>
          </SettingRow>
          <div className="set-form flex flex-wrap items-center gap-2">
            <Input
              aria-label="Reason"
              placeholder="Reason, such as an incident under review"
              value={reason}
              maxLength={REASON_MAX}
              onChange={(e) => setReason(e.target.value)}
              autoComplete="off"
            />
            <Button type="button" variant="outline" disabled={!ready} onClick={place}>
              {mine ? "Change hold" : "Place hold"}
            </Button>
          </div>
        </>
      )}
    </Card>
  );
}
