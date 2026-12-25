/**
 * Devices on User settings: the browsers the signed-in user opened the console from (`GET /v1/me/devices`), which of
 * them are signed in, and signing one or all the others out. Only the user sees them, never a workspace admin.
 */
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Pill } from "@locksmith-hq/ui/pill";
import { Laptop, type LucideIcon, MonitorSmartphone, Smartphone, Tablet } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { hasCookieSession } from "./auth";
import { When, warn } from "./kit";
import { type DeviceView, isLive, myDevices, signOutDevice, signOutOtherDevices } from "./live";
import { withFreshCode } from "./stepUp";

/** Icons of the kinds this console knows; the API may add kinds. */
const ICON: Record<string, LucideIcon> = { computer: Laptop, phone: Smartphone, tablet: Tablet };

const ago = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();
/** Sample data, for the console without a control plane. */
const SAMPLE: DeviceView[] = [
  {
    id: "dev_sample1",
    kind: "computer",
    browser: "Chrome",
    os: "macOS",
    current: true,
    signed_in: true,
    first_seen_at: ago(2000),
    last_seen_at: ago(0),
    ip: "203.0.113.7",
    location: "Lisbon, PT",
  },
  {
    id: "dev_sample2",
    kind: "phone",
    browser: "Safari",
    os: "iOS",
    current: false,
    signed_in: true,
    first_seen_at: ago(700),
    last_seen_at: ago(3),
    ip: "198.51.100.24",
    location: "Lisbon, PT",
  },
  {
    id: "dev_sample3",
    kind: "tablet",
    browser: "Safari",
    os: "iPadOS",
    current: false,
    signed_in: false,
    first_seen_at: ago(900),
    last_seen_at: ago(420),
    ip: "198.51.100.90",
    location: "Porto, PT",
  },
];

/** `Chrome on macOS`. */
const deviceName = (d: Pick<DeviceView, "browser" | "os">) =>
  [d.browser, d.os].filter(Boolean).join(" on ") || "Unknown browser";

type Asking = { device: DeviceView } | "others" | null;

export function Devices({ say }: { say: (note: string) => void }) {
  const live = isLive();
  const [items, setItems] = useState<DeviceView[] | null>(live ? null : SAMPLE);
  const [failed, setFailed] = useState<string | null>(null);
  // Signed in with a token, there are no sessions on the server and the API has no list, so it is not asked. An API
  // older than this console answers 404.
  const [absent, setAbsent] = useState(live && !hasCookieSession());
  const [asking, setAsking] = useState<Asking>(null);

  const load = useCallback(() => {
    setFailed(null);
    myDevices().then(setItems, (e: unknown) => {
      if ((e as { status?: number }).status === 404) setAbsent(true);
      else setFailed(e instanceof Error ? e.message : String(e));
    });
  }, []);
  useEffect(() => {
    if (live && !absent) load();
  }, [live, absent, load]);
  if (absent) return null;

  const signOut = async (what: NonNullable<Asking>) => {
    const others = what === "others";
    // The code is asked for in a dialog of its own.
    setAsking(null);
    try {
      if (live) await withFreshCode(() => (others ? signOutOtherDevices() : signOutDevice(what.device.id)));
      setItems((had) =>
        (had ?? [])
          .filter((d) => others || d.id !== what.device.id)
          .map((d) => (others && !d.current ? { ...d, signed_in: false } : d)),
      );
      say(
        others
          ? "Your other devices are signed out"
          : what.device.signed_in
            ? `${deviceName(what.device)} is signed out`
            : `${deviceName(what.device)} is removed`,
      );
    } catch (e) {
      warn(e instanceof Error ? e.message : String(e));
      if (live) load();
    }
  };

  const rows: DataTableRow[] = (items ?? []).map((d) => {
    const Icon = ICON[d.kind] ?? MonitorSmartphone;
    const act = d.signed_in ? "Sign out" : "Remove";
    return {
      id: d.id,
      device: (
        <span className="flex items-center gap-2">
          <Icon aria-hidden className="text-muted-foreground size-4 shrink-0" />
          <span>{deviceName(d)}</span>
          {d.current && <Pill tone="live">This device</Pill>}
        </span>
      ),
      where: (
        <span className="flex flex-col">
          <span>{d.location ?? d.ip ?? "Unknown"}</span>
          {d.location && d.ip && <span className="text-muted-foreground text-xs">{d.ip}</span>}
        </span>
      ),
      seen: <When at={Date.parse(d.last_seen_at) / 1000} />,
      status: d.signed_in ? <Pill tone="live">Signed in</Pill> : <Pill>Signed out</Pill>,
      act: d.current ? null : (
        <Button
          variant="outline"
          size="sm"
          type="button"
          aria-label={`${act} ${deviceName(d)}`}
          onClick={() => setAsking({ device: d })}
        >
          {act}
        </Button>
      ),
    };
  });
  const one = asking !== null && asking !== "others" ? asking.device : null;
  const others = (items ?? []).some((d) => d.signed_in && !d.current);

  return (
    <Card variant="panel" className="panel block mb-4" role="region" aria-labelledby="my-devices">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="my-devices">Devices</h2>
          <p className="text-muted-foreground">
            Browsers you signed in to the console from in the last 90 days. Only you can see them. Command-line sign-ins
            are not listed.
          </p>
        </div>
        {others && (
          <Button variant="outline" type="button" onClick={() => setAsking("others")}>
            Sign out all other devices
          </Button>
        )}
      </div>
      <div className="mt-3">
        {failed !== null ? (
          <EmptyState
            kind="error"
            size="compact"
            title="Your devices did not load"
            action={
              <Button variant="outline" type="button" onClick={load}>
                Try again
              </Button>
            }
          >
            {failed}
          </EmptyState>
        ) : (
          <DataTable
            columns={[
              { key: "device", label: "Device" },
              { key: "where", label: "Location" },
              { key: "seen", label: "Last seen" },
              { key: "status", label: "Status" },
              { key: "act", label: "" },
            ]}
            rows={rows}
            loading={items === null}
            empty={<EmptyState kind="no-results" title="No devices here yet" />}
          />
        )}
      </div>
      <ConfirmDialog
        danger
        open={asking !== null}
        onClose={() => setAsking(null)}
        onConfirm={() => (asking ? signOut(asking) : undefined)}
        title={
          one
            ? one.signed_in
              ? `Sign out ${deviceName(one)}?`
              : `Remove ${deviceName(one)}?`
            : "Sign out all other devices?"
        }
        confirmLabel={one && !one.signed_in ? "Remove device" : "Sign out"}
      >
        {one
          ? one.signed_in
            ? "It is signed out immediately and leaves this list. If you do not recognize it, change your password too."
            : "It leaves this list until someone signs in on it again."
          : "Every session but this one ends immediately, whichever way you signed in."}
      </ConfirmDialog>
    </Card>
  );
}
