// The parts the live KMS pages share, and the calls they make.
import type { AuditEvent, KmsDefaults, KmsGrant, KmsKey } from "@locksmith/control-plane-client";
import { Empty, Head, NOW, ago, localDateTime, monthlyReset, plural } from "../../kit";
import { can } from "../../permissions";
import { clientHref, type KeyStatus, type KeyView } from "../kms-view";
import { Dropdown, Option } from "../../../Dropdown";
import { type ReactNode, useEffect, useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { kmsLogFrom, lastUsedByKey, operationsUsedUp, type LogRow } from "../kms-live-data";
import { refName, send } from "../../live";
import type { LogLinks } from "../kms-parts";
import { Button } from "@locksmith-hq/ui/button";
import { useScope } from "../../scope";

export type LiveKey = KmsKey & { project: string };
export type LiveGrant = KmsGrant & { agent: string };
type KmsUsage = { keys: number; keysLimit: number | null; operations: number; operationsLimit: number | null };
export type Failure = Error & { status?: number; problem?: { status?: number } };

export const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);
export const isForbidden = (e: unknown) => ((e as Failure).status ?? (e as Failure).problem?.status) === 403;
export const days = (n: number) => plural(n, "day");
export const every = (n: number | null | undefined) => (n ? `Every ${days(n)}` : "Manual");
const ROTATIONS: [number, string][] = [
  [30, "Every 30 days"],
  [90, "Every 90 days"],
  [180, "Every 180 days"],
  [365, "Every 365 days"],
  [0, "Manual only"],
];
export const WAITS = [7, 14, 30];
/** The rotation choices, with a schedule outside them (set through the API) added so it shows as it is. */
export const rotationsWith = (n: number | null | undefined): [number, string][] =>
  ROTATIONS.some(([x]) => x === (n ?? 0)) ? ROTATIONS : [...ROTATIONS, [n!, every(n)]];
/** What a workspace that never changed its KMS defaults has (the API's own defaults). */
export const FALLBACK_DEFAULTS: KmsDefaults = { rotation_days: 90, deletion_days: 30 };
/** Only workspace owners and admins change the KMS defaults. */
export const workspaceAdmin = () => can("workspace.settings");
export const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
export const keyHref = (id: string) => `#/app/keys/keys/${encodeURIComponent(id)}`;
export const KEYS = "#/app/keys/keys";
export const CLIENTS = "#/app/keys/clients";

export const statusOf = (k: KmsKey): KeyStatus =>
  k.state === "enabled" || k.state === "pending_deletion" ? k.state : "disabled";
/** What the shared lists and summary read of a key. */
export const viewOf = (k: LiveKey): KeyView & { k: LiveKey } => ({
  name: k.name,
  spec: k.spec,
  status: statusOf(k),
  project: k.project,
  due: k.next_rotation_at ? secs(k.next_rotation_at) : null,
  k,
});
export const deleteAtOf = (k: KmsKey) => (k.deletion_at ? secs(k.deletion_at) : null);

export function Sel({
  label,
  value,
  onChange,
  options,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
  disabled?: boolean;
}) {
  return (
    <Dropdown aria-label={label} value={value} onChange={onChange} disabled={disabled}>
      {options.map(([val, text]) => (
        <Option key={val} value={val}>
          {text}
        </Option>
      ))}
    </Dropdown>
  );
}

/** Shown in place of a page whose reads the viewer may not make. */
export const Refused = ({ title, children }: { title: string; children: ReactNode }) => (
  <section className="kms-page">
    <Head title={title} />
    <Empty icon="lock">{children}</Empty>
  </section>
);

export const Failed = ({ message }: { message: string }) =>
  message ? (
    <Alert variant="destructive" className="mb-4">
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  ) : null;

/** The plan's monthly operations are used up: say so wherever keys are managed. */
export function UsageNote({ usage }: { usage: KmsUsage | null }) {
  if (!operationsUsedUp(usage)) return null;
  return (
    <Alert variant="destructive" className="mb-4" role="status">
      <AlertDescription>
        <b>Operations limit reached.</b> This workspace used all {usage!.operationsLimit!.toLocaleString()} key
        operations its plan allows this month. Agents&apos; operations are refused until the count resets on{" "}
        {localDateTime(monthlyReset(NOW), { zone: true })}.
      </AlertDescription>
    </Alert>
  );
}

/** The plan's KMS usage; a workspace whose plan the API cannot report shows none. */
export function useUsage() {
  const [usage, setUsage] = useState<KmsUsage | null>(null);
  useEffect(() => {
    send((r) => r.kmsUsage()).then(
      (u) => setUsage(u ?? null),
      () => setUsage(null),
    );
  }, []);
  return usage;
}

/** The workspace's KMS defaults; until they are read (or when they cannot be), the API's own defaults. */
export function useDefaults() {
  const [d, setD] = useState<KmsDefaults | null>(null);
  useEffect(() => {
    send((r) => r.kmsDefaults()).then(
      (x) => setD(x ?? FALLBACK_DEFAULTS),
      () => setD(FALLBACK_DEFAULTS),
    );
  }, []);
  return d;
}

/**
 * Agents' recent uses of every key (the newest 100), for the last-used times and the per-day counts. A viewer who may
 * not read the ledger gets null, and the pages show a dash.
 */
export function useUses() {
  const [rows, setRows] = useState<LogRow[] | null>(null);
  const [more, setMore] = useState(false);
  useEffect(() => {
    send((r) => r.kmsEvents(null, ["kms.used"])).then(
      (p) => {
        setRows(kmsLogFrom(p?.events ?? [], { key: () => "", ref: refName }));
        setMore(!!p?.next);
      },
      () => setRows(null),
    );
  }, []);
  const used = rows === null ? null : lastUsedByKey(rows);
  // "never" only when every use was read: an older one may be past the newest 100.
  const said = (at: number | undefined) => (at === undefined && (rows === null || more) ? "—" : ago(at ?? null));
  return {
    rows: rows ?? [],
    /** Every use after this time was read: older ones may be missing from `rows`. */
    since: rows === null ? Infinity : more ? (rows.at(-1)?.at ?? Infinity) : 0,
    /** When `who` last used a key successfully, as "3h ago". */
    lastBy: (who: string) => said(rows?.find((r) => r.who === who && r.result === "ok")?.at),
    lastUsed: (keyId: string) => said(used?.get(keyId)),
  };
}

/** The ledger's KMS events, newest first, read 100 at a time from the API's cursor. */
export function useKmsLog() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [denied, setDenied] = useState(false);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    send((r) => r.kmsEvents(null)).then(
      (p) => {
        setEvents(p?.events ?? []);
        setNext(p?.next ?? null);
        setLoaded(true);
      },
      (e: unknown) => {
        if (isForbidden(e)) setDenied(true);
        else setFailed((e as Error).message);
        setLoaded(true);
      },
    );
  }, []);
  const more = () => {
    setBusy(true);
    send((r) => r.kmsEvents(next)).then(
      (p) => {
        setBusy(false);
        setEvents((all) => [...all, ...(p?.events ?? [])]);
        setNext(p?.next ?? null);
      },
      (e: Error) => {
        setBusy(false);
        setFailed(e.message);
      },
    );
  };
  return { events, next, loaded, denied, failed, busy, more };
}

/** The log's rows with key names, and where names open. A key the viewer cannot read shows by its id, unlinked. */
export function logOf(events: readonly AuditEvent[], keys: readonly { id: string; name: string }[]) {
  const names = new Map(keys.map((k) => [k.id, k.name]));
  const rows = kmsLogFrom(events, { key: (id) => names.get(id) ?? "", ref: refName });
  const links: LogLinks = {
    key: (r) => (r.key ? keyHref(r.keyId) : null),
    client: (who) => clientHref(who),
  };
  return { rows, links };
}

/** "Show older activity" while the ledger has more. */
export const Older = ({ log }: { log: ReturnType<typeof useKmsLog> }) =>
  log.next ? (
    <div className="mt-4 flex flex-wrap items-center gap-3">
      <Button variant="outline" size="sm" type="button" disabled={log.busy} onClick={log.more}>
        Show older activity
      </Button>
      <span className="kms-sub">
        Filters and pages cover the {log.events.length.toLocaleString()} newest events read.
      </span>
    </div>
  ) : null;

/** Keys and every grant on them, read together for the Clients pages. */
export function useAccess() {
  const scope = useScope().project;
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const [grants, setGrants] = useState<LiveGrant[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [denied, setDenied] = useState(false);
  const [failed, setFailed] = useState("");
  useEffect(() => {
    send((r) => r.listKmsKeys(scope))
      .then(async (ks) => {
        const list = ks ?? [];
        const read = await Promise.allSettled(list.map((k) => send((r) => r.listKmsGrants(k.id))));
        const other = read.find((x) => x.status === "rejected" && !isForbidden(x.reason));
        if (other) throw (other as PromiseRejectedResult).reason;
        // Grants are the project admins'; a viewer who manages none of the projects sees a note.
        if (list.length > 0 && read.every((x) => x.status === "rejected"))
          throw (read[0] as PromiseRejectedResult).reason;
        setKeys(list);
        setGrants(read.flatMap((x) => (x.status === "fulfilled" ? (x.value ?? []) : [])));
      })
      .then(
        () => setLoaded(true),
        (e: unknown) => {
          if (isForbidden(e)) setDenied(true);
          else setFailed((e as Error).message);
          setLoaded(true);
        },
      );
  }, [scope]);
  return { keys, grants, setGrants, loaded, denied, failed };
}
