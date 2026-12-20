// What the KMS pages show of a list: the filters they offer, which rows pass them, the page of rows on screen, the
// summary over the keys and the operations per day. Pure, so the sample pages (./kms.tsx) and the live ones
// (./kms-live.tsx) filter and page the same way, and the rules are tested without rendering.
import { localDayStart } from "../time";
import { opLabel, specInfo, USAGE_LABEL, type LogRow } from "./kms-live-data";

const DAY = 86_400;

/** The picks of a filter bar, by filter key; a filter with no picks is left out. */
export type Picks = Record<string, string[]>;
/** One filter of a filter bar (the kit's `Filter`). */
export interface FilterSpec {
  key: string;
  label: string;
  options: string[];
  single?: boolean;
}

/** Rows a page shows by default, and the sizes a page can be. */
export const PAGE_SIZE = 10;
export const PAGE_SIZES = [10, 25, 50] as const;

export interface Page<T> {
  rows: T[];
  /** The page shown, from 1; a page past the end is the last one. */
  page: number;
  pages: number;
  /** Position of the first and last row shown, from 1 (0 and 0 when there are none). */
  from: number;
  to: number;
  total: number;
}

/** The `page`th run of `size` rows. A page past the end shows the last page, so a narrower filter never shows none. */
export function paginate<T>(rows: readonly T[], page: number, size: number = PAGE_SIZE): Page<T> {
  const per = Math.max(1, Math.floor(size));
  const pages = Math.max(1, Math.ceil(rows.length / per));
  const at = Math.min(Math.max(1, Math.floor(page) || 1), pages);
  const start = (at - 1) * per;
  const shown = rows.slice(start, start + per);
  return {
    rows: shown,
    page: at,
    pages,
    from: shown.length ? start + 1 : 0,
    to: start + shown.length,
    total: rows.length,
  };
}

/** The page numbers a pager shows: the first, the last and two around the current one, with gaps as "gap". */
export function pageItems(page: number, pages: number): (number | "gap")[] {
  const keep = new Set([1, pages, page - 1, page, page + 1].filter((n) => n >= 1 && n <= pages));
  const out: (number | "gap")[] = [];
  let last = 0;
  for (const n of [...keep].sort((a, b) => a - b)) {
    if (n - last === 2) out.push(n - 1);
    else if (n - last > 2) out.push("gap");
    out.push(n);
    last = n;
  }
  return out;
}

const has = (picks: Picks, key: string, value: string) => !picks[key]?.length || picks[key]!.includes(value);
const words = (q: string) => q.trim().toLowerCase().split(/\s+/).filter(Boolean);
/** Every word of the search is in one of the texts. */
const matches = (q: string, ...texts: (string | undefined)[]) => {
  const hay = texts.join(" ").toLowerCase();
  return words(q).every((w) => hay.includes(w));
};
const uniq = (xs: readonly string[]) => [...new Set(xs.filter(Boolean))].sort((a, b) => a.localeCompare(b));

// Keys.

export type KeyStatus = "enabled" | "disabled" | "pending_deletion";
export const STATUS_LABEL: Record<KeyStatus, string> = {
  enabled: "Enabled",
  disabled: "Disabled",
  pending_deletion: "Scheduled for deletion",
};

/** What the keys list filters and sums up, from either the sample or the API. */
export interface KeyView {
  name: string;
  spec: string;
  status: KeyStatus;
  /** The project in live mode; the sample has none. */
  project?: string;
  /** When the next scheduled rotation is due, in Unix seconds; null for manual rotation. */
  due: number | null;
}

/** The rotation filter's choices: a key past its schedule, or due within two weeks. */
const ROTATION_LABEL = { overdue: "Overdue", soon: "Due within 14 days" } as const;

/**
 * The keys list's filters, each offering only what some key has. A project filter only with two projects or more; a
 * rotation filter, when `now` is given, only while some key is overdue or due soon.
 */
export function keyFilters(keys: readonly KeyView[], now?: number): FilterSpec[] {
  const out: FilterSpec[] = [
    { key: "type", label: "Key type", options: uniq(keys.map((k) => specInfo(k.spec).name)) },
    { key: "usage", label: "Usage", options: uniq(keys.map((k) => USAGE_LABEL[specInfo(k.spec).usage])) },
    {
      key: "status",
      label: "Status",
      options: (Object.keys(STATUS_LABEL) as KeyStatus[])
        .filter((s) => keys.some((k) => k.status === s))
        .map((s) => STATUS_LABEL[s]),
    },
  ];
  if (now !== undefined) {
    const due = (["overdue", "soon"] as const).filter((r) => keys.some((k) => rotationOf(k, now) === r));
    out.push({ key: "rotation", label: "Rotation", options: due.map((r) => ROTATION_LABEL[r]) });
  }
  const projects = uniq(keys.map((k) => k.project ?? ""));
  if (projects.length > 1) out.push({ key: "project", label: "Project", options: projects });
  return out.filter((f) => f.options.length > 0);
}

/** The keys that match the search (name, type or project) and every filter. The rotation filter needs `now`. */
export function filterKeys<T extends KeyView>(keys: readonly T[], q: string, picks: Picks, now?: number): T[] {
  return keys.filter((k) => {
    const info = specInfo(k.spec);
    const r = now === undefined ? null : rotationOf(k, now);
    return (
      matches(q, k.name, info.name, k.spec, k.project) &&
      has(picks, "rotation", r ? ROTATION_LABEL[r] : "") &&
      has(picks, "type", info.name) &&
      has(picks, "usage", USAGE_LABEL[info.usage]) &&
      has(picks, "status", STATUS_LABEL[k.status]) &&
      has(picks, "project", k.project ?? "")
    );
  });
}

/** A key's rotation due within this many days counts as due soon. */
const SOON_DAYS = 14;

/** Rotation standing of one enabled key: past its schedule, due within two weeks, or neither. */
export function rotationOf(k: KeyView, now: number): "overdue" | "soon" | null {
  if (k.status !== "enabled" || k.due === null) return null;
  if (k.due <= now) return "overdue";
  return k.due - now <= SOON_DAYS * DAY ? "soon" : null;
}

/** The keys summed up: how many, how many are enabled, and how many enabled keys need rotating. */
export function keySummary(keys: readonly KeyView[], now: number) {
  return {
    total: keys.length,
    enabled: keys.filter((k) => k.status === "enabled").length,
    overdue: keys.filter((k) => rotationOf(k, now) === "overdue").length,
    soon: keys.filter((k) => rotationOf(k, now) === "soon").length,
  };
}

// The activity log.

/** The time windows the log can be cut to, with their length in seconds (0: any time). */
const WINDOWS: readonly [label: string, seconds: number][] = [
  ["Any time", 0],
  ["Last hour", 3600],
  ["Last 24 hours", DAY],
  ["Last 7 days", 7 * DAY],
  ["Last 30 days", 30 * DAY],
];
const RESULT: Record<LogRow["result"], string> = { ok: "OK", denied: "Denied", error: "Failed" };
/** The log's word for a change made to a key or its access, as an "operation". */
const CHANGE = "Key or access change";
const opOf = (r: LogRow) => (r.by === "agent" ? opLabel(r.op ?? r.action) : CHANGE);
const keyOf = (r: LogRow) => r.key || r.keyId;

/** The log's filters, each offering only what some row has. `client` names the column the clients are in. */
export function logFilters(rows: readonly LogRow[], opts: { client?: string; keys?: boolean } = {}): FilterSpec[] {
  return [
    {
      key: "result",
      label: "Result",
      options: (Object.keys(RESULT) as LogRow["result"][])
        .filter((x) => rows.some((r) => r.result === x))
        .map((x) => RESULT[x]),
    },
    { key: "op", label: "Operation", options: uniq(rows.map(opOf)) },
    ...(opts.keys === false ? [] : [{ key: "key", label: "Key", options: uniq(rows.map(keyOf)) }]),
    {
      key: "client",
      label: opts.client ?? "Client",
      options: uniq(rows.filter((r) => r.by === "agent").map((r) => r.who)),
    },
    { key: "when", label: "When", options: WINDOWS.map(([w]) => w), single: true },
  ].filter((f) => f.options.length > 0);
}

/** The log rows that match the search (key, who, action or reason) and every filter, at `now` for the time window. */
export function filterLog(rows: readonly LogRow[], q: string, picks: Picks, now: number): LogRow[] {
  const window = WINDOWS.find(([w]) => w === picks.when?.[0])?.[1] ?? 0;
  return rows.filter(
    (r) =>
      matches(q, keyOf(r), r.who, r.about, r.action, r.why) &&
      has(picks, "result", RESULT[r.result]) &&
      has(picks, "op", opOf(r)) &&
      has(picks, "key", keyOf(r)) &&
      (!picks.client?.length || (r.by === "agent" && picks.client.includes(r.who))) &&
      (window === 0 || now - r.at <= window),
  );
}

/** One day of a key's (or every key's) operations: `ago` days before `now`, its successful and refused uses. */
interface DayCount {
  ago: number;
  /** The day's start, Unix seconds (midnight in the viewer's time zone). */
  day: number;
  ok: number;
  refused: number;
}

/**
 * The uses (operations by clients) of the last `days` days in the viewer's time zone, oldest first, today last.
 * `keyId` keeps one key's. Changes to keys and access are not uses.
 */
export function dailyOps(rows: readonly LogRow[], now: number, days: number, keyId?: string): DayCount[] {
  const out: DayCount[] = Array.from({ length: days }, (_, i) => ({
    ago: days - 1 - i,
    day: localDayStart(now, days - 1 - i),
    ok: 0,
    refused: 0,
  }));
  const byDay = new Map(out.map((d) => [d.day, d]));
  for (const r of rows) {
    if (r.by !== "agent" || (keyId !== undefined && r.keyId !== keyId)) continue;
    const d = byDay.get(localDayStart(r.at));
    if (!d) continue;
    if (r.result === "ok") d.ok++;
    else d.refused++;
  }
  return out;
}

// Clients.

interface ClientView {
  name: string;
  kind: string;
  /** How many keys it may use. */
  keys: number;
  about?: string;
}
const WITH = "Has key access";
const WITHOUT = "No key access";

/** The clients list's filters: kind (when there are two kinds or more) and whether it may use any key. */
export function clientFilters(clients: readonly ClientView[]): FilterSpec[] {
  const kinds = uniq(clients.map((c) => c.kind));
  return [
    ...(kinds.length > 1 ? [{ key: "kind", label: "Kind", options: kinds }] : []),
    { key: "access", label: "Access", options: [WITH, WITHOUT] },
  ];
}

/** The clients that match the search (name or about) and every filter. */
export function filterClients<T extends ClientView>(clients: readonly T[], q: string, picks: Picks): T[] {
  return clients.filter(
    (c) =>
      matches(q, c.name, c.about, c.kind) &&
      has(picks, "kind", c.kind) &&
      has(picks, "access", c.keys > 0 ? WITH : WITHOUT),
  );
}
