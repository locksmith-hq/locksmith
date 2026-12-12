// KMS on real data: keys, agents' access to them, the KMS activity log and the plan's KMS usage, from the control
// plane (see ../live.ts). The sample pages in ./kms.tsx keep running on example data; these replace them when the
// console is connected, with the same layout (./kms-parts.tsx). Clients here are the workspace's agents: the KMS gives
// keys to agents only.
//
// Lists filter and page in the browser (./kms-view.ts). The activity log reads the ledger 100 events at a time: the
// pages and filters cover what has been read, and "Show older activity" reads the next 100 from the API's cursor.
import { Badge } from "@locksmith-hq/ui/badge";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Label } from "@locksmith-hq/ui/label";
import { Card } from "@locksmith-hq/ui/card";
import { Button } from "@locksmith-hq/ui/button";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Facts } from "@locksmith-hq/ui/facts";
import { Meter } from "@locksmith-hq/ui/meter";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Input } from "@locksmith-hq/ui/input";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Timeline, TimelineItem } from "@locksmith-hq/ui/timeline";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { AuditEvent, KmsGrant, KmsKey, KmsKeyVersion } from "@locksmith/control-plane-client";
import { Dropdown, Option } from "../../Dropdown";
import {
  Crumbs,
  Empty,
  Head,
  Icon,
  NOW,
  Switch,
  ago,
  inTime,
  localDateTime,
  monthlyReset,
  plural,
  type PageProps,
} from "../kit";
import { agentNames, refName, send } from "../live";
import { projects } from "../data";
import { useScope } from "../scope";
import {
  DEFAULT_SPEC,
  OLD_VERSION,
  SPECS,
  USAGE_LABEL,
  kmsLogFrom,
  lastUsedByKey,
  opLabel,
  operationsUsedUp,
  orderOps,
  safetyOf,
  specInfo,
  type LogRow,
  type Usage,
} from "./kms-live-data";
import {
  AccessGrid,
  HazardPanel,
  KeyType,
  KmsStats,
  ListFilters,
  LogView,
  NoMatch,
  QuantumBadge,
  RotationCell,
  Spark,
  StatusPill,
  UsageChart,
  useListFilter,
  usePaging,
  type GridRow,
  type LogLinks,
} from "./kms-parts";
import {
  clientFilters,
  dailyOps,
  filterClients,
  filterKeys,
  keyFilters,
  keySummary,
  type KeyStatus,
  type KeyView,
} from "./kms-view";
import "../settings.css";
import "./kms.css";

type LiveKey = KmsKey & { project: string };
type LiveGrant = KmsGrant & { agent: string };
type KmsUsage = { keys: number; keysLimit: number | null; operations: number; operationsLimit: number | null };
type Failure = Error & { status?: number; problem?: { status?: number } };

const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);
const isForbidden = (e: unknown) => ((e as Failure).status ?? (e as Failure).problem?.status) === 403;
const days = (n: number) => plural(n, "day");
const every = (n: number | null | undefined) => (n ? `Every ${days(n)}` : "Manual");
const ROTATIONS: [number, string][] = [
  [30, "Every 30 days"],
  [90, "Every 90 days"],
  [180, "Every 180 days"],
  [365, "Every 365 days"],
  [0, "Manual only"],
];
const WAITS = [7, 14, 30];
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const keyHref = (id: string) => `#/app/keys/keys/${encodeURIComponent(id)}`;
const clientHref = (n: string) => `#/app/keys/clients/${encodeURIComponent(n)}`;
const KEYS = "#/app/keys/keys";
const CLIENTS = "#/app/keys/clients";

const statusOf = (k: KmsKey): KeyStatus =>
  k.state === "enabled" || k.state === "pending_deletion" ? k.state : "disabled";
/** What the shared lists and summary read of a key. */
const viewOf = (k: LiveKey): KeyView & { k: LiveKey } => ({
  name: k.name,
  spec: k.spec,
  status: statusOf(k),
  project: k.project,
  due: k.next_rotation_at ? secs(k.next_rotation_at) : null,
  k,
});
const deleteAtOf = (k: KmsKey) => (k.deletion_at ? secs(k.deletion_at) : null);

function Sel({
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
const Refused = ({ title, sub, children }: { title: string; sub: string; children: ReactNode }) => (
  <section className="kms-page">
    <Head title={title} sub={sub} />
    <Empty icon="lock">{children}</Empty>
  </section>
);

const Failed = ({ message }: { message: string }) =>
  message ? (
    <Alert variant="destructive" className="mb-4">
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  ) : null;

/** The plan's monthly operations are used up: say so wherever keys are managed. */
function UsageNote({ usage }: { usage: KmsUsage | null }) {
  if (!operationsUsedUp(usage)) return null;
  return (
    <Alert variant="destructive" className="mb-4" role="status">
      <AlertDescription>
        <b>Operations limit reached.</b> This workspace used all {usage!.operationsLimit!.toLocaleString()} key
        operations its plan allows this month. Agents&apos; operations are refused until the count resets on{" "}
        {localDateTime(monthlyReset(NOW))}.
      </AlertDescription>
    </Alert>
  );
}

/** The plan's KMS usage; a workspace whose plan the API cannot report shows none. */
function useUsage() {
  const [usage, setUsage] = useState<KmsUsage | null>(null);
  useEffect(() => {
    send((r) => r.kmsUsage()).then(
      (u) => setUsage(u ?? null),
      () => setUsage(null),
    );
  }, []);
  return usage;
}

/**
 * Agents' recent uses of every key (the newest 100), for the last-used times and the per-day counts. A viewer who may
 * not read the ledger gets null: "never" would be a guess, so the pages show a dash.
 */
function useUses() {
  const [rows, setRows] = useState<LogRow[] | null>(null);
  useEffect(() => {
    send((r) => r.kmsEvents(null, ["kms.used"])).then(
      (p) => setRows(kmsLogFrom(p?.events ?? [], { key: () => "", ref: refName })),
      () => setRows(null),
    );
  }, []);
  const used = rows === null ? null : lastUsedByKey(rows);
  return {
    rows: rows ?? [],
    /** When `who` last used a key successfully, as "3h ago"; a dash when the ledger could not be read. */
    lastBy: (who: string) =>
      rows === null ? "—" : ago(rows.find((r) => r.who === who && r.result === "ok")?.at ?? null),
    lastUsed: (keyId: string) => (used === null ? "—" : ago(used.get(keyId) ?? null)),
  };
}

/** The ledger's KMS events, newest first, read 100 at a time from the API's cursor. */
function useKmsLog() {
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
function logOf(events: readonly AuditEvent[], keys: readonly { id: string; name: string }[]) {
  const names = new Map(keys.map((k) => [k.id, k.name]));
  const rows = kmsLogFrom(events, { key: (id) => names.get(id) ?? "", ref: refName });
  const links: LogLinks = {
    key: (r) => (r.key ? keyHref(r.keyId) : null),
    client: (who) => clientHref(who),
  };
  return { rows, links };
}

/** "Show older activity" while the ledger has more. */
const Older = ({ log }: { log: ReturnType<typeof useKmsLog> }) =>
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

const KEYS_SUB = "Encryption, signing and MAC keys held inside Locksmith. Agents use them without ever seeing one.";

/** Every key the viewer can read, in the project in scope or in every project: a summary, filters and pages. */
export function LiveKeys({ say, sub }: PageProps) {
  const scope = useScope().project;
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [denied, setDenied] = useState(false);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [spec, setSpec] = useState<string>(DEFAULT_SPEC);
  const usage = useUsage();
  const uses = useUses();
  const f = useListFilter();
  const all = keys.map(viewOf);
  const shown = filterKeys(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks, scope]), "key");

  useEffect(() => {
    if (sub) return;
    send((r) => r.listKmsKeys(scope)).then(
      (ks) => {
        setKeys(ks ?? []);
        setLoaded(true);
      },
      (e: unknown) => {
        if (isForbidden(e)) setDenied(true);
        else setFailed((e as Error).message);
        setLoaded(true);
      },
    );
  }, [scope, sub]);

  if (sub) return <LiveKeyDetail id={decodeURIComponent(sub)} say={say} />;
  if (denied)
    return (
      <Refused title="Keys" sub={KEYS_SUB}>
        <b>You cannot see this project&apos;s keys.</b> Ask a project admin for access.
      </Refused>
    );

  const projectNames = scope ? [scope] : projects.map((p) => p.id);
  const picked = specInfo(spec);
  const create = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = String(fd.get("name") ?? "").trim();
    const project = String(fd.get("project") ?? projectNames[0] ?? "");
    const rotation = Number(fd.get("rotation")) || null;
    if (!NAME.test(name))
      return setErr("Use 1 to 100 letters, numbers, dots, dashes or underscores, starting with a letter or number.");
    if (!project) return setErr("Create a project first: every key belongs to one.");
    setBusy(true);
    setErr("");
    send((r) => r.createKmsKey(project, { name, spec, ...(rotation ? { rotation_days: rotation } : {}) })).then(
      (k) => {
        setBusy(false);
        if (!k) return;
        setKeys((list) => [...list, k].sort((x, y) => x.name.localeCompare(y.name)));
        setAdding(false);
        say(`Created ${k.name}`);
        location.hash = keyHref(k.id);
      },
      (e: Error) => {
        setBusy(false);
        setErr(e.message);
      },
    );
  };
  const rows: DataTableRow[] = view.rows.map((x) => {
    const k = x.k;
    return {
      id: k.id,
      name: (
        <a className="mono kms-name" href={keyHref(k.id)}>
          {k.name}
        </a>
      ),
      project: k.project,
      type: <KeyType spec={k.spec} safety={k.quantum_safety} />,
      rotation: <RotationCell version={k.primary_version} every={k.rotation_days} k={x} now={NOW} />,
      use: (
        <Spark
          values={dailyOps(uses.rows, NOW, 14, k.id).map((d) => d.ok + d.refused)}
          label={`Operations on ${k.name} per day, last 14 days`}
        />
      ),
      used: <span className="text-muted-foreground">{uses.lastUsed(k.id)}</span>,
      status: <StatusPill status={x.status} deleteAt={deleteAtOf(k)} />,
    };
  });
  return (
    <section className="kms-page">
      <Head title="Keys" sub={KEYS_SUB}>
        <Button type="button" disabled={adding || projectNames.length === 0} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Create key
        </Button>
      </Head>
      <p className="kms-note">
        <Icon name="lock" />
        <span>
          <b>Key material never leaves Locksmith and cannot be exported.</b> Agents send data in and get the result
          back.
        </span>
      </p>
      <UsageNote usage={usage} />
      <Failed message={failed} />
      {loaded && (
        <KmsStats
          summary={keySummary(all, NOW)}
          keysLimit={usage?.keysLimit ?? null}
          operations={usage ? usage.operations : null}
          operationsLimit={usage?.operationsLimit ?? null}
          perDay={dailyOps(uses.rows, NOW, 14).map((d) => d.ok + d.refused)}
        />
      )}
      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={create} aria-label="Create key">
            <h2>Create a key</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4 share">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Name
                <Input name="name" required autoFocus placeholder="order-data" autoComplete="off" spellCheck={false} />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Project
                <Dropdown name="project" aria-label="Project">
                  {projectNames.map((p) => (
                    <Option key={p}>{p}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Key type
                <Dropdown aria-label="Key type" value={spec} onChange={setSpec}>
                  {SPECS.map((s) => (
                    <Option key={s.spec} value={s.spec}>
                      {s.name} · {USAGE_LABEL[s.usage]}
                      {safetyOf(s.safety).safe ? "" : " (not quantum-safe)"}
                    </Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Rotation
                <Dropdown name="rotation" aria-label="Rotation" defaultValue="0">
                  {ROTATIONS.map(([n, t]) => (
                    <Option key={n} value={String(n)}>
                      {t}
                    </Option>
                  ))}
                </Dropdown>
              </Label>
              <Button type="submit" disabled={busy}>
                Create key
              </Button>
              <Button
                variant="ghost"
                type="button"
                onClick={() => {
                  setAdding(false);
                  setErr("");
                }}
              >
                Cancel
              </Button>
            </div>
            <p className="hint flex flex-wrap items-center gap-2">
              <QuantumBadge safety={picked.safety} />
              <span>
                {picked.about} {safetyOf(picked.safety).about}
              </span>
            </p>
            {err && (
              <p className="kms-warn" role="alert">
                {err}
              </p>
            )}
            <p className="hint">
              The key is made inside Locksmith. You will never see it. Next, give an agent access to it.
              {usage?.keysLimit != null &&
                ` Your plan allows ${plural(usage.keysLimit, "key")}; you have ${usage.keys}.`}
            </p>
          </form>
        </Card>
      )}
      {loaded && keys.length > 0 && (
        <ListFilters state={f} filters={keyFilters(all)} label="Search keys" placeholder="Key name, type or project" />
      )}
      {!loaded ? null : keys.length === 0 ? (
        <Empty icon="lock">No keys yet. Create one, then give an agent access to it.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="key" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Name" },
                ...(scope ? [] : [{ key: "project", label: "Project" }]),
                { key: "type", label: "Type" },
                { key: "rotation", label: "Version and rotation" },
                { key: "use", label: "Use, 14 days" },
                { key: "used", label: "Last used" },
                { key: "status", label: "Status" },
              ]}
              rows={rows}
            />
          </div>
          {pager}
        </>
      )}
    </section>
  );
}

/** Changes the agent's operations on a key: gives, changes or (with none left) removes its grant. */
function setGrant(
  keyId: string,
  agent: string,
  grant: LiveGrant | undefined,
  ops: string[],
): Promise<LiveGrant | null | undefined> {
  if (!grant) return send((r) => r.giveKmsGrant(keyId, agent, ops));
  if (ops.length === 0) return send((r) => r.removeKmsGrant(keyId, grant.id)).then(() => null);
  return send((r) => r.changeKmsGrant(keyId, grant.id, ops));
}

/** One key, in tabs: an overview (facts, use, rotation, turning off and deletion), its versions, its agents, its log. */
function LiveKeyDetail({ id, say }: { id: string; say: (n: string) => void }) {
  const [k, setK] = useState<KmsKey | null>(null);
  const [versions, setVersions] = useState<KmsKeyVersion[]>([]);
  const [grants, setGrants] = useState<LiveGrant[]>([]);
  const [grantsDenied, setGrantsDenied] = useState(false);
  const [missing, setMissing] = useState(false);
  const [denied, setDenied] = useState(false);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState("");
  const [asking, setAsking] = useState<"delete" | number | null>(null);
  const [wait, setWait] = useState("30");
  const [tab, setTab] = useState("overview");
  const uses = useUses();
  const log = useKmsLog();

  const load = useCallback(() => {
    Promise.all([send((r) => r.getKmsKey(id)), send((r) => r.listKmsKeyVersions(id))]).then(
      ([key, vs]) => {
        setK(key ?? null);
        setVersions(vs ?? []);
      },
      (e: Failure) => {
        if (isForbidden(e)) setDenied(true);
        else if ((e.status ?? e.problem?.status) === 404) setMissing(true);
        else setFailed(e.message);
      },
    );
    send((r) => r.listKmsGrants(id)).then(
      (gs) => setGrants(gs ?? []),
      (e: unknown) => {
        if (isForbidden(e)) setGrantsDenied(true);
        else setFailed((e as Error).message);
      },
    );
  }, [id]);
  useEffect(load, [load]);

  if (denied)
    return (
      <Refused title="Key" sub="A key held inside Locksmith.">
        <b>You cannot see this key.</b> Ask an admin of its project for access.
      </Refused>
    );
  if (missing)
    return (
      <section>
        <Crumbs trail={[["Keys", KEYS], [id]]} />
        <Head title="No such key" sub="It may have been deleted, or the address is mistyped.">
          <Button asChild>
            <a href={KEYS}>Back to keys</a>
          </Button>
        </Head>
      </section>
    );
  if (!k)
    return (
      <section>
        <Crumbs trail={[["Keys", KEYS], [id]]} />
        <Failed message={failed} />
      </section>
    );

  const info = specInfo(k.spec);
  const usage = (k.usage as Usage) in OLD_VERSION ? (k.usage as Usage) : info.usage;
  const ops = orderOps(k.operations);
  const pending = k.state === "pending_deletion";
  const primary = versions.find((x) => x.version === k.primary_version);
  const sorted = [...versions].sort((x, y) => y.version - x.version);
  const rotations = ROTATIONS.some(([n]) => n === (k.rotation_days ?? 0))
    ? ROTATIONS
    : [...ROTATIONS, [k.rotation_days!, every(k.rotation_days)] as [number, string]];
  const agents = [...new Set([...agentNames(), ...grants.map((g) => g.agent)])].sort();
  const users = grants.filter((g) => g.operations.length).length;
  const { rows: logRows, links } = logOf(log.events, [k]);
  const mine = logRows.filter((r) => r.keyId === k.id).length;

  /** Runs a change to the key; the answer is the key as it stands now. */
  const change = (what: string, call: Parameters<typeof send<KmsKey>>[0], note: (k: KmsKey) => string) => {
    setBusy(what);
    send(call).then(
      (next) => {
        setBusy("");
        setAsking(null);
        if (!next) return;
        setK(next);
        say(note(next));
        void send((r) => r.listKmsKeyVersions(id)).then((vs) => vs && setVersions(vs));
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const toggle = (agent: string, op: string, on: boolean) => {
    const g = grants.find((x) => x.agent === agent);
    const next = orderOps(on ? [...(g?.operations ?? []), op] : (g?.operations ?? []).filter((o) => o !== op), ops);
    setBusy(`grant:${agent}`);
    setGrant(k.id, agent, g, next).then(
      (made) => {
        setBusy("");
        if (made === undefined) return;
        setGrants((list) => [...list.filter((x) => x.agent !== agent), ...(made ? [made] : [])]);
        say(
          made
            ? `${on ? "Allowed" : "Stopped"} ${opLabel(op).toLowerCase()} on ${k.name} for ${agent}`
            : `Removed ${agent}'s access to ${k.name}`,
        );
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const cancel = () =>
    change(
      "cancel",
      (r) => r.cancelKmsKeyDeletion(k.id),
      (x) => `Cancelled deletion of ${x.name}. It stays disabled until you enable it.`,
    );
  const grid: GridRow[] = agents.map((agent) => {
    const g = grants.find((x) => x.agent === agent);
    return {
      id: agent,
      label: (
        <>
          <a className="mono" href={clientHref(agent)}>
            {agent}
          </a>
          {g?.expires_at && <span className="text-muted-foreground"> until {inTime(secs(g.expires_at))}</span>}
        </>
      ),
      search: agent,
      supports: ops,
      granted: g?.operations ?? [],
      busy: busy === `grant:${agent}`,
      aria: (o) => `${agent} may ${opLabel(o).toLowerCase()} with ${k.name}`,
    };
  });

  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Keys", KEYS], [k.name]]} />
        <Head
          title={k.name}
          sub={`${USAGE_LABEL[usage]} key, ${info.name}. It is held inside Locksmith and never shown.`}
        >
          <Button
            type="button"
            disabled={k.state !== "enabled" || !!busy}
            onClick={() =>
              change(
                "rotate",
                (r) => r.rotateKmsKey(k.id),
                (x) => `Rotated ${x.name} to version ${x.primary_version}`,
              )
            }
          >
            <Icon name="rotate" />
            Rotate now
          </Button>
        </Head>
        <Failed message={failed} />
        {pending && (
          <Alert role="status">
            <AlertDescription>
              This key is gone {k.deletion_at ? inTime(secs(k.deletion_at)) : "soon"}. Data it protects cannot be read
              after that.{" "}
              <Button variant="outline" size="sm" type="button" disabled={!!busy} onClick={cancel}>
                Cancel deletion
              </Button>
            </AlertDescription>
          </Alert>
        )}
      </div>

      <Tabs value={tab} onValueChange={setTab} className="kms-tabs">
        <TabsList variant="line" aria-label={`About ${k.name}`}>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="versions">
            Versions <span className="n">{versions.length}</span>
          </TabsTrigger>
          <TabsTrigger value="access">Access {!grantsDenied && <span className="n">{users}</span>}</TabsTrigger>
          <TabsTrigger value="activity">
            Activity {log.loaded && !log.denied && <span className="n">{mine}</span>}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="kms-cols">
            <div>
              <Card variant="panel" className="panel block">
                <h2>Details</h2>
                <Facts
                  items={[
                    { label: "Status", value: <StatusPill status={statusOf(k)} deleteAt={deleteAtOf(k)} /> },
                    {
                      label: "Type",
                      value: (
                        <>
                          {info.name} <QuantumBadge safety={k.quantum_safety} />
                        </>
                      ),
                    },
                    { label: "Key id", value: <span className="mono">{k.id}</span> },
                    { label: "Current version", value: <span className="mono">v{k.primary_version}</span> },
                    { label: "Last used", value: uses.lastUsed(k.id) },
                    ...(grantsDenied ? [] : [{ label: "Agents", value: users ? plural(users, "agent") : "None yet" }]),
                  ]}
                />
                {k.description && <p className="text-muted-foreground">{k.description}</p>}
              </Card>
              <Card variant="panel" className="panel block">
                <UsageChart rows={uses.rows} now={NOW} keyId={k.id} />
              </Card>
            </div>
            <div>
              <Card variant="panel" className="panel block">
                <h2>Rotation</h2>
                <Facts
                  items={[
                    { label: "Last rotated", value: primary ? ago(secs(primary.created_at)) : "—" },
                    {
                      label: "Next rotation",
                      value: k.next_rotation_at ? inTime(secs(k.next_rotation_at)) : "Manual only",
                    },
                  ]}
                />
                <SettingRow
                  title="Schedule"
                  about="Rotating adds a new version. Older versions still open what they protected."
                >
                  <Sel
                    label="Rotation schedule"
                    value={String(k.rotation_days ?? 0)}
                    disabled={pending || !!busy}
                    onChange={(x) =>
                      change(
                        "rotation",
                        (r) => r.updateKmsKey(k.id, { rotation_days: Number(x) }),
                        (y) => `Changed rotation of ${y.name} to ${every(y.rotation_days).toLowerCase()}`,
                      )
                    }
                    options={rotations.map(([n, t]) => [String(n), t])}
                  />
                </SettingRow>
              </Card>
              <HazardPanel title="Turn off or delete">
                <SettingRow
                  title="Enabled"
                  about={
                    pending
                      ? "A key scheduled for deletion stays off. Cancel the deletion first."
                      : "When off, every operation on this key is refused. Nothing is lost."
                  }
                >
                  <Switch
                    label={`Enable ${k.name}`}
                    checked={k.state === "enabled"}
                    disabled={pending || !!busy}
                    onChange={(on) =>
                      change(
                        "enabled",
                        (r) => r.updateKmsKey(k.id, { enabled: on }),
                        (x) => `${on ? "Enabled" : "Disabled"} ${x.name}`,
                      )
                    }
                  />
                </SettingRow>
                <SettingRow
                  title="Deletion"
                  about={
                    pending
                      ? `Scheduled ${k.deletion_at ? inTime(secs(k.deletion_at)) : ""}. You can still cancel.`
                      : "The key is disabled while it waits, and you can cancel until then."
                  }
                >
                  {pending ? (
                    <Button variant="outline" size="sm" type="button" disabled={!!busy} onClick={cancel}>
                      Cancel deletion
                    </Button>
                  ) : asking === "delete" ? (
                    <span className="kms-acts">
                      <Sel
                        label="Wait before deletion"
                        value={wait}
                        onChange={setWait}
                        options={WAITS.map((n): [string, string] => [String(n), `In ${days(n)}`])}
                      />
                      <Button
                        variant="destructive"
                        size="sm"
                        type="button"
                        disabled={!!busy}
                        onClick={() =>
                          change(
                            "delete",
                            (r) => r.scheduleKmsKeyDeletion(k.id, Number(wait)),
                            (x) => `Scheduled ${x.name} for deletion in ${days(Number(wait))}`,
                          )
                        }
                      >
                        Schedule deletion
                      </Button>
                      <Button variant="ghost" size="sm" type="button" onClick={() => setAsking(null)}>
                        Keep it
                      </Button>
                    </span>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      onClick={() => setAsking("delete")}
                    >
                      Schedule deletion
                    </Button>
                  )}
                </SettingRow>
              </HazardPanel>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="versions">
          <Card variant="panel" className="panel block">
            <h2>Versions</h2>
            <p className="text-muted-foreground">
              New data always uses the current version. Older versions are kept only to{" "}
              {usage === "encrypt_decrypt" ? "decrypt" : "check"} what they already protected, until you retire them.
            </p>
            <Timeline>
              {sorted.map((x) => {
                const current = x.version === k.primary_version;
                return (
                  <TimelineItem
                    key={x.version}
                    title={<span className="mono">v{x.version}</span>}
                    when={`created ${ago(secs(x.created_at))}`}
                    {...(current ? { tone: "live" as const } : {})}
                  >
                    {current ? (
                      "Current: new data uses this version."
                    ) : x.retired ? (
                      "Retired: data it protected can no longer be read."
                    ) : asking === x.version ? (
                      <span className="kms-acts">
                        <span className="kms-warn">
                          Data made with v{x.version}
                          {x.version > k.min_version ? ` or older` : ""} can never be read again.
                        </span>
                        <Button
                          variant="destructive"
                          size="sm"
                          type="button"
                          disabled={!!busy}
                          onClick={() =>
                            change(
                              "retire",
                              (r) => r.updateKmsKey(k.id, { min_version: x.version + 1 }),
                              (y) => `Retired versions of ${y.name} below v${y.min_version}`,
                            )
                          }
                        >
                          Retire
                        </Button>
                        <Button variant="ghost" size="sm" type="button" onClick={() => setAsking(null)}>
                          Keep
                        </Button>
                      </span>
                    ) : (
                      <span className="kms-acts">
                        {OLD_VERSION[usage]}
                        {!pending && (
                          <Button variant="ghost" size="sm" type="button" onClick={() => setAsking(x.version)}>
                            Retire{x.version > k.min_version ? " this and older" : ""}
                          </Button>
                        )}
                      </span>
                    )}
                  </TimelineItem>
                );
              })}
            </Timeline>
          </Card>
        </TabsContent>

        <TabsContent value="access">
          <Card variant="panel" className="panel block">
            <h2>Agents that may use it</h2>
            <p className="text-muted-foreground">
              Tick what each agent may do. This is the same setting as on the Clients page.
            </p>
            {grantsDenied ? (
              <Empty icon="lock">
                <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
              </Empty>
            ) : agents.length === 0 ? (
              <Empty icon="s_terminal">
                No agents yet. <a href="#/access/agents">Add an agent</a> first.
              </Empty>
            ) : (
              <AccessGrid
                rows={grid}
                cols={ops}
                head="Agent"
                caption={`Agents and what each may do with ${k.name}`}
                noun="agent"
                onToggle={(r, o, on) => toggle(r.id, o, on)}
              />
            )}
          </Card>
        </TabsContent>

        <TabsContent value="activity">
          {log.denied ? (
            <Empty icon="lock">
              <b>You cannot read the audit log.</b> Workspace owners and admins can.
            </Empty>
          ) : (
            <LogView
              rows={logRows}
              now={NOW}
              links={links}
              keyId={k.id}
              client="Agent"
              empty={<Empty icon="doc">{log.loaded ? "No activity on this key yet." : "Reading activity…"}</Empty>}
              footer={<Older log={log} />}
            />
          )}
        </TabsContent>
      </Tabs>
    </section>
  );
}

/** Keys and every grant on them, read together for the Clients pages. */
function useAccess() {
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

const CLIENTS_SUB = "The agents that may use keys, and what each one may do with them.";

/** The workspace's agents, how many keys each may use and when each last used one. Names open the agent. */
export function LiveClients({ say, sub }: PageProps) {
  const access = useAccess();
  const uses = useUses();
  const f = useListFilter();
  const names = [...new Set([...agentNames(), ...access.grants.map((g) => g.agent)])].sort();
  const count = (a: string) => access.grants.filter((g) => g.agent === a && g.operations.length).length;
  const all = names.map((name) => ({ name, kind: "Agent", keys: count(name) }));
  const shown = filterClients(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "agent");
  if (sub) return <LiveClientDetail name={decodeURIComponent(sub)} say={say} access={access} />;
  if (access.denied)
    return (
      <Refused title="Clients" sub={CLIENTS_SUB}>
        <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
      </Refused>
    );
  const rows: DataTableRow[] = view.rows.map((c) => ({
    id: c.name,
    name: (
      <div className="kms-client-cell">
        <span className="pic">
          <Icon name="s_spark" />
        </span>
        <a className="mono kms-name" href={clientHref(c.name)}>
          {c.name}
        </a>
      </div>
    ),
    kind: <Badge variant="secondary">Agent</Badge>,
    keys: c.keys ? plural(c.keys, "key") : <span className="text-muted-foreground">No keys</span>,
    used: <span className="text-muted-foreground">{uses.lastBy(c.name)}</span>,
    edit: (
      <Button asChild variant="outline" size="sm">
        <a href={clientHref(c.name)}>Edit access</a>
      </Button>
    ),
  }));
  return (
    <section className="kms-page">
      <Head title="Clients" sub={CLIENTS_SUB}>
        <Button asChild variant="outline">
          <a href="#/access/agents">
            <Icon name="plus" />
            Add an agent
          </a>
        </Button>
      </Head>
      <Failed message={access.failed} />
      {access.loaded && names.length > 0 && (
        <ListFilters state={f} filters={clientFilters(all)} label="Search agents" placeholder="Agent name" />
      )}
      {!access.loaded ? null : names.length === 0 ? (
        <Empty icon="s_terminal">No agents yet. Add one in Agents, then choose which keys it may use.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="agent" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Agent" },
                { key: "kind", label: "Kind" },
                { key: "keys", label: "Keys" },
                { key: "used", label: "Last used" },
                { key: "edit", label: "", num: true },
              ]}
              rows={rows}
            />
          </div>
          {pager}
        </>
      )}
    </section>
  );
}

/** One agent: what it may do with each key, what it was refused lately, and taking all its key access away. */
function LiveClientDetail({
  name,
  say,
  access,
}: {
  name: string;
  say: (n: string) => void;
  access: ReturnType<typeof useAccess>;
}) {
  const [busy, setBusy] = useState("");
  const [removing, setRemoving] = useState(false);
  const [refused, setRefused] = useState<LogRow[]>([]);
  const { keys, grants, setGrants } = access;
  useEffect(() => {
    send((r) => r.kmsEvents(null, ["kms.used"])).then(
      (p) =>
        setRefused(
          kmsLogFrom(p?.events ?? [], { key: (id) => keys.find((k) => k.id === id)?.name ?? "", ref: refName })
            .filter((x) => x.who === name && x.result !== "ok")
            .slice(0, 8),
        ),
      () => setRefused([]),
    );
  }, [name, keys]);
  if (access.denied)
    return (
      <Refused title={name} sub={CLIENTS_SUB}>
        <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
      </Refused>
    );
  if (access.loaded && !agentNames().includes(name) && !grants.some((g) => g.agent === name))
    return (
      <section>
        <Crumbs trail={[["Clients", CLIENTS], [name]]} />
        <Head title={`No agent named ${name}`} sub="It may have been removed, or the address is mistyped.">
          <Button asChild>
            <a href={CLIENTS}>Back to clients</a>
          </Button>
        </Head>
      </section>
    );
  const mine = grants.filter((g) => g.agent === name);
  const live = keys.filter((k) => k.state !== "pending_deletion");
  const cols = orderOps(live.flatMap((k) => k.operations));
  const update = (key: LiveKey, ops: string[], note: string) => {
    const g = mine.find((x) => x.key_id === key.id);
    setBusy(key.id);
    setGrant(key.id, name, g, ops).then(
      (made) => {
        setBusy("");
        if (made === undefined) return;
        setGrants((list) => [
          ...list.filter((x) => !(x.agent === name && x.key_id === key.id)),
          ...(made ? [made] : []),
        ]);
        say(note);
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const removeAll = () => {
    setBusy("all");
    Promise.all(mine.map((g) => send((r) => r.removeKmsGrant(g.key_id, g.id)))).then(
      () => {
        setBusy("");
        setRemoving(false);
        setGrants((list) => list.filter((x) => x.agent !== name));
        say(`Removed ${name}'s access to every key`);
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const keyOf = (id: string) => keys.find((k) => k.id === id);
  const grid: GridRow[] = live.map((k) => {
    const g = mine.find((x) => x.key_id === k.id);
    return {
      id: k.id,
      label: (
        <>
          <a className="mono" href={keyHref(k.id)}>
            {k.name}
          </a>
          {k.state !== "enabled" && <span className="text-muted-foreground"> (disabled)</span>}
        </>
      ),
      search: `${k.name} ${k.project} ${specInfo(k.spec).name}`,
      supports: k.operations,
      granted: g?.operations ?? [],
      naTitle: `${k.name} is for ${USAGE_LABEL[k.usage as Usage]?.toLowerCase() ?? k.usage}`,
      busy: busy === k.id || busy === "all",
      aria: (o) => `${name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
    };
  });
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Clients", CLIENTS], [name]]} />
        <Head title={name} sub="An agent of this workspace. It uses keys through the gateway and never holds one." />
      </div>
      <Card variant="panel" className="panel block">
        <h2>About</h2>
        <Facts
          items={[
            { label: "Kind", value: <Badge variant="secondary">Agent</Badge> },
            { label: "Keys it may use", value: mine.length ? plural(mine.length, "key") : "None" },
            { label: "Refused lately", value: String(refused.length) },
          ]}
        />
      </Card>
      <Card variant="panel" className="panel block">
        <h2>What it may do</h2>
        <p className="text-muted-foreground">Tick an operation to allow it. This is the same setting as on each key.</p>
        {live.length === 0 ? (
          <Empty icon="lock">
            No keys yet. <a href={KEYS}>Create a key</a> first.
          </Empty>
        ) : (
          <AccessGrid
            rows={grid}
            cols={cols}
            head="Key"
            caption={`Operations ${name} may do, per key`}
            noun="key"
            onToggle={(r, o, on) => {
              const k = keyOf(r.id)!;
              update(
                k,
                orderOps(on ? [...r.granted, o] : r.granted.filter((x) => x !== o), k.operations),
                `${on ? "Allowed" : "Stopped"} ${opLabel(o).toLowerCase()} on ${k.name} for ${name}`,
              );
            }}
          />
        )}
      </Card>
      <div>
        <h2 className="kms-h2">Refused requests</h2>
        {refused.length === 0 ? (
          <Empty icon="shield">No recent requests from {name} were refused.</Empty>
        ) : (
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Request</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Fix</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {refused.map((x) => {
                  const k = keyOf(x.keyId);
                  const g = mine.find((y) => y.key_id === x.keyId);
                  const fixable =
                    k &&
                    x.op &&
                    k.operations.includes(x.op) &&
                    k.state !== "pending_deletion" &&
                    !g?.operations.includes(x.op);
                  return (
                    <TableRow key={x.id}>
                      <TableCell className="text-muted-foreground">{ago(x.at)}</TableCell>
                      <TableCell>
                        {x.action}{" "}
                        {k ? (
                          <a className="mono" href={keyHref(k.id)}>
                            {k.name}
                          </a>
                        ) : (
                          <span className="mono">{x.keyId}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        {x.result === "error" ? "Failed: " : ""}
                        {x.why}
                      </TableCell>
                      <TableCell>
                        {fixable ? (
                          <Button
                            variant="outline"
                            size="sm"
                            type="button"
                            disabled={!!busy}
                            onClick={() =>
                              update(
                                k,
                                orderOps([...(g?.operations ?? []), x.op!], k.operations),
                                `Allowed ${opLabel(x.op!).toLowerCase()} on ${k.name} for ${name}`,
                              )
                            }
                          >
                            Allow {opLabel(x.op!).toLowerCase()} on {k.name}
                          </Button>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
      {mine.length > 0 && (
        <HazardPanel title="Remove">
          <SettingRow
            title="Remove key access"
            about={
              removing
                ? `${name} loses access to ${plural(mine.length, "key")} right away. The agent itself stays.`
                : "Takes away every key this agent may use. Past activity stays in the log."
            }
          >
            {removing ? (
              <span className="kms-acts">
                <Button variant="destructive" size="sm" type="button" disabled={!!busy} onClick={removeAll}>
                  Remove access
                </Button>
                <Button variant="ghost" size="sm" type="button" onClick={() => setRemoving(false)}>
                  Keep it
                </Button>
              </span>
            ) : (
              <Button
                variant="outline"
                size="sm"
                className="text-(--destructive-text)"
                type="button"
                onClick={() => setRemoving(true)}
              >
                Remove access to every key
              </Button>
            )}
          </SettingRow>
        </HazardPanel>
      )}
    </section>
  );
}

const ACTIVITY_SUB = "Every operation agents ran on a key, and every change to keys and who may use them.";

/** The ledger's KMS events, newest first, filtered and a page at a time over what has been read. */
export function LiveActivity(_: PageProps) {
  const log = useKmsLog();
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const scope = useScope().project;
  useEffect(() => {
    // Names only: a key the viewer cannot read shows by its id.
    send((r) => r.listKmsKeys(scope)).then(
      (ks) => setKeys(ks ?? []),
      () => setKeys([]),
    );
  }, [scope]);
  if (log.denied)
    return (
      <Refused title="Activity" sub={ACTIVITY_SUB}>
        <b>You cannot read the audit log.</b> Workspace owners and admins can.
      </Refused>
    );
  const { rows, links } = logOf(log.events, keys);
  return (
    <section className="kms-page">
      <Head title="Activity" sub={ACTIVITY_SUB} />
      <Failed message={log.failed} />
      {log.loaded && (
        <LogView
          rows={rows}
          now={NOW}
          links={links}
          client="Agent"
          empty={<Empty icon="doc">No key activity yet.</Empty>}
          footer={<Older log={log} />}
        />
      )}
    </section>
  );
}

/** Used against a plan limit as a meter, or the count alone when the plan has no limit. */
const PlanLine = ({ label, used, limit }: { label: string; used: number; limit: number | null }) =>
  limit === null ? (
    <Facts items={[{ label, value: `${used.toLocaleString()} (no limit)` }]} />
  ) : (
    <Meter label={label} value={used} max={limit} />
  );

/**
 * The KMS has no workspace-wide settings in the API: rotation and the deletion wait are chosen per key. This page
 * says so, and shows what the plan allows and what the workspace used.
 */
export function LiveSettings(_: PageProps) {
  const usage = useUsage();
  return (
    <section className="kms-page kms-stack">
      <Head title="Settings" sub="How keys are kept, and what your plan allows." />
      <UsageNote usage={usage} />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-plan">
        <h2 id="kms-plan">Plan usage</h2>
        {usage ? (
          <div className="grid gap-4 sm:grid-cols-2">
            <PlanLine label="Keys" used={usage.keys} limit={usage.keysLimit} />
            <PlanLine label="Operations this month" used={usage.operations} limit={usage.operationsLimit} />
            <p className="text-muted-foreground sm:col-span-2">
              The operations count resets on {localDateTime(monthlyReset(NOW))}, your time.
            </p>
          </div>
        ) : (
          <p className="text-muted-foreground">
            Your plan&apos;s limits could not be read. The API still enforces them.
          </p>
        )}
        <p className="text-muted-foreground mt-3">
          Every key type is available on every plan, the post-quantum ones included. Only successful operations count.
        </p>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-rules">
        <h2 id="kms-rules">Rotation and deletion</h2>
        <SettingRow
          title="Rotation"
          about="Set on each key: a schedule of days, or manual only. Locksmith rotates on schedule."
        >
          <span className="set-fixed">Per key</span>
        </SettingRow>
        <SettingRow
          title="Wait before a deletion takes effect"
          about="Chosen when you schedule a deletion, 7 to 30 days. The key is disabled meanwhile and you can cancel."
        >
          <span className="set-fixed">7 to 30 days</span>
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-material">
        <h2 id="kms-material">Key material</h2>
        <SettingRow
          title="Where keys are held"
          about="Each version is wrapped by this deployment's key-encryption key. It is never shown or exported."
        >
          <span className="set-fixed">Held by Locksmith</span>
        </SettingRow>
      </Card>
    </section>
  );
}
