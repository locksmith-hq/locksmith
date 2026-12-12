// KMS (product id "keys"): the keys Locksmith holds, who may use them, what was done with them, and the rules around them.
// Keys, clients (with their permissions), the activity log and settings live in module-level stores, so every page agrees.
// This is the sample; its keys use only the key types the KMS really makes. With the control plane, ./kms-live.tsx.
// Both draw with the same pieces (./kms-parts.tsx) and filter and page the same way (./kms-view.ts).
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
import { Dropdown, Option } from "../../Dropdown";
import { useState } from "react";
import {
  Crumbs,
  Empty,
  Head,
  Icon,
  NOW,
  MIN,
  DAY,
  Switch,
  ago,
  createStore,
  inTime,
  localDateTime,
  monthlyReset,
  plural,
  type IconName,
  type PageProps,
  type Pages,
} from "../kit";
import { connections } from "../data";
import { isLive } from "../live";
import { LiveActivity, LiveClients, LiveKeys, LiveSettings } from "./kms-live";
import {
  DEFAULT_SPEC,
  OLD_VERSION,
  SPECS,
  USAGE_LABEL,
  opLabel,
  orderOps,
  safetyOf,
  specInfo,
  specOps,
  type LogRow,
  type Op,
  type Spec,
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
  rotationOf,
  type KeyStatus,
  type KeyView,
} from "./kms-view";
import "../settings.css";
import "./kms.css";

const NOT_ALLOWED = (op: Op) => `Not allowed to ${opLabel(op).toLowerCase()} with this key`;
const DISABLED = "Key is disabled";
/** What the sample's plan allows and used this month. */
const PLAN = { keys: 25, operations: 41_230, operationsLimit: 100_000 };

interface Version {
  n: number;
  created: number;
}
interface Key {
  id: string;
  name: string;
  /** One of the key types the KMS really makes (./kms-live-data.ts). */
  spec: Spec;
  versions: Version[];
  every: number | null;
  enabled: boolean;
  deleteAt: number | null;
}
const v = (n: number, daysAgo: number): Version => ({ n, created: NOW - daysAgo * DAY });
const key = (
  id: string,
  name: string,
  spec: Spec,
  versions: Version[],
  every: number | null,
  enabled = true,
  deleteAt: number | null = null,
): Key => ({ id, name, spec, versions, every, enabled, deleteAt });
const KEYS: Key[] = [
  key("key_7f3a", "customer-data", "aes-256-gcm", [v(3, 21), v(2, 111), v(1, 201)], 90),
  key("key_2c91", "invoice-signing", "ed25519+ml-dsa-65", [v(2, 40), v(1, 220)], 180),
  key("key_b04e", "backup-archive", "aes-256-gcm", [v(1, 150)], null),
  key("key_5d18", "session-tokens", "hmac-sha-256", [v(5, 41), v(4, 71), v(3, 101)], 30),
  key("key_e6a2", "webhook-signing", "ml-dsa-65", [v(2, 75), v(1, 300)], null),
  key("key_91cd", "pii-vault", "aes-256-gcm", [v(4, 95), v(3, 185), v(2, 275), v(1, 365)], 90),
  key("key_3b77", "legacy-export", "x-wing", [v(1, 520)], null, false),
  key("key_a8f0", "old-license-signing", "ed25519", [v(2, 400), v(1, 700)], null, false, NOW + 5 * DAY),
  key("key_c412", "release-signing", "ml-dsa-87", [v(2, 40), v(1, 405)], 365),
  key("key_77e1", "partner-envelopes", "x-wing", [v(2, 170), v(1, 350)], 180),
  key("key_0d5b", "api-request-mac", "hmac-sha-256", [v(3, 80), v(2, 170), v(1, 260)], 90),
  key("key_f29c", "firmware-signing", "ml-dsa-87", [v(1, 230)], null),
  key("key_48aa", "audit-export", "aes-256-gcm", [v(6, 3), v(5, 33), v(4, 63)], 30),
  key("key_6e03", "mobile-attestation", "ed25519", [v(1, 120)], 365),
  key("key_d8b6", "search-index", "aes-256-gcm", [v(2, 60), v(1, 150)], 90),
];

type Kind = "Service" | "CI job" | "AI agent";
interface Client {
  name: string;
  kind: Kind;
  about: string;
  icon: IconName;
  perms: Record<string, Op[]>;
}
const KIND_ICON: Record<Kind, IconName> = { Service: "s_window", "CI job": "run", "AI agent": "s_spark" };
const client = (name: string, kind: Kind, about: string, icon: IconName, perms: Record<string, Op[]>): Client => ({
  name,
  kind,
  about,
  icon,
  perms,
});
const CLIENTS: Client[] = [
  client("billing-service", "Service", "Issues and stores invoices", "s_window", {
    "customer-data": ["encrypt", "decrypt"],
    "invoice-signing": ["sign"],
    "pii-vault": ["decrypt"],
  }),
  client("checkout-api", "Service", "Customer checkout and sessions", "http", {
    "customer-data": ["encrypt", "decrypt"],
    "session-tokens": ["generate_mac", "verify_mac"],
    "pii-vault": ["encrypt"],
  }),
  client("webhook-relay", "Service", "Sends signed events to partners", "relay", { "webhook-signing": ["sign"] }),
  client("partner-gateway", "Service", "Opens files partners send in", "relay", {
    "partner-envelopes": ["decrypt"],
  }),
  client("mobile-api", "Service", "Backend of the mobile apps", "http", {
    "mobile-attestation": ["verify"],
    "api-request-mac": ["generate_mac", "verify_mac"],
  }),
  client("search-indexer", "Service", "Builds the encrypted search index", "db", {
    "search-index": ["encrypt", "decrypt", "generate_data_key"],
  }),
  client("nightly-backup", "CI job", "Encrypts database dumps every night", "run", { "backup-archive": ["encrypt"] }),
  client("ci-deploy", "CI job", "GitHub Actions deploy job", "s_terminal", {
    "invoice-signing": ["verify"],
    "webhook-signing": ["verify"],
  }),
  client("release-pipeline", "CI job", "Signs release builds", "git", {
    "release-signing": ["sign"],
    "firmware-signing": ["sign"],
  }),
  client("audit-exporter", "CI job", "Ships the audit log to cold storage", "doc", { "audit-export": ["encrypt"] }),
  client("codex-billing", "AI agent", "Codex working on the billing service", "s_code", {
    "invoice-signing": ["verify"],
  }),
  client("review-bot", "AI agent", "Pull request reviewer", "s_spark", {}),
];

/** One line of the log. `op` lines are requests from a client; `admin` lines are changes made in the console. */
interface Entry {
  at: number;
  kind: "op" | "admin";
  client: string;
  op?: Op;
  key: string;
  ver?: number;
  why?: string;
  text?: string;
  about?: string;
}
const e = (m: number, client: string, op: Op, key: string, ver: number, why?: string): Entry => ({
  at: NOW - m * MIN,
  kind: "op",
  client,
  op,
  key,
  ver,
  why,
});
const a = (m: number, text: string, key: string, about?: string): Entry => ({
  at: NOW - m * MIN,
  kind: "admin",
  client: "You",
  text,
  key,
  about,
});
/** The steady work of the last two weeks: who, what, on which key and version, and how many times a day. */
const ROUTINE: [client: string, op: Op, key: string, ver: number, perDay: number][] = [
  ["checkout-api", "encrypt", "customer-data", 3, 2],
  ["checkout-api", "decrypt", "customer-data", 3, 3],
  ["checkout-api", "generate_mac", "session-tokens", 5, 3],
  ["checkout-api", "verify_mac", "session-tokens", 5, 2],
  ["billing-service", "sign", "invoice-signing", 2, 2],
  ["billing-service", "decrypt", "pii-vault", 4, 1],
  ["webhook-relay", "sign", "webhook-signing", 2, 2],
  ["nightly-backup", "encrypt", "backup-archive", 1, 1],
  ["partner-gateway", "decrypt", "partner-envelopes", 2, 1],
  ["mobile-api", "verify", "mobile-attestation", 1, 2],
  ["mobile-api", "generate_mac", "api-request-mac", 3, 1],
  ["search-indexer", "generate_data_key", "search-index", 2, 1],
  ["audit-exporter", "encrypt", "audit-export", 6, 1],
];
const routine = ROUTINE.flatMap(([c, op, k, ver, per], i) =>
  Array.from({ length: 14 }, (_, d) =>
    // A little more on some days than others, the same on every load.
    Array.from({ length: Math.max(0, per + ((d * 7 + i * 3) % 3) - 1) }, (_, j) =>
      e(d * 1440 + ((i * 97 + j * 331 + d * 53) % 1380) + 3, c, op, k, ver),
    ),
  ).flat(),
);
const LOG: Entry[] = [
  e(0.5, "checkout-api", "generate_mac", "session-tokens", 5),
  e(1, "checkout-api", "decrypt", "customer-data", 3),
  e(4, "review-bot", "sign", "invoice-signing", 2, NOT_ALLOWED("sign")),
  e(6, "codex-billing", "verify", "invoice-signing", 2),
  e(31, "checkout-api", "decrypt", "legacy-export", 1, DISABLED),
  e(180, "ci-deploy", "sign", "webhook-signing", 2, NOT_ALLOWED("sign")),
  e(300, "billing-service", "sign", "old-license-signing", 2, DISABLED),
  e(420, "review-bot", "decrypt", "customer-data", 3, NOT_ALLOWED("decrypt")),
  e(1500, "ci-deploy", "verify", "invoice-signing", 2),
  e(2100, "release-pipeline", "sign", "release-signing", 2),
  e(3000, "mobile-api", "verify", "invoice-signing", 2, NOT_ALLOWED("verify")),
  e(4400, "release-pipeline", "sign", "firmware-signing", 1),
  e(7300, "partner-gateway", "encrypt", "partner-envelopes", 2, NOT_ALLOWED("encrypt")),
  a(1000, "Allowed verify on invoice-signing for codex-billing", "invoice-signing"),
  a(2880, "Scheduled old-license-signing for deletion in 7 days", "old-license-signing"),
  a(4320, "Rotated audit-export to version 6", "audit-export"),
  a(8640, "Added client release-pipeline. It can use no keys yet.", ""),
  a(8650, "Allowed sign on release-signing for release-pipeline", "release-signing"),
  e(41 * 1440, "checkout-api", "decrypt", "legacy-export", 1),
  a(41 * 1440 + 5, "Disabled legacy-export", "legacy-export"),
  e(88 * 1440, "billing-service", "sign", "old-license-signing", 2),
  ...routine,
].sort((x, y) => y.at - x.at);

interface Cfg {
  rotation: number;
  wait: number;
  root: string;
  aws: string;
}
const CFG: Cfg = {
  rotation: 90,
  wait: 7,
  root: "Locksmith-managed",
  aws: connections.find((c) => c.provider === "AWS")?.name ?? "",
};
const ROTATIONS: [number, string][] = [
  [30, "Every 30 days"],
  [90, "Every 90 days"],
  [180, "Every 180 days"],
  [365, "Every 365 days"],
  [0, "Manual only"],
];

const useKeys = createStore(KEYS);
const useClients = createStore(CLIENTS);
const useLog = createStore(LOG);
const useCfg = createStore(CFG);

const days = (n: number) => plural(n, "day");
const every = (n: number | null) => (n ? `Every ${days(n)}` : "Manual");
const statusOf = (k: Key): KeyStatus => (k.deleteAt ? "pending_deletion" : k.enabled ? "enabled" : "disabled");
/** What the shared lists and summary read of a key. */
const viewOf = (k: Key): KeyView & { k: Key } => ({
  name: k.name,
  spec: k.spec,
  status: statusOf(k),
  due: k.every ? k.versions[0]!.created + k.every * DAY : null,
  k,
});
/** A sample log line as the shared log's row; a key's id is its name here. */
const rowOf = (x: Entry, i: number): LogRow =>
  x.kind === "op"
    ? {
        id: `s${i}`,
        at: x.at,
        by: "agent",
        who: x.client,
        action: opLabel(x.op!),
        op: x.op!,
        keyId: x.key,
        key: x.key,
        version: x.ver!,
        result: x.why ? "denied" : "ok",
        ...(x.why ? { why: x.why } : {}),
      }
    : { id: `s${i}`, at: x.at, by: "person", who: "You", action: x.text ?? "", keyId: x.key, key: x.key, result: "ok" };
const keyHref = (n: string) => `#/app/keys/keys/${encodeURIComponent(n)}`;
const clientHref = (n: string) => `#/app/keys/clients/${encodeURIComponent(n)}`;
const cleanName = (s: string) =>
  s
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-");
const keysOf = (c: Client) => Object.values(c.perms).filter((o) => o.length).length;

/** All shared data plus every action that changes it. Each action also writes the Activity log and shows a note. */
function useKms(say: (n: string) => void) {
  const [keys, setKeys] = useKeys();
  const [clients, setClients] = useClients();
  const [log, setLog] = useLog();
  const [cfg, setCfg] = useCfg();
  const push = (x: Omit<Entry, "at">) => setLog((l) => [{ ...x, at: NOW }, ...l]);
  const admin = (text: string, key = "", about?: string) => {
    push({ kind: "admin", client: "You", text, key, about });
    say(text);
  };
  const patch = (name: string, f: (k: Key) => Key) => setKeys((ks) => ks.map((k) => (k.name === name ? f(k) : k)));
  const keyBy = (n: string) => keys.find((k) => k.name === n);
  const clientBy = (n: string) => clients.find((c) => c.name === n);
  const lastUsed = (match: (x: Entry) => boolean) => log.find((x) => x.kind === "op" && !x.why && match(x))?.at ?? null;
  const rows = log.map(rowOf);
  const links: LogLinks = {
    key: (r) => (r.key && keyBy(r.key) ? keyHref(r.key) : null),
    client: (who) => (clientBy(who) ? clientHref(who) : null),
  };
  return {
    keys,
    clients,
    log,
    rows,
    links,
    cfg,
    setCfg,
    keyBy,
    clientBy,
    admin,
    keyUsed: (k: Key) => lastUsed((x) => x.key === k.name),
    clientUsed: (c: Client) => lastUsed((x) => x.client === c.name),
    keyLink: (n: string) =>
      keyBy(n) ? (
        <a className="mono" href={keyHref(n)}>
          {n}
        </a>
      ) : (
        <span className="mono">{n}</span>
      ),
    rotate(k: Key) {
      const n = k.versions[0]!.n + 1;
      patch(k.name, (x) => ({ ...x, versions: [{ n, created: NOW }, ...x.versions] }));
      admin(`Rotated ${k.name} to version ${n}`, k.name);
    },
    setEnabled(k: Key, on: boolean) {
      patch(k.name, (x) => ({ ...x, enabled: on, deleteAt: on ? null : x.deleteAt }));
      admin(
        on ? (k.deleteAt ? `Enabled ${k.name} and cancelled its deletion` : `Enabled ${k.name}`) : `Disabled ${k.name}`,
        k.name,
      );
    },
    scheduleDelete(k: Key) {
      patch(k.name, (x) => ({ ...x, enabled: false, deleteAt: NOW + cfg.wait * DAY }));
      admin(`Scheduled ${k.name} for deletion in ${days(cfg.wait)}`, k.name);
    },
    cancelDelete(k: Key) {
      patch(k.name, (x) => ({ ...x, deleteAt: null }));
      admin(`Cancelled deletion of ${k.name}. It stays disabled until you enable it.`, k.name);
    },
    setEvery(k: Key, n: number | null) {
      patch(k.name, (x) => ({ ...x, every: n }));
      admin(`Changed rotation of ${k.name} to ${every(n).toLowerCase()}`, k.name);
    },
    createKey(name: string, spec: Spec, rot: number | null) {
      setKeys((ks) => [
        {
          id: `key_${(0x4e00 + ks.length * 37).toString(16)}`,
          name,
          spec,
          versions: [{ n: 1, created: NOW }],
          every: rot,
          enabled: true,
          deleteAt: null,
        },
        ...ks,
      ]);
      admin(`Created ${name}`, name);
    },
    setPerm(c: string, key: string, op: Op, on: boolean) {
      setClients((rs) =>
        rs.map((r) =>
          r.name !== c
            ? r
            : {
                ...r,
                perms: {
                  ...r.perms,
                  [key]: on
                    ? [...(r.perms[key] ?? []).filter((o) => o !== op), op]
                    : (r.perms[key] ?? []).filter((o) => o !== op),
                },
              },
        ),
      );
      admin(`${on ? "Allowed" : "Blocked"} ${op} on ${key} for ${c}`, key, c);
    },
    addClient(name: string, kind: Kind) {
      setClients((rs) => [...rs, { name, kind, about: "Added just now", icon: KIND_ICON[kind], perms: {} }]);
      admin(`Added client ${name}. It can use no keys yet.`, "", name);
    },
    removeClient(name: string) {
      setClients((rs) => rs.filter((r) => r.name !== name));
      admin(`Removed client ${name}`, "", name);
    },
  };
}

function Sel({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
}) {
  return (
    <Dropdown aria-label={label} value={value} onChange={(x) => onChange(x)}>
      {options.map(([val, text]) => (
        <Option key={val} value={val}>
          {text}
        </Option>
      ))}
    </Dropdown>
  );
}

function NotFound({ what, list, href, name }: { what: string; list: string; href: string; name: string }) {
  return (
    <section className="kms-page">
      <Crumbs trail={[[list, href], [name]]} />
      <Head title={`No ${what} named ${name}`} sub={`It may have been removed, or the address is mistyped.`}>
        <Button asChild>
          <a href={href}>Back to {list.toLowerCase()}</a>
        </Button>
      </Head>
      <Empty icon="lock">Nothing here. Pick one from the {list.toLowerCase()} list.</Empty>
    </section>
  );
}

/** Every key Locksmith holds: a summary, filters, and a page of keys with their type, rotation, use and status. */
function Keys({ say, sub }: PageProps) {
  const kms = useKms(say);
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const [spec, setSpec] = useState<Spec>(DEFAULT_SPEC);
  const f = useListFilter();
  const all = [...kms.keys].sort((x, y) => x.name.localeCompare(y.name)).map(viewOf);
  const shown = filterKeys(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "key");
  if (sub) return <KeyDetail name={decodeURIComponent(sub)} say={say} />;
  const create = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = cleanName(String(fd.get("name")));
    if (!name) return setErr("Give the key a name using letters, numbers or dashes.");
    if (kms.keyBy(name)) return setErr(`A key named ${name} already exists.`);
    kms.createKey(name, spec, kms.cfg.rotation || null);
    setAdding(false);
    setErr("");
    location.hash = keyHref(name);
  };
  const rows: DataTableRow[] = view.rows.map((x) => {
    const k = x.k;
    const used = kms.keyUsed(k);
    const late = rotationOf(x, NOW) === "overdue";
    return {
      id: k.id,
      bad: late,
      name: (
        <a className="mono kms-name" href={keyHref(k.name)}>
          {k.name}
        </a>
      ),
      type: <KeyType spec={k.spec} />,
      rotation: (
        <div className="kms-acts">
          <RotationCell version={k.versions[0]!.n} every={k.every} k={x} now={NOW} />
          {late && (
            <Button variant="outline" size="sm" type="button" onClick={() => kms.rotate(k)}>
              <Icon name="rotate" />
              Rotate now
            </Button>
          )}
        </div>
      ),
      use: (
        <Spark
          values={dailyOps(kms.rows, NOW, 14, k.name).map((d) => d.ok + d.refused)}
          label={`Operations on ${k.name} per day, last 14 days`}
        />
      ),
      used: <span className={used === null ? "text-muted-foreground" : undefined}>{ago(used)}</span>,
      status: <StatusPill status={x.status} deleteAt={k.deleteAt} />,
    };
  });
  return (
    <section className="kms-page">
      <Head title="Keys" sub="The encryption and signing keys Locksmith holds for your apps.">
        <Button type="button" disabled={adding} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Create key
        </Button>
      </Head>
      <p className="kms-note">
        <Icon name="lock" />
        <span>
          <b>Key material never leaves Locksmith and cannot be exported.</b> Apps send data in and get the result back.
        </span>
      </p>
      <KmsStats
        summary={keySummary(all, NOW)}
        keysLimit={PLAN.keys}
        operations={PLAN.operations}
        operationsLimit={PLAN.operationsLimit}
        perDay={dailyOps(kms.rows, NOW, 14).map((d) => d.ok + d.refused)}
      />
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
                Key type
                <Dropdown aria-label="Key type" value={spec} onChange={(x) => setSpec(x as Spec)}>
                  {SPECS.map((x) => (
                    <Option key={x.spec} value={x.spec}>
                      {x.name} · {USAGE_LABEL[x.usage]}
                      {safetyOf(x.safety).safe ? "" : " (not quantum-safe)"}
                    </Option>
                  ))}
                </Dropdown>
              </Label>
              <Button type="submit">Create key</Button>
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
              <QuantumBadge safety={specInfo(spec).safety} />
              <span>
                {specInfo(spec).about} {safetyOf(specInfo(spec).safety).about}
              </span>
            </p>
            {err && (
              <p className="kms-warn" role="alert">
                {err}
              </p>
            )}
            <p className="hint">
              The key is made inside Locksmith. You will never see it. Next, allow a client to use it. The default
              rotation comes from Settings.
            </p>
          </form>
        </Card>
      )}
      <ListFilters state={f} filters={keyFilters(all)} label="Search keys" placeholder="Key name or type" />
      {kms.keys.length === 0 ? (
        <Empty icon="lock">No keys yet. Create one, then allow a client to use it.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="key" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Name" },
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

/** One key, in tabs: an overview (facts, use, rotation, turning off and deletion), its versions, who may use it, its log. */
function KeyDetail({ name, say }: { name: string; say: (n: string) => void }) {
  const kms = useKms(say);
  const [asking, setAsking] = useState(false);
  const [tab, setTab] = useState("overview");
  const k = kms.keyBy(name);
  const back = "#/app/keys/keys";
  if (!k) return <NotFound what="key" list="Keys" href={back} name={name} />;
  const kv = viewOf(k);
  const cur = k.versions[0]!;
  const ops = specOps(k.spec);
  const info = specInfo(k.spec);
  const late = rotationOf(kv, NOW) === "overdue";
  const users = kms.clients.filter((c) => c.perms[k.name]?.length).length;
  const mine = kms.rows.filter((r) => r.keyId === k.name);
  const grid: GridRow[] = kms.clients.map((c) => ({
    id: c.name,
    label: (
      <>
        <a className="mono" href={clientHref(c.name)}>
          {c.name}
        </a>{" "}
        <Badge variant="secondary">{c.kind}</Badge>
      </>
    ),
    search: `${c.name} ${c.kind}`,
    supports: ops,
    granted: c.perms[k.name] ?? [],
    aria: (o) => `${c.name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
  }));
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Keys", back], [k.name]]} />
        <Head
          title={k.name}
          sub={`${USAGE_LABEL[info.usage]} key, ${info.name}. It is held inside Locksmith and never shown.`}
        >
          <Button type="button" disabled={!k.enabled || !!k.deleteAt} onClick={() => kms.rotate(k)}>
            <Icon name="rotate" />
            Rotate now
          </Button>
        </Head>
        {k.deleteAt && (
          <Alert role="status">
            <AlertDescription>
              This key is gone {inTime(k.deleteAt)}. Data it protects cannot be read after that.{" "}
              <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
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
            Versions <span className="n">{k.versions.length}</span>
          </TabsTrigger>
          <TabsTrigger value="access">
            Access <span className="n">{users}</span>
          </TabsTrigger>
          <TabsTrigger value="activity">
            Activity <span className="n">{mine.length}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview">
          <div className="kms-cols">
            <div>
              <Card variant="panel" className="panel block">
                <h2>Details</h2>
                <Facts
                  items={[
                    { label: "Status", value: <StatusPill status={kv.status} deleteAt={k.deleteAt} /> },
                    {
                      label: "Type",
                      value: (
                        <>
                          {info.name} <QuantumBadge safety={info.safety} />
                        </>
                      ),
                    },
                    { label: "Key id", value: <span className="mono">{k.id}</span> },
                    { label: "Current version", value: <span className="mono">v{cur.n}</span> },
                    { label: "Last used", value: ago(kms.keyUsed(k)) },
                    { label: "Clients", value: users ? plural(users, "client") : "None yet" },
                  ]}
                />
              </Card>
              <Card variant="panel" className="panel block">
                <UsageChart rows={kms.rows} now={NOW} keyId={k.name} />
              </Card>
            </div>
            <div>
              <Card variant="panel" className="panel block">
                <h2>Rotation</h2>
                <Facts
                  items={[
                    { label: "Last rotated", value: ago(cur.created) },
                    {
                      label: "Next rotation",
                      value:
                        kv.due === null ? (
                          "Manual only"
                        ) : late ? (
                          <span className="kms-warn">Overdue by {days(Math.floor((NOW - kv.due) / DAY))}</span>
                        ) : (
                          inTime(kv.due)
                        ),
                    },
                  ]}
                />
                <SettingRow
                  title="Schedule"
                  about="Rotating adds a new version. Older versions still open data they protected."
                >
                  <Sel
                    label="Rotation schedule"
                    value={String(k.every ?? 0)}
                    onChange={(x) => kms.setEvery(k, Number(x) || null)}
                    options={ROTATIONS.map(([n, t]) => [String(n), t])}
                  />
                </SettingRow>
              </Card>
              <HazardPanel title="Turn off or delete">
                <SettingRow
                  title="Enabled"
                  about={
                    k.deleteAt
                      ? "Turning it on also cancels the scheduled deletion."
                      : "When off, every request for this key is denied. Nothing is lost."
                  }
                >
                  <Switch
                    label={`Enable ${k.name}`}
                    checked={k.enabled && !k.deleteAt}
                    onChange={(on) => kms.setEnabled(k, on)}
                  />
                </SettingRow>
                <SettingRow
                  title="Deletion"
                  about={
                    k.deleteAt
                      ? `Scheduled ${inTime(k.deleteAt)}. You can still cancel.`
                      : `Waits ${days(kms.cfg.wait)} (set in Settings). The key is disabled meanwhile and you can cancel.`
                  }
                >
                  {k.deleteAt ? (
                    <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
                      Cancel deletion
                    </Button>
                  ) : asking ? (
                    <span className="kms-acts">
                      <Button
                        variant="destructive"
                        size="sm"
                        type="button"
                        onClick={() => {
                          kms.scheduleDelete(k);
                          setAsking(false);
                        }}
                      >
                        Schedule deletion
                      </Button>
                      <Button variant="ghost" size="sm" type="button" onClick={() => setAsking(false)}>
                        Keep it
                      </Button>
                    </span>
                  ) : (
                    <Button
                      variant="outline"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      onClick={() => setAsking(true)}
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
              {info.usage === "encrypt_decrypt" ? "decrypt" : "check"} what they already protected.
            </p>
            <Timeline>
              {k.versions.map((x, i) => (
                <TimelineItem
                  key={x.n}
                  title={<span className="mono">v{x.n}</span>}
                  when={`created ${ago(x.created)}`}
                  {...(i === 0 ? { tone: "live" as const } : {})}
                >
                  {i === 0 ? "Current: new data uses this version." : OLD_VERSION[info.usage]}
                </TimelineItem>
              ))}
            </Timeline>
          </Card>
        </TabsContent>

        <TabsContent value="access">
          <Card variant="panel" className="panel block">
            <h2>Clients that may use it</h2>
            <p className="text-muted-foreground">
              Tick what each client may do. This is the same setting as on the Clients page.
            </p>
            {kms.clients.length === 0 ? (
              <Empty icon="s_terminal">
                No clients yet. <a href="#/app/keys/clients">Add a client</a> first.
              </Empty>
            ) : (
              <AccessGrid
                rows={grid}
                cols={ops}
                head="Client"
                caption={`Clients and what each may do with ${k.name}`}
                noun="client"
                onToggle={(r, o, on) => kms.setPerm(r.id, k.name, o as Op, on)}
              />
            )}
          </Card>
        </TabsContent>

        <TabsContent value="activity">
          <LogView
            rows={kms.rows}
            now={NOW}
            links={kms.links}
            keyId={k.name}
            empty={<Empty icon="doc">No activity on this key yet.</Empty>}
          />
        </TabsContent>
      </Tabs>
    </section>
  );
}

/** One client: what it may do with each key, what it was refused and how to fix that, and removing it. */
function ClientDetail({ name, say }: { name: string; say: (n: string) => void }) {
  const kms = useKms(say);
  const [removing, setRemoving] = useState(false);
  const c = kms.clientBy(name);
  const back = "#/app/keys/clients";
  if (!c) return <NotFound what="client" list="Clients" href={back} name={name} />;
  const count = keysOf(c);
  const denied = kms.log.filter((x) => x.kind === "op" && x.client === c.name && x.why).slice(0, 8);
  const uses = kms.log.filter((x) => x.kind === "op" && x.client === c.name && !x.why && x.at > NOW - 14 * DAY).length;
  const live = kms.keys.filter((k) => !k.deleteAt);
  const grid: GridRow[] = live.map((k) => ({
    id: k.name,
    label: (
      <>
        {kms.keyLink(k.name)}
        {!k.enabled && <span className="text-muted-foreground"> (disabled)</span>}
      </>
    ),
    search: `${k.name} ${specInfo(k.spec).name}`,
    supports: specOps(k.spec),
    granted: c.perms[k.name] ?? [],
    naTitle: `${k.name} is for ${USAGE_LABEL[specInfo(k.spec).usage].toLowerCase()}`,
    aria: (o) => `${c.name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
  }));
  /** What would let this refused request through now, as a button, or a word when it already would pass. */
  const fix = (x: Entry) => {
    const k = kms.keyBy(x.key);
    if (!k || !x.op) return <span className="text-muted-foreground">Key no longer exists</span>;
    if (x.why === DISABLED)
      return k.deleteAt ? (
        <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
          Cancel deletion of {k.name}
        </Button>
      ) : !k.enabled ? (
        <Button variant="outline" size="sm" type="button" onClick={() => kms.setEnabled(k, true)}>
          Enable {k.name}
        </Button>
      ) : (
        <span className="text-muted-foreground">Fixed: key is enabled</span>
      );
    if (!specOps(k.spec).includes(x.op))
      return (
        <span className="text-muted-foreground">
          {k.name} cannot {opLabel(x.op).toLowerCase()}
        </span>
      );
    return c.perms[k.name]?.includes(x.op) ? (
      <span className="text-muted-foreground">Fixed: allowed</span>
    ) : (
      <Button variant="outline" size="sm" type="button" onClick={() => kms.setPerm(c.name, k.name, x.op!, true)}>
        Allow {opLabel(x.op).toLowerCase()} on {k.name}
      </Button>
    );
  };
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Clients", back], [c.name]]} />
        <Head title={c.name} sub={c.about} />
      </div>
      <Card variant="panel" className="panel block">
        <h2>About</h2>
        <Facts
          items={[
            { label: "Kind", value: <Badge variant="secondary">{c.kind}</Badge> },
            { label: "Keys it may use", value: count ? plural(count, "key") : "None" },
            { label: "Last used", value: ago(kms.clientUsed(c)) },
            { label: "Operations, 14 days", value: uses.toLocaleString() },
          ]}
        />
      </Card>
      <Card variant="panel" className="panel block">
        <h2>What it may do</h2>
        <p className="text-muted-foreground">Tick an operation to allow it. This is the same setting as on each key.</p>
        <AccessGrid
          rows={grid}
          cols={orderOps(live.flatMap((k) => specOps(k.spec)))}
          head="Key"
          caption={`Operations ${c.name} may do, per key`}
          noun="key"
          onToggle={(r, o, on) => kms.setPerm(c.name, r.id, o as Op, on)}
        />
      </Card>
      <div>
        <h2 className="kms-h2">Refused requests</h2>
        {denied.length === 0 ? (
          <Empty icon="shield">No requests from {c.name} have been refused.</Empty>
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
                {denied.map((x, i) => (
                  <TableRow key={`${x.at}-${i}`}>
                    <TableCell className="text-muted-foreground">{ago(x.at)}</TableCell>
                    <TableCell>
                      {opLabel(x.op!)} {kms.keyLink(x.key)}
                    </TableCell>
                    <TableCell>{x.why}</TableCell>
                    <TableCell>{fix(x)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </div>
      <HazardPanel title="Remove">
        <SettingRow
          title="Remove client"
          about={
            removing
              ? `${c.name} stops working on ${plural(count, "key")} right away. Its requests will be denied.`
              : "Its permissions are deleted. Past activity stays in the log."
          }
        >
          {removing ? (
            <span className="kms-acts">
              <Button
                variant="destructive"
                size="sm"
                type="button"
                onClick={() => {
                  kms.removeClient(c.name);
                  location.hash = back;
                }}
              >
                Remove {c.name}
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
              Remove client
            </Button>
          )}
        </SettingRow>
      </HazardPanel>
    </section>
  );
}

/** Who may do what: every client with its kind, how many keys it may use and when it last did. */
function Clients({ say, sub }: PageProps) {
  const kms = useKms(say);
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const f = useListFilter();
  const all = kms.clients.map((c) => ({ name: c.name, kind: c.kind, keys: keysOf(c), about: c.about, c }));
  const shown = filterClients(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "client");
  if (sub) return <ClientDetail name={decodeURIComponent(sub)} say={say} />;
  const add = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = cleanName(String(fd.get("name")));
    if (!name) return setErr("Give the client a name using letters, numbers or dashes.");
    if (kms.clientBy(name)) return setErr(`A client named ${name} already exists.`);
    kms.addClient(name, String(fd.get("kind")) as Kind);
    setAdding(false);
    setErr("");
    location.hash = clientHref(name);
  };
  const rows: DataTableRow[] = view.rows.map(({ c, keys }) => {
    const used = kms.clientUsed(c);
    return {
      id: c.name,
      name: (
        <div className="kms-client-cell">
          <span className="pic">
            <Icon name={c.icon} />
          </span>
          <div>
            <a className="mono kms-name" href={clientHref(c.name)}>
              {c.name}
            </a>
            <p>{c.about}</p>
          </div>
        </div>
      ),
      kind: <Badge variant="secondary">{c.kind}</Badge>,
      keys: keys ? plural(keys, "key") : <span className="text-muted-foreground">No keys</span>,
      used: <span className={used === null ? "text-muted-foreground" : undefined}>{ago(used)}</span>,
      edit: (
        <Button asChild variant="outline" size="sm">
          <a href={clientHref(c.name)}>Edit access</a>
        </Button>
      ),
    };
  });
  return (
    <section className="kms-page">
      <Head title="Clients" sub="The apps, jobs and agents that may use keys, and what each one may do with them.">
        <Button type="button" disabled={adding} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add client
        </Button>
      </Head>
      {adding && (
        <Card variant="panel" className="panel form mb-4">
          <form className="contents" onSubmit={add} aria-label="Add client">
            <h2>Add a client</h2>
            <div className="add grid grid-cols-[minmax(0,1fr)_auto_auto] items-end gap-4 share">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Name
                <Input
                  name="name"
                  required
                  autoFocus
                  placeholder="reports-worker"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                Kind
                <Dropdown name="kind">
                  <Option>Service</Option>
                  <Option>CI job</Option>
                  <Option>AI agent</Option>
                </Dropdown>
              </Label>
              <Button type="submit">Add client</Button>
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
            {err && (
              <p className="kms-warn" role="alert">
                {err}
              </p>
            )}
            <p className="hint">A new client can use no keys. Tick the operations it needs on its page.</p>
          </form>
        </Card>
      )}
      <ListFilters state={f} filters={clientFilters(all)} label="Search clients" placeholder="Client name" />
      {kms.clients.length === 0 ? (
        <Empty icon="s_terminal">No clients yet. Add one, then choose which keys it may use.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="client" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Client" },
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

/** A log of key operations and console changes, filtered and a page at a time. */
function Activity({ say }: PageProps) {
  const kms = useKms(say);
  return (
    <section className="kms-page">
      <Head
        title="Activity"
        sub="Every encrypt, decrypt, sign and verify request, and every change made in this console."
      />
      <LogView rows={kms.rows} now={NOW} links={kms.links} empty={<Empty icon="doc">No key activity yet.</Empty>} />
    </section>
  );
}

const LABELS: Record<keyof Cfg, string> = {
  rotation: "default rotation",
  wait: "deletion wait",
  root: "root key",
  aws: "AWS connection",
};

/** KMS rules, in sections: what the plan allows, how new keys rotate and are deleted, and where the root key lives. */
function Settings({ say }: PageProps) {
  const kms = useKms(say);
  const saved = kms.cfg;
  const [draft, setDraft] = useState<Cfg | null>(null);
  const s = draft ?? saved;
  const changed = (Object.keys(LABELS) as (keyof Cfg)[]).filter((x) => s[x] !== saved[x]);
  const awsConns = connections.filter((c) => c.provider === "AWS");
  const set = (k: keyof Cfg, val: string | number) => setDraft({ ...s, [k]: val });
  const pick = (k: "root" | "aws", label: string, options: string[]) => (
    <Sel
      label={label}
      value={s[k]}
      onChange={(x) => set(k, x)}
      options={options.map((o): [string, string] => [o, o])}
    />
  );
  return (
    <form
      className="settings kms-page kms-stack"
      onSubmit={(ev) => {
        ev.preventDefault();
        kms.setCfg(s);
        kms.admin(`Changed KMS settings: ${changed.map((x) => LABELS[x]).join(", ")}`);
        setDraft(null);
      }}
    >
      <Head title="Settings" sub="Rules that apply to every key in this workspace, and what your plan allows." />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-plan">
        <h2 id="kms-plan">Plan usage</h2>
        <div className="grid gap-4 sm:grid-cols-2">
          <Meter label="Keys" value={kms.keys.length} max={PLAN.keys} />
          <Meter label="Operations this month" value={PLAN.operations} max={PLAN.operationsLimit} />
        </div>
        <p className="text-muted-foreground mt-3">
          Every key type is available on every plan, the post-quantum ones included. Only successful operations count,
          and the count resets on {localDateTime(monthlyReset(NOW))}, your time.
        </p>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-keys">
        <h2 id="kms-keys">New keys</h2>
        <SettingRow
          title="Default rotation"
          about="The rotation a new key starts with. Rotating adds a new version; older versions still open data they protected."
        >
          <Sel
            label="Default rotation"
            value={String(s.rotation)}
            onChange={(x) => set("rotation", Number(x))}
            options={ROTATIONS.map(([n, t]) => [String(n), t])}
          />
        </SettingRow>
        <SettingRow
          title="Wait before a deletion takes effect"
          about="A deleted key is disabled for this long and can be brought back. After that, data it protects cannot be read."
        >
          <Sel
            label="Wait before deletion"
            value={String(s.wait)}
            onChange={(x) => set("wait", Number(x))}
            options={[7, 14, 30].map((n): [string, string] => [String(n), days(n)])}
          />
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-root">
        <h2 id="kms-root">Root key</h2>
        <SettingRow
          title="Where the root key lives"
          about="The root key protects all other keys. It is set when the workspace is created, so changing it re-wraps every key."
        >
          {pick("root", "Where the root key lives", ["Locksmith-managed", "Your own AWS KMS"])}
        </SettingRow>
        {s.root === "Your own AWS KMS" && (
          <SettingRow
            title="AWS connection"
            about="Locksmith asks your AWS account to unwrap keys. If you turn that off in AWS, every key stops working at once."
          >
            {awsConns.length ? (
              pick(
                "aws",
                "AWS connection",
                awsConns.map((c) => c.name),
              )
            ) : (
              <span className="set-fixed">No AWS connection yet. Add one in Integrations.</span>
            )}
          </SettingRow>
        )}
      </Card>
      {changed.length > 0 && (
        <div className="savebar" role="status">
          <span>You have unsaved changes.</span>
          <Button variant="ghost" type="button" onClick={() => setDraft(null)}>
            Discard
          </Button>
          <Button type="submit">Save changes</Button>
        </div>
      )}
    </form>
  );
}

// Connected to the control plane, each page reads and changes real keys (./kms-live.tsx); otherwise the sample above.
export const pages: Pages = {
  "keys/keys": (props) => (isLive() ? <LiveKeys {...props} /> : <Keys {...props} />),
  "keys/clients": (props) => (isLive() ? <LiveClients {...props} /> : <Clients {...props} />),
  "keys/activity": (props) => (isLive() ? <LiveActivity {...props} /> : <Activity {...props} />),
  "keys/settings": (props) => (isLive() ? <LiveSettings {...props} /> : <Settings {...props} />),
};
