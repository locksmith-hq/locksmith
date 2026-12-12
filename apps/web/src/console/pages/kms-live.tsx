// KMS on real data: keys, agents' access to them, the KMS activity log and the plan's KMS usage, from the control
// plane (see ../live.ts). The sample pages in ./kms.tsx keep running on example data; these replace them when the
// console is connected. Clients here are the workspace's agents: the KMS gives keys to agents only.
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Badge } from "@locksmith-hq/ui/badge";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Label } from "@locksmith-hq/ui/label";
import { Card } from "@locksmith-hq/ui/card";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Input } from "@locksmith-hq/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { KmsGrant, KmsKey, KmsKeyVersion } from "@locksmith/control-plane-client";
import { Dropdown, Option } from "../../Dropdown";
import { Crumbs, Empty, Head, Icon, Switch, ago, inTime, plural, type PageProps } from "../kit";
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
export const ROTATIONS: [number, string][] = [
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

/** A key type's standing against a quantum computer, as a badge; the reason is its title. */
export function QuantumBadge({ safety }: { safety: string }) {
  const s = safetyOf(safety);
  return (
    <Badge variant={s.safe ? "secondary" : "outline"} title={s.about}>
      {s.label}
    </Badge>
  );
}

/** `enabled`, `disabled` or `pending_deletion`, in words and with the sample pages' colours. */
const stateOf = (k: KmsKey) =>
  k.state === "pending_deletion"
    ? { s: "del", t: `Scheduled for deletion ${k.deletion_at ? inTime(secs(k.deletion_at)) : ""}`.trim() }
    : k.state === "enabled"
      ? { s: "on", t: "Enabled" }
      : { s: "off", t: "Disabled" };
const KeyState = ({ k }: { k: KmsKey }) => {
  const s = stateOf(k);
  return (
    <span className="kms-st" data-s={s.s}>
      {s.t}
    </span>
  );
};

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
  <section>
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
        operations its plan allows this month. Agents&apos; operations are refused until the month ends (UTC).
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

/** The newest uses of each key; a viewer who may not read the ledger sees "never" nowhere, only a dash. */
function useLastUsed() {
  const [used, setUsed] = useState<Map<string, number> | null>(null);
  useEffect(() => {
    send((r) => r.kmsEvents(null, ["kms.used"])).then(
      (p) => setUsed(lastUsedByKey(kmsLogFrom(p?.events ?? [], { key: () => "", ref: refName }))),
      () => setUsed(null),
    );
  }, []);
  return (keyId: string) => (used === null ? "—" : ago(used.get(keyId) ?? null));
}

/** Every key the viewer can read, in the project in scope or in every project. */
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
  const [q, setQ] = useState("");
  const usage = useUsage();
  const lastUsed = useLastUsed();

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
  const sub_ = "Encryption, signing and MAC keys held inside Locksmith. Agents use them without ever seeing one.";
  if (denied)
    return (
      <Refused title="Keys" sub={sub_}>
        <b>You cannot see this project&apos;s keys.</b> Ask a project admin for access.
      </Refused>
    );

  const projectNames = scope ? [scope] : projects.map((p) => p.id);
  const picked = specInfo(spec);
  const rows = keys.filter((k) => k.name.toLowerCase().includes(q.trim().toLowerCase()));
  const create = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const f = new FormData(ev.currentTarget);
    const name = String(f.get("name") ?? "").trim();
    const project = String(f.get("project") ?? projectNames[0] ?? "");
    const rotation = Number(f.get("rotation")) || null;
    if (!NAME.test(name))
      return setErr("Use 1 to 100 letters, numbers, dots, dashes or underscores, starting with a letter or number.");
    if (!project) return setErr("Create a project first: every key belongs to one.");
    setBusy(true);
    setErr("");
    send((r) => r.createKmsKey(project, { name, spec, ...(rotation ? { rotation_days: rotation } : {}) })).then(
      (k) => {
        setBusy(false);
        if (!k) return;
        setKeys((all) => [...all, k].sort((a, b) => a.name.localeCompare(b.name)));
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
  return (
    <section>
      <Head title="Keys" sub={sub_}>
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
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
          <span className="sr-only">Find a key by name</span>
          <Icon name="search" />
          <Input type="search" placeholder="Find a key" value={q} onChange={(x) => setQ(x.target.value)} />
        </label>
      </div>
      {!loaded ? null : keys.length === 0 ? (
        <Empty icon="lock">No keys yet. Create one, then give an agent access to it.</Empty>
      ) : rows.length === 0 ? (
        <Empty icon="search">
          No key matches.{" "}
          <Button variant="ghost" size="sm" type="button" onClick={() => setQ("")}>
            Clear search
          </Button>
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table aria-label="Keys">
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Project</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Rotation</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((k) => (
                <TableRow key={k.id}>
                  <TableCell>
                    <a className="mono" href={keyHref(k.id)}>
                      {k.name}
                    </a>
                  </TableCell>
                  <TableCell>{k.project}</TableCell>
                  <TableCell>
                    <div className="grid gap-1">
                      <span>
                        {specInfo(k.spec).name} <QuantumBadge safety={k.quantum_safety} />
                      </span>
                      <span className="text-xs text-muted-foreground">{USAGE_LABEL[k.usage as Usage] ?? k.usage}</span>
                    </div>
                  </TableCell>
                  <TableCell className="mono">v{k.primary_version}</TableCell>
                  <TableCell>
                    {every(k.rotation_days)}
                    {k.next_rotation_at && k.state === "enabled" && (
                      <span className="block text-xs text-muted-foreground">
                        Next {inTime(secs(k.next_rotation_at))}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{lastUsed(k.id)}</TableCell>
                  <TableCell>
                    <KeyState k={k} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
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

/** One key: facts, rotation, versions, deletion and which agents may use it. */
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
  const lastUsed = useLastUsed();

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
  const sorted = [...versions].sort((a, b) => b.version - a.version);
  const rotations = ROTATIONS.some(([n]) => n === (k.rotation_days ?? 0))
    ? ROTATIONS
    : [...ROTATIONS, [k.rotation_days!, every(k.rotation_days)] as [number, string]];
  const agents = [...new Set([...agentNames(), ...grants.map((g) => g.agent)])].sort();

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
        setGrants((all) => [...all.filter((x) => x.agent !== agent), ...(made ? [made] : [])]);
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

  return (
    <section className="kms-stack">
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
              <Button
                variant="outline"
                size="sm"
                type="button"
                disabled={!!busy}
                onClick={() =>
                  change(
                    "cancel",
                    (r) => r.cancelKmsKeyDeletion(k.id),
                    (x) => `Cancelled deletion of ${x.name}. It stays disabled until you enable it.`,
                  )
                }
              >
                Cancel deletion
              </Button>
            </AlertDescription>
          </Alert>
        )}
      </div>

      <Card variant="panel" className="panel block">
        <h2>Details</h2>
        <dl className="kms-facts">
          <div>
            <dt>Status</dt>
            <dd>
              <KeyState k={k} />
            </dd>
          </div>
          <div>
            <dt>Type</dt>
            <dd>
              {info.name} <QuantumBadge safety={k.quantum_safety} />
            </dd>
          </div>
          <div>
            <dt>Key id</dt>
            <dd className="mono">{k.id}</dd>
          </div>
          <div>
            <dt>Current version</dt>
            <dd className="mono">v{k.primary_version}</dd>
          </div>
          <div>
            <dt>Last rotated</dt>
            <dd>{primary ? ago(secs(primary.created_at)) : "—"}</dd>
          </div>
          <div>
            <dt>Last used</dt>
            <dd>{lastUsed(k.id)}</dd>
          </div>
          <div>
            <dt>Next rotation</dt>
            <dd>{k.next_rotation_at ? inTime(secs(k.next_rotation_at)) : "Manual only"}</dd>
          </div>
        </dl>
        {k.description && <p className="text-muted-foreground">{k.description}</p>}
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
          title="Rotation"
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
        <SettingRow
          title="Deletion"
          about={
            pending
              ? `Scheduled ${k.deletion_at ? inTime(secs(k.deletion_at)) : ""}. You can still cancel.`
              : "The key is disabled while it waits, and you can cancel until then."
          }
        >
          {pending ? (
            <Button
              variant="outline"
              size="sm"
              type="button"
              disabled={!!busy}
              onClick={() =>
                change(
                  "cancel",
                  (r) => r.cancelKmsKeyDeletion(k.id),
                  (x) => `Cancelled deletion of ${x.name}. It stays disabled until you enable it.`,
                )
              }
            >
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
              variant="ghost"
              size="sm"
              className="text-(--destructive-text)"
              type="button"
              onClick={() => setAsking("delete")}
            >
              Schedule deletion
            </Button>
          )}
        </SettingRow>
      </Card>

      <Card variant="panel" className="panel block">
        <h2>Versions</h2>
        <p className="text-muted-foreground">
          New data always uses the current version. Older versions are kept only to{" "}
          {usage === "encrypt_decrypt" ? "decrypt" : "check"} what they already protected, until you retire them.
        </p>
        <ul className="m-0 mb-2.5 p-0 list-none">
          {sorted.map((x) => (
            <li
              key={x.version}
              className="flex min-h-[34px] flex-wrap items-center gap-2.5 border-t border-border first:border-t-0"
            >
              <span className="mono">v{x.version}</span>
              <span className="text-muted-foreground">created {ago(secs(x.created_at))}</span>
              {x.version === k.primary_version ? (
                <span className="kms-cur">Current</span>
              ) : x.retired ? (
                <span className="text-muted-foreground kms-old">Retired</span>
              ) : asking === x.version ? (
                <span className="kms-old flex flex-wrap items-center gap-2">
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
                <span className="kms-old flex items-center gap-2 text-muted-foreground">
                  {OLD_VERSION[usage]}
                  {!pending && (
                    <Button variant="ghost" size="sm" type="button" onClick={() => setAsking(x.version)}>
                      Retire{x.version > k.min_version ? " this and older" : ""}
                    </Button>
                  )}
                </span>
              )}
            </li>
          ))}
        </ul>
      </Card>

      <Card variant="panel" className="panel kms-detail block">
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
          <Table className="matrix">
            <caption className="sr-only">Agents and what each may do with {k.name}</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                {ops.map((o) => (
                  <TableHead key={o} className="c">
                    {opLabel(o)}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {agents.map((agent) => {
                const g = grants.find((x) => x.agent === agent);
                return (
                  <TableRow key={agent}>
                    <TableHead scope="row">
                      <a className="mono" href={clientHref(agent)}>
                        {agent}
                      </a>
                      {g?.expires_at && (
                        <span className="text-muted-foreground"> until {inTime(secs(g.expires_at))}</span>
                      )}
                    </TableHead>
                    {ops.map((o) => (
                      <TableCell key={o} className="c">
                        <Checkbox
                          aria-label={`${agent} may ${opLabel(o).toLowerCase()} with ${k.name}`}
                          checked={!!g?.operations.includes(o)}
                          disabled={busy === `grant:${agent}`}
                          onCheckedChange={(on) => toggle(agent, o, on === true)}
                        />
                      </TableCell>
                    ))}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </Card>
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

/** The workspace's agents and how many keys each may use. Names open the agent. */
export function LiveClients({ say, sub }: PageProps) {
  const access = useAccess();
  if (sub) return <LiveClientDetail name={decodeURIComponent(sub)} say={say} access={access} />;
  if (access.denied)
    return (
      <Refused title="Clients" sub={CLIENTS_SUB}>
        <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
      </Refused>
    );
  const agents = [...new Set([...agentNames(), ...access.grants.map((g) => g.agent)])].sort();
  const count = (a: string) => access.grants.filter((g) => g.agent === a && g.operations.length).length;
  return (
    <section>
      <Head title="Clients" sub={CLIENTS_SUB}>
        <Button asChild variant="outline">
          <a href="#/access/agents">
            <Icon name="plus" />
            Add an agent
          </a>
        </Button>
      </Head>
      <Failed message={access.failed} />
      {!access.loaded ? null : agents.length === 0 ? (
        <Empty icon="s_terminal">No agents yet. Add one in Agents, then choose which keys it may use.</Empty>
      ) : (
        <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {agents.map((a) => (
            <li
              key={a}
              className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border kms-client"
            >
              <div className="row-head">
                <span className="pic">
                  <Icon name="s_spark" />
                </span>
                <div>
                  <a className="mono kms-name" href={clientHref(a)}>
                    {a}
                  </a>{" "}
                  <Badge variant="secondary">Agent</Badge>
                </div>
                <span className="meta">
                  <span>{count(a) ? plural(count(a), "key") : "No keys"}</span>
                </span>
                <Button asChild variant="outline" size="sm">
                  <a href={clientHref(a)}>Edit access</a>
                </Button>
              </div>
            </li>
          ))}
        </ul>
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
        setGrants((all) => [...all.filter((x) => !(x.agent === name && x.key_id === key.id)), ...(made ? [made] : [])]);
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
        setGrants((all) => all.filter((x) => x.agent !== name));
        say(`Removed ${name}'s access to every key`);
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const keyName = (id: string) => keys.find((k) => k.id === id);
  return (
    <section className="kms-stack">
      <div>
        <Crumbs trail={[["Clients", CLIENTS], [name]]} />
        <Head title={name} sub="An agent of this workspace. It uses keys through the gateway and never holds one." />
      </div>
      <Card variant="panel" className="panel kms-detail block">
        <h2>What it may do</h2>
        <p className="text-muted-foreground">Tick an operation to allow it. This is the same setting as on each key.</p>
        {live.length === 0 ? (
          <Empty icon="lock">
            No keys yet. <a href={KEYS}>Create a key</a> first.
          </Empty>
        ) : (
          <Table className="matrix">
            <caption className="sr-only">Operations {name} may do, per key</caption>
            <TableHeader>
              <TableRow>
                <TableHead>Key</TableHead>
                {cols.map((o) => (
                  <TableHead key={o} className="c">
                    {opLabel(o)}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {live.map((k) => {
                const g = mine.find((x) => x.key_id === k.id);
                return (
                  <TableRow key={k.id}>
                    <TableHead scope="row">
                      <a className="mono" href={keyHref(k.id)}>
                        {k.name}
                      </a>
                      {k.state !== "enabled" && <span className="text-muted-foreground"> (disabled)</span>}
                    </TableHead>
                    {cols.map((o) => (
                      <TableCell key={o} className="c">
                        {k.operations.includes(o) ? (
                          <Checkbox
                            aria-label={`${name} may ${opLabel(o).toLowerCase()} with ${k.name}`}
                            checked={!!g?.operations.includes(o)}
                            disabled={busy === k.id || busy === "all"}
                            onCheckedChange={(on) =>
                              update(
                                k,
                                orderOps(
                                  on ? [...(g?.operations ?? []), o] : (g?.operations ?? []).filter((x) => x !== o),
                                  k.operations,
                                ),
                                `${on ? "Allowed" : "Stopped"} ${opLabel(o).toLowerCase()} on ${k.name} for ${name}`,
                              )
                            }
                          />
                        ) : (
                          <span
                            className="na"
                            title={`${k.name} is for ${USAGE_LABEL[k.usage as Usage]?.toLowerCase() ?? k.usage}`}
                          >
                            n/a
                          </span>
                        )}
                      </TableCell>
                    ))}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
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
                  const k = keyName(x.keyId);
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
                        <span className="outcome" data-o="denied">
                          <b>{x.result === "error" ? "Failed" : "Denied"}</b>
                        </span>
                        <span className="kms-reason">{x.why}</span>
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
        <Card variant="panel" className="panel block">
          <h2>Remove key access</h2>
          <div className="kms-acts">
            {removing ? (
              <>
                <Alert variant="destructive" style={{ margin: 0 }}>
                  <AlertDescription>
                    {name} loses access to {plural(mine.length, "key")} right away. The agent itself stays.
                  </AlertDescription>
                </Alert>
                <Button variant="destructive" size="sm" type="button" disabled={!!busy} onClick={removeAll}>
                  Remove access
                </Button>
                <Button variant="ghost" size="sm" type="button" onClick={() => setRemoving(false)}>
                  Keep it
                </Button>
              </>
            ) : (
              <>
                <Button
                  variant="ghost"
                  size="sm"
                  className="text-(--destructive-text)"
                  type="button"
                  onClick={() => setRemoving(true)}
                >
                  Remove access to every key
                </Button>
                <span className="text-muted-foreground">Past activity stays in the log.</span>
              </>
            )}
          </div>
        </Card>
      )}
    </section>
  );
}

const ACTIVITY_SUB = "Every operation agents ran on a key, and every change to keys and who may use them.";

/** The ledger's KMS events, newest first, a page at a time. */
export function LiveActivity(_: PageProps) {
  const [events, setEvents] = useState<Parameters<typeof kmsLogFrom>[0]>([]);
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [denied, setDenied] = useState(false);
  const [failed, setFailed] = useState("");
  const [res, setRes] = useState("any");
  const [q, setQ] = useState("");
  const scope = useScope().project;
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
    // Names only: a key the viewer cannot read shows by its id.
    send((r) => r.listKmsKeys(scope)).then(
      (ks) => setKeys(ks ?? []),
      () => setKeys([]),
    );
  }, [scope]);
  if (denied)
    return (
      <Refused title="Activity" sub={ACTIVITY_SUB}>
        <b>You cannot read the audit log.</b> Workspace owners and admins can.
      </Refused>
    );
  const more = () =>
    send((r) => r.kmsEvents(next)).then(
      (p) => {
        setEvents((all) => [...all, ...(p?.events ?? [])]);
        setNext(p?.next ?? null);
      },
      (e: Error) => setFailed(e.message),
    );
  const names = new Map(keys.map((k) => [k.id, k.name]));
  const needle = q.trim().toLowerCase();
  const rows = kmsLogFrom(events, { key: (id) => names.get(id) ?? "", ref: refName }).filter(
    (r) =>
      (res === "any" || (res === "ok" ? r.result === "ok" : r.result !== "ok")) &&
      `${r.key || r.keyId} ${r.who} ${r.about ?? ""}`.toLowerCase().includes(needle),
  );
  return (
    <section>
      <Head title="Activity" sub={ACTIVITY_SUB} />
      <Failed message={failed} />
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <Sel
          label="Filter by result"
          value={res}
          onChange={setRes}
          options={[
            ["any", "Any result"],
            ["ok", "OK"],
            ["denied", "Refused or failed"],
          ]}
        />
        <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full max-[860px]:flex-1 max-[860px]:basis-full">
          <span className="sr-only">Find by key or agent</span>
          <Icon name="search" />
          <Input type="search" placeholder="Find a key or agent" value={q} onChange={(x) => setQ(x.target.value)} />
        </label>
      </div>
      {!loaded ? null : rows.length === 0 ? (
        <Empty icon="doc">
          {events.length === 0 ? "No key activity yet." : "No activity matches."}
          {events.length > 0 && (
            <Button
              variant="ghost"
              size="sm"
              type="button"
              onClick={() => {
                setRes("any");
                setQ("");
              }}
            >
              Clear filters
            </Button>
          )}
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table className="kms-log" aria-label="Key activity">
            <TableHeader>
              <TableRow>
                <TableHead>Time</TableHead>
                <TableHead>Who</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Key</TableHead>
                <TableHead>Result</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="text-muted-foreground">{ago(r.at)}</TableCell>
                  <TableCell>
                    {r.by === "agent" ? (
                      <a className="mono" href={clientHref(r.who)}>
                        {r.who}
                      </a>
                    ) : (
                      r.who
                    )}
                  </TableCell>
                  <TableCell>
                    {r.action}
                    {r.about && <span className="text-muted-foreground"> for {r.about}</span>}
                  </TableCell>
                  <TableCell>
                    {r.key ? (
                      <a className="mono" href={keyHref(r.keyId)}>
                        {r.key}
                      </a>
                    ) : (
                      <span className="mono text-muted-foreground">{r.keyId || "—"}</span>
                    )}
                    {r.version !== undefined && r.by === "agent" && (
                      <span className="mono text-muted-foreground"> v{r.version}</span>
                    )}
                  </TableCell>
                  <TableCell>
                    {r.result === "ok" ? (
                      <span className="kms-st" data-s="on">
                        {r.by === "agent" ? "OK" : "Done"}
                      </span>
                    ) : (
                      <>
                        <span className="outcome" data-o="denied">
                          <b>{r.result === "error" ? "Failed" : "Denied"}</b>
                        </span>
                        <span className="kms-reason">{r.why}</span>
                      </>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {next && (
        <div className="mt-4">
          <Button variant="outline" type="button" onClick={() => void more()}>
            Show older activity
          </Button>
        </div>
      )}
    </section>
  );
}

/** How many of what the plan allows: "3 of 10", or "3 (no limit)". */
const ofLimit = (used: number, limit: number | null) =>
  limit === null ? `${used.toLocaleString()} (no limit)` : `${used.toLocaleString()} of ${limit.toLocaleString()}`;

/**
 * The KMS has no workspace-wide settings in the API: rotation and the deletion wait are chosen per key. This page
 * says so, and shows what the plan allows and what the workspace used.
 */
export function LiveSettings(_: PageProps) {
  const usage = useUsage();
  return (
    <section className="kms-stack">
      <Head title="Settings" sub="How keys are kept, and what your plan allows." />
      <UsageNote usage={usage} />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-plan">
        <h2 id="kms-plan">Plan usage</h2>
        {usage ? (
          <dl className="kms-facts">
            <div>
              <dt>Keys</dt>
              <dd>{ofLimit(usage.keys, usage.keysLimit)}</dd>
            </div>
            <div>
              <dt>Operations this month (UTC)</dt>
              <dd>{ofLimit(usage.operations, usage.operationsLimit)}</dd>
            </div>
          </dl>
        ) : (
          <p className="text-muted-foreground">
            Your plan&apos;s limits could not be read. The API still enforces them.
          </p>
        )}
        <p className="text-muted-foreground">
          Every key type is available on every plan, the post-quantum ones included. Only successful operations count.
        </p>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-rules">
        <h2 id="kms-rules">How keys are kept</h2>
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
        <SettingRow
          title="Key material"
          about="Each version is wrapped by this deployment's key-encryption key. It is never shown or exported."
        >
          <span className="set-fixed">Held by Locksmith</span>
        </SettingRow>
      </Card>
    </section>
  );
}
