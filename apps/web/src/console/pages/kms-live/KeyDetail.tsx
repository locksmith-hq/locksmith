// One key: its versions, its use and who may use it.
import { useCallback, useEffect, useRef, useState } from "react";
import { agentNames, projectNameOf, send } from "../../live";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import {
  FALLBACK_DEFAULTS,
  Failed,
  KEYS,
  Older,
  Refused,
  Sel,
  WAITS,
  days,
  deleteAtOf,
  every,
  isForbidden,
  logOf,
  rotationsWith,
  secs,
  statusOf,
  type Failure,
  type LiveGrant,
  useDefaults,
  useKmsLog,
  useUses,
} from "./parts";
import type { KmsKey, KmsKeyVersion } from "@locksmith/control-plane-client";
import { Crumbs, Empty, Head, Icon, NOW, Switch, ago, inTime, plural } from "../../kit";
import { Button } from "@locksmith-hq/ui/button";
import { OLD_VERSION, ROTATED, VERSION_WORDS, opLabel, orderOps, specInfo, type Usage } from "../kms-live-data";
import { managesProject } from "../../permissions";
import { AccessGrid, HazardPanel, LogView, StatusPill, UsageChart, type GridRow } from "../kms-parts";
import { clientHref } from "../kms-view";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Timeline, TimelineItem } from "@locksmith-hq/ui/timeline";

/** A signing or sealing key's public half: its first characters, and a button that copies all of it (base64). */
function PublicKey({ keyId, version }: { keyId: string; version: number }) {
  const [key, setKey] = useState<string | null>("");
  useEffect(() => {
    let on = true;
    send((r) => r.kmsPublicKey(keyId, version)).then(
      (k) => on && setKey(k?.public_key ?? null),
      () => on && setKey(null),
    );
    return () => {
      on = false;
    };
  }, [keyId, version]);
  if (key === null) return <span className="text-muted-foreground">Could not be read</span>;
  if (key === "") return <span aria-busy="true">…</span>;
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="mono">{key.length > 20 ? `${key.slice(0, 16)}…` : key}</span>
      <CopyButton value={key} label={`the public key of version ${version}`} />
    </span>
  );
}

/** Changes the agent's operations on a key: gives, changes or (with none left) removes its grant. */
export function setGrant(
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
export function LiveKeyDetail({ id, say }: { id: string; say: (n: string) => void }) {
  const [k, setK] = useState<KmsKey | null>(null);
  const [versions, setVersions] = useState<KmsKeyVersion[]>([]);
  const [grants, setGrants] = useState<LiveGrant[]>([]);
  const [grantsDenied, setGrantsDenied] = useState(false);
  const [missing, setMissing] = useState(false);
  const [denied, setDenied] = useState(false);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState("");
  const [asking, setAsking] = useState<"delete" | number | null>(null);
  const [wait, setWait] = useState(String(FALLBACK_DEFAULTS.deletion_days));
  const [tab, setTab] = useState("overview");
  const defaults = useDefaults();
  const waitPicked = useRef(false);
  // The deletion wait starts at the workspace's default, unless one was picked before it was read.
  useEffect(() => {
    if (defaults && !waitPicked.current) setWait(String(defaults.deletion_days));
  }, [defaults]);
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
      <Refused title="Key">
        <b>You cannot see this key.</b> Ask an admin of its project for access.
      </Refused>
    );
  if (missing)
    return (
      <section>
        <Crumbs trail={[["Keys", KEYS], [id]]} />
        <Head title="No such key">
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
  const words = VERSION_WORDS[usage];
  const ops = orderOps(k.operations);
  const pending = k.state === "pending_deletion";
  // Everyone who opens the project reads its keys; only who manages it may change one.
  const manages = managesProject(projectNameOf(k.project_id) ?? "");
  const primary = versions.find((x) => x.version === k.primary_version);
  const sorted = [...versions].sort((x, y) => y.version - x.version);
  const rotations = rotationsWith(k.rotation_days);
  const agents = [...new Set([...agentNames(), ...grants.map((g) => g.agent)])].sort();
  const users = grants.filter((g) => g.operations.length).length;
  const { rows: logRows, links } = logOf(log.events, [k]);
  const mine = logRows.filter((r) => r.keyId === k.id).length;

  // The version being retired, when the retire dialog is open; retiring it also retires every older one still readable.
  const retiring = typeof asking === "number" ? asking : null;
  const older = retiring !== null && retiring > k.min_version;

  /** Runs a change to the key; the answer is the key as it stands now. */
  const change = (what: string, call: Parameters<typeof send<KmsKey>>[0], note: (k: KmsKey) => string) => {
    setBusy(what);
    return send(call).then(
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
        <Head title={k.name}>
          {manages && (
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
          )}
        </Head>
        <Failed message={failed} />
        {pending && (
          <Alert role="status">
            <AlertDescription>
              This key is gone {k.deletion_at ? inTime(secs(k.deletion_at)) : "soon"}. Data it protects cannot be read
              after that.{" "}
              {manages && (
                <Button variant="outline" size="sm" type="button" disabled={!!busy} onClick={cancel}>
                  Cancel deletion
                </Button>
              )}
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
                      value: info.name,
                    },
                    { label: "Key id", value: <span className="mono">{k.id}</span> },
                    { label: "Current version", value: <span className="mono">v{k.primary_version}</span> },
                    ...(primary?.has_public_key
                      ? [{ label: "Public key", value: <PublicKey keyId={k.id} version={primary.version} /> }]
                      : []),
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
                  className="kms-rot"
                  items={[
                    {
                      label: "Schedule",
                      value: (
                        <Sel
                          label="Rotation schedule"
                          value={String(k.rotation_days ?? 0)}
                          disabled={!manages || pending || !!busy}
                          onChange={(x) =>
                            change(
                              "rotation",
                              (r) => r.updateKmsKey(k.id, { rotation_days: Number(x) }),
                              (y) => `Changed rotation of ${y.name} to ${every(y.rotation_days).toLowerCase()}`,
                            )
                          }
                          options={rotations.map(([n, t]) => [String(n), t])}
                        />
                      ),
                    },
                    { label: "Last rotated", value: primary ? ago(secs(primary.created_at)) : "—" },
                    {
                      label: "Next rotation",
                      value: k.next_rotation_at ? inTime(secs(k.next_rotation_at)) : "Manual only",
                    },
                  ]}
                />
                <p className="kms-sub m-0">Rotating adds a new version. {ROTATED[usage]}</p>
              </Card>
              {manages && (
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
              )}
              <ConfirmDialog
                danger
                open={asking === "delete"}
                onClose={() => setAsking(null)}
                onConfirm={() =>
                  change(
                    "delete",
                    (r) => r.scheduleKmsKeyDeletion(k.id, Number(wait)),
                    (x) => `Scheduled ${x.name} for deletion in ${days(Number(wait))}`,
                  )
                }
                title={`Schedule ${k.name} for deletion?`}
                confirmLabel="Schedule deletion"
              >
                <span className="grid gap-3">
                  <span>The key is disabled while it waits, and you can cancel until then.</span>
                  <Sel
                    label="Wait before deletion"
                    value={wait}
                    onChange={(x) => {
                      waitPicked.current = true;
                      setWait(x);
                    }}
                    options={WAITS.map((n): [string, string] => [String(n), `In ${days(n)}`])}
                  />
                </span>
              </ConfirmDialog>
            </div>
          </div>
        </TabsContent>

        <TabsContent value="versions">
          <Card variant="panel" className="panel block">
            <h2>Versions</h2>
            <p className="text-muted-foreground">{words.intro}, until you retire them.</p>
            <Timeline newestFirst aria-label="Versions">
              {sorted.map((x) => {
                const current = x.version === k.primary_version;
                return (
                  <TimelineItem
                    key={x.version}
                    title={<span className="mono">v{x.version}</span>}
                    when={`created ${ago(secs(x.created_at))}`}
                    {...(current ? { tone: "live" as const } : {})}
                  >
                    {x.has_public_key && !current && (
                      <span className="block">
                        <PublicKey keyId={k.id} version={x.version} />
                      </span>
                    )}
                    {current ? (
                      words.current
                    ) : x.retired ? (
                      words.retired
                    ) : (
                      <span className="kms-acts">
                        {OLD_VERSION[usage]}
                        {manages && !pending && (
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
            {/* Mounted only while a version is picked, so the closing dialog never reads "Retire vnull?". */}
            {retiring !== null && (
              <ConfirmDialog
                danger
                open
                onClose={() => setAsking(null)}
                onConfirm={() =>
                  change(
                    "retire",
                    (r) => r.updateKmsKey(k.id, { min_version: retiring + 1 }),
                    (y) => `Retired versions of ${y.name} below v${y.min_version}`,
                  )
                }
                title={`Retire v${retiring}${older ? " and older" : ""}?`}
                confirmLabel="Retire"
              >
                {usage === "sign_verify" ? "Signatures" : usage === "mac" ? "Codes" : "Data"} made with v{retiring}
                {older ? " or older" : ""} {words.retire}
              </ConfirmDialog>
            )}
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
