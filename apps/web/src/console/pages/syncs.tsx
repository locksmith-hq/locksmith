// Syncs on a real workspace (secrets-provider integrations, IN3/IN4): a project's connections to other systems and
// the environments it copies there. A connection's secret sign-in field is a token encrypted in this browser
// (TokenField) or a secret of the project, so the API never holds a sign-in value; the gateway opens it when a sync
// runs. Only those who manage the project see this page.
import { localTime } from "../time";
import { DocsLink } from "../docs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Skeleton } from "@locksmith-hq/ui/skeleton";
import { Switch } from "@locksmith-hq/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { Connection, ConnectionChoice, IntegrationProvider, Sync } from "@locksmith/control-plane-client";
import { providerIcon } from "@locksmith/integrations";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { pollingAllowed, projectIdOf, projectNameOf, send } from "../live";
import { viewer } from "../data";
import { Empty, Head, Icon, ago, plural, secrets, type PageProps } from "../kit";
import { envsOf, pid } from "./lifecycleStore";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { TokenField, signInOf } from "../TokenField";
import { CheckNow, HealthBadge } from "../ConnectionHealth";

type LiveSync = Sync & { env: string };
type ProviderField = IntegrationProvider["config"][number];

const STATE: Record<string, { text: string; tone: "secondary" | "outline" | "destructive" | "default" }> = {
  pending: { text: "Not run yet", tone: "outline" },
  running: { text: "Running", tone: "secondary" },
  ok: { text: "Up to date", tone: "default" },
  failed: { text: "Failed", tone: "destructive" },
};

/** What a short error code means, in a sentence a person can act on. */
const ERRORS: Record<string, string> = {
  auth: "The other system refused the sign-in. Check the connection's sign-in secret.",
  not_found: "The place to write to was not found. Check the sync's settings.",
  rate_limited: "The other system asked to slow down. Run it again in a minute.",
  conflict: "Entries that this sync did not write are in the way.",
  invalid: "The other system refused a key or a value.",
  transient: "The other system did not answer. Run it again.",
  unsupported: "This system cannot be synced to yet.",
  egress_denied:
    "The other system's address is private or internal. On a self-hosted install, list its host in LOCKSMITH_INTERNAL_HOSTS and have a workspace owner or admin press Save again on the connection; otherwise use its public address.",
  decrypt: "A value could not be opened. Save it again, then run the sync.",
  some_keys_failed: "Some keys could not be written; the others were.",
  gateway_unavailable: "The gateway did not answer. Run it again.",
  gateway_malformed: "The gateway gave an answer Locksmith could not read. Run it again.",
  gateway_setup: "Locksmith is not set up to reach the gateway. Ask whoever runs it to set the gateway address.",
};

/**
 * The project a connection listed here belongs to, when it is another one that shared it with this project; its
 * sign-in and settings are that project's, and only its admins change or remove it.
 */
const sharedFrom = (c: Pick<Connection, "project_id">, project: string) => {
  const mine = projectIdOf(project);
  if (!mine || c.project_id === mine) return undefined;
  return projectNameOf(c.project_id) ?? "a project you cannot open";
};

/** A connection to a self-hosted instance: one of its settings is an address. */
const pointsSomewhere = (c: Pick<Connection, "config">) => Object.values(c.config).some((v) => /^https?:\/\//.test(v));

/**
 * Whether the viewer is a workspace owner or admin (the first member is the viewer). Only their save lets a
 * connection's syncs reach this install's internal hosts; another manager's save would take that away.
 */
const workspaceAdmin = () => ["Owner", "Admin"].includes(viewer()?.role ?? "");

const errorText = (code: string | null | undefined) => (code ? (ERRORS[code] ?? `It failed (${code}).`) : "");

const clock = (iso: string) => localTime(iso);

/**
 * What happens next on its own: a sync with automatic runs on runs a few seconds after a secret changes, and after a
 * failure that may pass it tries again with a growing wait. Empty when nothing is due.
 */
export function autoLine(y: Pick<Sync, "auto_sync" | "stale" | "state" | "attempts" | "next_run_at">): string {
  if (!y.auto_sync) return y.stale ? "Automatic runs are off. Press Run now to send the changes." : "";
  if (y.state === "running") return "";
  if (y.stale) return "Syncs by itself in a few seconds.";
  if (y.state === "failed" && y.next_run_at)
    return `Tries again at ${clock(y.next_run_at)} (failed ${plural(y.attempts, "time")}).`;
  if (y.state === "failed") return "Stopped trying. It runs again after the next change, or when you press Run now.";
  return "";
}

/**
 * A provider's brand mark, or a neutral glyph for a provider without one. Decorative: its name is always beside it.
 * One-colour marks are drawn in the text colour, so they read in light and dark themes.
 */
export function ProviderMark({ id }: { id: string }) {
  const icon = providerIcon(id);
  return icon ? (
    <BrandIcon svg={icon.svg} mono={icon.mono} size={16} className="flex-none" data-provider={id} />
  ) : (
    <Icon name="relay" />
  );
}

/** A run's counts as a short phrase: "3 added, 1 changed, 5 unchanged", or "nothing to change". */
export function runSummary(r: { created?: number; updated?: number; deleted?: number; unchanged?: number }): string {
  const parts = [
    r.created ? `${r.created} added` : "",
    r.updated ? `${r.updated} changed` : "",
    r.deleted ? `${r.deleted} removed` : "",
    r.unchanged ? `${r.unchanged} unchanged` : "",
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "nothing to change";
}

/** One field of a provider's form: a plain input, or a choice. */
function PlainField({ f, prefix }: { f: ProviderField; prefix: string }) {
  const name = `${prefix}.${f.name}`;
  return (
    <Field>
      <FieldLabel htmlFor={name}>
        {f.label}
        {!f.required && <span className="text-muted-foreground"> (optional)</span>}
      </FieldLabel>
      {f.choices ? (
        <Dropdown name={name} defaultValue={f.default ?? f.choices[0]} aria-label={f.label}>
          {f.choices.map((c) => (
            <Option key={c}>{c}</Option>
          ))}
        </Dropdown>
      ) : (
        <Input
          id={name}
          name={name}
          required={f.required && !f.default}
          defaultValue={f.default ?? ""}
          placeholder={f.example ?? ""}
          autoComplete="off"
          spellCheck={false}
        />
      )}
      {f.help && <FieldDescription>{f.help}</FieldDescription>}
    </Field>
  );
}

/**
 * A sync's target field. When the provider lists it (`options`), the choices come from the provider through the
 * connection and the field is a picker; while they load, or when they cannot be listed, the id is typed.
 */
function ScopeField({ f, connectionId, listed }: { f: ProviderField; connectionId: string; listed: boolean }) {
  const [choices, setChoices] = useState<ConnectionChoice[] | null>(null);
  const [note, setNote] = useState("");
  // A list can stop short (one page, or MAX_CHOICES): the id can always be typed instead.
  const [typed, setTyped] = useState(false);
  useEffect(() => {
    if (!listed) return;
    let live = true;
    setChoices(null);
    setNote("");
    send((r) => r.connectionOptions(connectionId, f.name)).then(
      (c) => live && setChoices(c ?? []),
      (err: Error) => {
        if (!live) return;
        setChoices([]);
        setNote(`Could not list them: ${err.message}. Type the id instead.`);
      },
    );
    return () => {
      live = false;
    };
  }, [connectionId, f.name, listed]);
  const name = `scope.${f.name}`;
  if (listed && !typed && choices && choices.length > 0)
    return (
      <Field>
        <FieldLabel>{f.label}</FieldLabel>
        {/* Nothing is chosen for the person: secrets go only where they pick. */}
        <Dropdown name={name} placeholder={`Choose a ${f.label.toLowerCase()}`} required aria-label={f.label}>
          {choices.map((c) => (
            <Option key={c.id} value={c.id}>
              {c.name === c.id ? c.name : `${c.name} (${c.id})`}
            </Option>
          ))}
        </Dropdown>
        <FieldDescription>
          Not listed?{" "}
          <Button type="button" variant="link" className="h-auto p-0" onClick={() => setTyped(true)}>
            Type the id
          </Button>
        </FieldDescription>
      </Field>
    );
  return (
    <div className="grid gap-1.5">
      <PlainField f={f} prefix="scope" />
      {listed && choices === null && <FieldDescription>Listing them…</FieldDescription>}
      {listed && choices?.length === 0 && !note && <FieldDescription>None found. Type the id.</FieldDescription>}
      {note && <FieldDescription>{note}</FieldDescription>}
    </div>
  );
}

/** The plain values a form gave for `fields` under `prefix`. Empty ones are left out. */
const valuesOf = (form: FormData, fields: ProviderField[], prefix: string) =>
  Object.fromEntries(
    fields
      .map((f) => [f.name, String(form.get(`${prefix}.${f.name}`) ?? "").trim()] as const)
      .filter(([, v]) => v !== ""),
  );

function ConnectModal({
  project,
  providers,
  onClose,
  onMade,
}: {
  project: string;
  providers: IntegrationProvider[];
  onClose: () => void;
  onMade: (c: Connection) => void;
}) {
  const usable = providers.filter((p) => p.available && p.capabilities.sync_out);
  const [providerId, setProviderId] = useState(usable[0]?.id ?? "");
  const provider = usable.find((p) => p.id === providerId);
  const [method, setMethod] = useState(provider?.auth[0]?.method ?? "");
  const auth = provider?.auth.find((a) => a.method === method) ?? provider?.auth[0];
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // The target a provider checks the sign-in on (a repository): asked here so the connection is tested first.
  const target = provider?.scope.filter((f) => provider.check_scope.includes(f.name)) ?? [];
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!provider || !auth) return;
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError("");
    signInOf(form, auth.fields, project)
      .then((credentials) =>
        send((r) =>
          r.createConnection(project, {
            name: String(form.get("name") ?? "").trim(),
            provider: provider.id,
            auth_method: auth.method,
            config: valuesOf(form, provider.config, "config"),
            credentials,
            ...(target.length ? { check_scope: valuesOf(form, target, "check") } : {}),
          }),
        ),
      )
      .then(
        (c) => c && onMade(c),
        (err: Error) => {
          setError(err.message);
          setBusy(false);
        },
      );
  };
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label="Connect a system">
        <ModalHeader>
          <ModalTitle>Connect a system</ModalTitle>
          <ModalDescription>
            Locksmith checks the sign-in before saving. Your token is encrypted in this browser.
            {workspaceAdmin() ? " Every project in this workspace can use it." : ""}
          </ModalDescription>
          <DocsLink topic="integrations" />
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          <Field>
            <FieldLabel>System</FieldLabel>
            <Dropdown
              value={providerId}
              aria-label="System"
              onChange={(v) => {
                setProviderId(v);
                setMethod(usable.find((p) => p.id === v)?.auth[0]?.method ?? "");
              }}
            >
              {usable.map((p) => (
                <Option key={p.id} value={p.id}>
                  <span className="flex items-center gap-2">
                    <ProviderMark id={p.id} />
                    {p.name}
                  </span>
                </Option>
              ))}
            </Dropdown>
            {provider?.docs && (
              <FieldDescription>
                <a href={provider.docs} target="_blank" rel="noreferrer">
                  {provider.name} API documentation
                </a>
              </FieldDescription>
            )}
          </Field>
          <Field>
            <FieldLabel htmlFor="connection-name">Name</FieldLabel>
            <Input
              id="connection-name"
              name="name"
              required
              maxLength={100}
              defaultValue={provider ? `${provider.name} for ${project}` : ""}
              key={providerId}
              autoComplete="off"
            />
          </Field>
          {provider && provider.auth.length > 1 && (
            <Field>
              <FieldLabel>Sign in with</FieldLabel>
              <Dropdown value={method} onChange={setMethod} aria-label="Sign in with">
                {provider.auth.map((a) => (
                  <Option key={a.method} value={a.method}>
                    {a.label ?? a.method}
                  </Option>
                ))}
              </Dropdown>
            </Field>
          )}
          {auth?.fields.map((f) =>
            f.sealed ? (
              <TokenField key={`${providerId}.${f.name}`} f={f} project={project} />
            ) : (
              <PlainField key={`${providerId}.${f.name}`} f={f} prefix="auth" />
            ),
          )}
          {provider?.config.map((f) => (
            <PlainField key={`${providerId}.${f.name}`} f={f} prefix="config" />
          ))}
          {target.map((f) => (
            <PlainField key={`${providerId}.check.${f.name}`} f={f} prefix="check" />
          ))}
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || !provider}>
            {busy ? "Checking…" : "Connect"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Add a sync. `connectionId` picks the connection, as right after connecting one; `fresh` says it was just made. */
export function SyncModal({
  project,
  connections,
  providers,
  connectionId,
  fresh,
  onClose,
  onMade,
}: {
  project: string;
  connections: Connection[];
  providers: IntegrationProvider[];
  connectionId?: string;
  fresh?: boolean;
  onClose: () => void;
  onMade: (y: LiveSync) => void;
}) {
  const envs = envsOf(project);
  const [connId, setConnId] = useState(connectionId ?? connections[0]?.id ?? "");
  const conn = connections.find((c) => c.id === connId);
  const provider = providers.find((p) => p.id === conn?.provider);
  const [keep, setKeep] = useState(false);
  const [auto, setAuto] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!conn || !provider) return;
    const form = new FormData(e.currentTarget);
    const env = String(form.get("env") ?? "");
    setBusy(true);
    setError("");
    send((r) =>
      r.createSync(project, env, {
        connection_id: conn.id,
        name: String(form.get("name") ?? "").trim(),
        scope: valuesOf(form, provider.scope, "scope"),
        options: {
          prefix: String(form.get("prefix") ?? "").trim(),
          suffix: "",
          existing: "skip",
          deletion: keep ? "keep" : "delete-managed",
        },
        auto_sync: auto,
      }),
    ).then(
      (y) => y && onMade(y),
      (err: Error) => {
        setError(err.message);
        setBusy(false);
      },
    );
  };
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label="Add a sync">
        <ModalHeader>
          <ModalTitle>{fresh && conn ? `Sync to ${conn.name}` : "Add a sync"}</ModalTitle>
          <ModalDescription>
            {fresh ? "Connected and checked. " : ""}Copy one environment to a place in a connected system. Locksmith
            reads the values there only to skip the ones that did not change; they stay in the gateway and are never
            stored.
          </ModalDescription>
          <DocsLink topic="integrations" />
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          <Field>
            <FieldLabel>Environment</FieldLabel>
            <Dropdown name="env" aria-label="Environment">
              {envs.map((e) => (
                <Option key={e}>{e}</Option>
              ))}
            </Dropdown>
          </Field>
          <Field>
            <FieldLabel>Connection</FieldLabel>
            <Dropdown value={connId} onChange={setConnId} aria-label="Connection">
              {connections.map((c) => (
                <Option key={c.id} value={c.id}>
                  {c.name}
                </Option>
              ))}
            </Dropdown>
          </Field>
          {provider?.scope.map((f) => (
            <ScopeField
              key={`${connId}.${f.name}`}
              f={f}
              connectionId={connId}
              listed={provider.options.includes(f.name)}
            />
          ))}
          <Field>
            <FieldLabel htmlFor="sync-name">Name</FieldLabel>
            <Input
              id="sync-name"
              name="name"
              required
              maxLength={100}
              key={connId}
              defaultValue={conn ? `${conn.name} sync` : ""}
              autoComplete="off"
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="sync-prefix">
              Name prefix <span className="text-muted-foreground">(optional)</span>
            </FieldLabel>
            <Input id="sync-prefix" name="prefix" maxLength={64} placeholder="APP_" autoComplete="off" />
            <FieldDescription>
              Put before every key name. <code>{"{env}"}</code> and <code>{"{project}"}</code> become the names.
            </FieldDescription>
          </Field>
          <Field orientation="horizontal">
            <Switch data-plain="" id="sync-keep" checked={keep} onCheckedChange={setKeep} />
            <FieldLabel htmlFor="sync-keep">Keep keys there when they are removed here</FieldLabel>
          </Field>
          <FieldDescription>Keys already there that this sync did not write are left alone.</FieldDescription>
          <Field orientation="horizontal">
            <Switch id="sync-auto" checked={auto} onCheckedChange={setAuto} />
            <FieldLabel htmlFor="sync-auto">Sync by itself when a secret changes</FieldLabel>
          </Field>
          <FieldDescription>Off: nothing is sent until someone presses Run now.</FieldDescription>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" variant="ghost" onClick={onClose}>
            {fresh ? "Later" : "Cancel"}
          </Button>
          <Button type="submit" disabled={busy || !conn}>
            Add sync
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Page: a project's syncs and connections, on the API. */
export function LiveSyncs({ project, say }: PageProps) {
  const p = pid(project);
  const [providers, setProviders] = useState<IntegrationProvider[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [syncs, setSyncs] = useState<LiveSync[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  // Managing syncs needs the project's admin (or a workspace owner or admin): anyone else gets a 403 and a note.
  const [denied, setDenied] = useState(false);
  const [sheet, setSheet] = useState<"connect" | "sync" | null>(null);
  // The connection just made, so the sync step opens on it.
  const [justMade, setJustMade] = useState<string>();
  const [running, setRunning] = useState<string | null>(null);
  const [removing, setRemoving] = useState<{ kind: "sync"; y: LiveSync } | { kind: "connection"; c: Connection }>();

  const load = useCallback(() => {
    Promise.all([
      send((r) => r.listIntegrationProviders()),
      send((r) => r.listConnections(p)),
      send((r) => r.listSyncs(p)),
    ]).then(
      ([pr, cs, ys]) => {
        setProviders(pr ?? []);
        setConnections(cs ?? []);
        setSyncs(ys ?? []);
        setLoaded(true);
      },
      (e: Error & { status?: number; problem?: { status?: number } }) => {
        if ((e.status ?? e.problem?.status) === 403) setDenied(true);
        else setFailed(e.message);
        setLoaded(true);
      },
    );
  }, [p]);
  useEffect(load, [load]);

  const providerName = (id: string) => providers.find((x) => x.id === id)?.name ?? id;
  const count = (env: string) => secrets.filter((x) => x.project === p && x.env === env).length;
  const place = (y: LiveSync) => Object.values(y.scope).join(" / ");

  const setAuto = (y: LiveSync, on: boolean) => {
    send((r) => r.setAutoSync(p, y.id, on)).then(
      (done) => done && setSyncs((all) => all.map((x) => (x.id === done.id ? done : x))),
      (e: Error) => say(e.message),
    );
  };

  // While a sync waits for its automatic run, look again now and then so its result shows without a reload. Only
  // while the page is visible and in use (pollingAllowed): a tab left open must not keep the database awake.
  const due = syncs.some((y) => y.auto_sync && (y.stale || y.state === "running" || y.next_run_at));
  useEffect(() => {
    if (!due) return;
    const t = setInterval(() => {
      if (!pollingAllowed()) return;
      send((r) => r.listSyncs(p)).then(
        (ys) => ys && setSyncs(ys),
        () => {},
      );
    }, 10_000);
    return () => clearInterval(t);
  }, [due, p]);

  // An owner or admin saving a connection again makes its target theirs (an upgrade from beta.5 left older ones
  // without it, and a project admin's connection never has it).
  const [saving, setSaving] = useState<string | null>(null);
  const saveAgain = (c: Connection) => {
    setSaving(c.id);
    send((r) => r.updateConnection(c.id, { config: c.config })).then(
      (done) => {
        setSaving(null);
        if (!done) return;
        setConnections((all) => all.map((x) => (x.id === done.id ? done : x)));
        say(`Saved ${c.name}. Run its syncs again.`);
      },
      (e: Error) => {
        setSaving(null);
        say(e.message);
      },
    );
  };

  const run = (y: LiveSync) => {
    setRunning(y.id);
    send((r) => r.runSync(p, y.id)).then(
      (done) => {
        setRunning(null);
        if (!done) return;
        setSyncs((all) => all.map((x) => (x.id === done.id ? done : x)));
        say(done.state === "ok" ? `Synced ${y.env} to ${providerName(y.provider)}` : errorText(done.last_error));
        // The connection's sync count and the sync's own row come from the same answer.
        load();
      },
      (e: Error) => {
        setRunning(null);
        say(e.message);
      },
    );
  };

  if (denied)
    return (
      <section>
        <Head title="Syncs" />
        <Empty icon="lock">
          <b>Only the project's admins manage syncs.</b> Workspace owners and admins can too. Ask one of them to add a
          sync or to run one; the secrets you can open are unchanged.
        </Empty>
      </section>
    );

  return (
    <section>
      <Head title="Syncs">
        <Button type="button" variant="outline" onClick={() => setSheet("connect")}>
          <Icon name="plus" />
          Connect a system
        </Button>
        <Button type="button" onClick={() => setSheet("sync")} disabled={connections.length === 0}>
          <Icon name="plus" />
          Add sync
        </Button>
      </Head>
      {failed && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      {loaded && !failed && syncs.length === 0 ? (
        <Empty icon="relay">
          <b>No syncs in {p}.</b>{" "}
          {connections.length === 0
            ? "Connect a system first, then add a sync to copy an environment there."
            : "Add a sync to copy an environment to a connected system."}
        </Empty>
      ) : (
        <Table aria-label="Syncs">
          <TableHeader>
            <TableRow>
              <TableHead>Sync</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last run</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {!loaded && (
              <TableRow>
                <TableCell colSpan={4} aria-label="Loading syncs">
                  <Skeleton className="h-5 w-2/3" />
                </TableCell>
              </TableRow>
            )}
            {syncs.map((y) => {
              const st = STATE[y.state] ?? STATE.pending!;
              const report = y.last_report as {
                created?: number;
                updated?: number;
                deleted?: number;
                unchanged?: number;
              } | null;
              return (
                <TableRow key={y.id}>
                  <TableCell>
                    <div className="grid gap-0.5">
                      <span className="flex items-center gap-1.5 font-medium">
                        {y.env} <Icon name="arrow" /> <ProviderMark id={y.provider} /> {providerName(y.provider)}
                        <span className="mono text-muted-foreground">{place(y)}</span>
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {y.name} · {plural(count(y.env), "secret")} · {plural(y.managed, "key")} written
                      </span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <div className="grid gap-1">
                      <span className="flex gap-1.5">
                        <Badge variant={st.tone}>{st.text}</Badge>
                        {y.stale && y.state !== "pending" && <Badge variant="outline">Out of date</Badge>}
                      </span>
                      {y.state === "failed" && (
                        <span className="text-xs text-(--destructive-text)">{errorText(y.last_error)}</span>
                      )}
                      {autoLine(y) && <span className="text-xs text-muted-foreground">{autoLine(y)}</span>}
                    </div>
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {y.last_run_at ? ago(Date.parse(y.last_run_at)) : "Never"}
                    {report ? ` · ${runSummary(report)}` : ""}
                  </TableCell>
                  <TableCell className="text-right">
                    <span className="inline-flex items-center gap-1">
                      <Switch
                        checked={y.auto_sync}
                        aria-label={`Sync ${y.name} by itself when a secret changes`}
                        title="Sync by itself when a secret changes"
                        onCheckedChange={(on) => setAuto(y, on)}
                      />
                      <Button
                        variant="outline"
                        size="sm"
                        type="button"
                        disabled={running === y.id}
                        aria-label={`Run ${y.name} now`}
                        onClick={() => run(y)}
                      >
                        {running === y.id ? "Running" : "Run now"}
                      </Button>
                      <RowActions
                        name={y.name}
                        actions={[{ label: "Remove", run: () => setRemoving({ kind: "sync", y }), danger: true }]}
                      />
                    </span>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}

      {connections.length > 0 && (
        <>
          <h2 className="mt-8 mb-3 text-base font-semibold">Connections</h2>
          <Table aria-label="Connections">
            <TableHeader>
              <TableRow>
                <TableHead>Connection</TableHead>
                <TableHead>Signs in with</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Syncs</TableHead>
                <TableHead className="text-right">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {connections.map((c) => (
                <TableRow key={c.id}>
                  <TableCell>
                    <div className="grid gap-0.5">
                      <span className="flex items-center gap-2">
                        <ProviderMark id={c.provider} />
                        <span className="font-medium">{c.name}</span>{" "}
                        <span className="text-muted-foreground">{providerName(c.provider)}</span>
                      </span>
                      {Object.values(c.config).some((v) => /^https?:\/\//.test(v)) && (
                        <span className="mono text-xs text-muted-foreground">
                          {Object.values(c.config)
                            .filter((v) => /^https?:\/\//.test(v))
                            .join(", ")}
                        </span>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="mono text-sm">
                    {sharedFrom(c, p) ? (
                      <span className="font-sans text-muted-foreground">
                        {c.all_projects ? "For every project" : `Shared from ${sharedFrom(c, p)}`}
                      </span>
                    ) : (
                      Object.values(c.credentials)
                        .map((v) =>
                          v.credential_ref
                            ? "Encrypted token"
                            : v.secret_id
                              ? (secrets.find((s) => s.id === v.secret_id)?.name ?? "A removed secret")
                              : v.text,
                        )
                        .join(", ")
                    )}
                  </TableCell>
                  <TableCell>
                    <HealthBadge c={c} />
                  </TableCell>
                  <TableCell>{c.syncs}</TableCell>
                  <TableCell className="text-right">
                    <span className="inline-flex items-center gap-1">
                      {c.syncs > 0 && (
                        <CheckNow
                          c={c}
                          onChecked={(got) => {
                            setConnections((all) => all.map((x) => (x.id === got.id ? got : x)));
                            say(got.status === "ok" ? `${got.name} signed in` : `${got.name}: sign-in failing`);
                          }}
                          onError={say}
                        />
                      )}
                      {!sharedFrom(c, p) && pointsSomewhere(c) && workspaceAdmin() && (
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          disabled={saving === c.id}
                          aria-label={`Save ${c.name} again`}
                          title="Saves where this connection points, as yours: its syncs may then reach this install's internal hosts."
                          onClick={() => saveAgain(c)}
                        >
                          {saving === c.id ? "Saving" : "Save again"}
                        </Button>
                      )}
                      {!sharedFrom(c, p) && (
                        <RowActions
                          name={c.name}
                          actions={[
                            { label: "Remove", run: () => setRemoving({ kind: "connection", c }), danger: true },
                          ]}
                        />
                      )}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}

      {sheet === "connect" && (
        <ConnectModal
          project={p}
          providers={providers}
          onClose={() => setSheet(null)}
          onMade={(c) => {
            setConnections((all) => [...all, c].sort((a, b) => a.name.localeCompare(b.name)));
            say(`Connected ${c.name}`);
            // One flow: the sync to it is the next step.
            setJustMade(c.id);
            setSheet("sync");
          }}
        />
      )}
      {sheet === "sync" && (
        <SyncModal
          project={p}
          connections={connections}
          providers={providers}
          {...(justMade ? { connectionId: justMade, fresh: true } : {})}
          onClose={() => {
            setSheet(null);
            setJustMade(undefined);
          }}
          onMade={(y) => {
            setSyncs((all) => [...all, y]);
            setConnections((all) => all.map((c) => (c.id === y.connection_id ? { ...c, syncs: c.syncs + 1 } : c)));
            setSheet(null);
            setJustMade(undefined);
            say("Added the sync. Running it now.");
            run(y);
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(undefined)}
          title={removing.kind === "sync" ? `Remove ${removing.y.name}?` : `Remove ${removing.c.name}?`}
          confirmLabel="Remove"
          onConfirm={() => {
            const r = removing;
            setRemoving(undefined);
            if (r.kind === "sync")
              send((x) => x.deleteSync(r.y.id)).then(
                () => {
                  setSyncs((all) => all.filter((y) => y.id !== r.y.id));
                  setConnections((all) =>
                    all.map((c) => (c.id === r.y.connection_id ? { ...c, syncs: Math.max(0, c.syncs - 1) } : c)),
                  );
                  say("Removed the sync");
                },
                (e: Error) => say(e.message),
              );
            else
              send((x) => x.deleteConnection(r.c.id)).then(
                () => {
                  setConnections((all) => all.filter((c) => c.id !== r.c.id));
                  setSyncs((all) => all.filter((y) => y.connection_id !== r.c.id));
                  say("Removed the connection");
                },
                (e: Error) => say(e.message),
              );
          }}
        >
          {removing.kind === "sync"
            ? "Locksmith stops copying this environment. What it already wrote stays there; nothing is deleted."
            : `Its ${plural(removing.c.syncs, "sync")} stop too. What they wrote stays there; nothing is deleted.`}
        </ConfirmDialog>
      )}
    </section>
  );
}
