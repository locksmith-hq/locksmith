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
import { useLive } from "../live-updates";
import { can } from "../permissions";
import { Empty, Head, Icon, ago, plural, secrets, type PageProps } from "../kit";
import { envsOf, pid } from "./lifecycleStore";
import { FormSteps } from "../FormSteps";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { KubernetesClusters } from "../KubernetesClusters";
import { AddConnection, companyIcon } from "../AddConnection";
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
  too_many_entries:
    "The place this syncs with holds more entries than one sync can check, so nothing was changed. Give it a narrower path or prefix.",
  transient: "The other system did not answer. Run it again.",
  unsupported: "This system cannot be synced to yet.",
  egress_denied:
    "The other system's address is private or internal. On a self-hosted install, list its host in LOCKSMITH_INTERNAL_HOSTS and have a workspace owner or admin press Save again on the connection; otherwise use its public address.",
  decrypt: "A value could not be opened. Save it again, then run the sync.",
  some_keys_failed: "Some keys could not be written; the others were.",
  interrupted: "The run stopped before it finished. Run it again.",
  removal_interrupted: "The removal stopped before it finished. Remove the sync again.",
  import_interrupted: "The import stopped before it finished. Import again.",
  gateway_unavailable: "Locksmith did not answer. Run it again.",
  gateway_malformed: "The answer could not be read. Run it again.",
  gateway_setup: "Locksmith is not set up to reach the gateway. Ask whoever runs it to set the gateway address.",
  too_many: "There are more than 500 keys to import. Give the sync a prefix that picks fewer.",
  seal_key: "The environment's seal key could not be opened. Try again, or ask a workspace owner to check the gateway.",
  expired: "The import took too long and was stopped. Try again.",
  store: "The values were read but could not be saved. Try again.",
};

/** An import's counts as a short phrase: "2 added, 1 replaced, 4 already the same, 3 left as they were". */
export function importSummary(r: { created: number; updated: number; unchanged: number; skipped: number }): string {
  const parts = [
    r.created ? `${r.created} added` : "",
    r.updated ? `${r.updated} replaced` : "",
    r.unchanged ? `${r.unchanged} already the same` : "",
    r.skipped ? `${r.skipped} left as they were` : "",
  ].filter(Boolean);
  return parts.length ? parts.join(", ") : "nothing to import";
}

/**
 * Whose a connection listed here is, when it is not this project's own: the workspace's (owners and admins manage it
 * on the Integrations page), or another project's that shared it; its
 * sign-in and settings are that project's, and only its admins change or remove it.
 */
const sharedFrom = (c: Pick<Connection, "project_id">, project: string) => {
  const mine = projectIdOf(project);
  if (!mine || c.project_id === mine) return undefined;
  if (!c.project_id) return "the workspace";
  return projectNameOf(c.project_id) ?? "a project you cannot open";
};

/** A connection to a self-hosted instance: one of its settings is an address. */
const pointsSomewhere = (c: Pick<Connection, "config">) => Object.values(c.config).some((v) => /^https?:\/\//.test(v));

/**
 * Whether the viewer is a workspace owner or admin (the first member is the viewer). Only their save lets a
 * connection's syncs reach this install's internal hosts; another manager's save would take that away.
 */
const workspaceAdmin = () => can("connections.manage");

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
  if (y.state === "failed" && y.next_run_at && y.attempts === 0) return "Runs again by itself in a few seconds.";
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
  // One with a default may be left empty: the API fills it in.
  const required = f.required && !f.default;
  return (
    <Field>
      <FieldLabel htmlFor={name} required={required}>
        {f.label}
      </FieldLabel>
      {f.choices ? (
        <Dropdown name={name} defaultValue={f.default ?? f.choices[0]} aria-required={required} aria-label={f.label}>
          {f.choices.map((c) => (
            <Option key={c}>{c}</Option>
          ))}
        </Dropdown>
      ) : (
        <Input
          id={name}
          name={name}
          required={required}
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
        <FieldLabel required={f.required}>{f.label}</FieldLabel>
        {/* Nothing is chosen for the person: secrets go only where they pick. */}
        <Dropdown
          name={name}
          placeholder={`Choose a ${f.label.toLowerCase()}`}
          required={f.required}
          aria-label={f.label}
        >
          {!f.required && <Option value={NONE}>None</Option>}
          {choices.map((c) => (
            <Option key={c.id} value={c.id}>
              {c.name === c.id ? c.name : `${c.name} (${c.id})`}
            </Option>
          ))}
        </Dropdown>
        <FieldDescription>
          {f.help && `${f.help} `}Not listed?{" "}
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

/** What a picker that may stay empty sends for "None": no id starts with a space, and a choice cannot be empty. */
const NONE = " none";

/** The plain values a form gave for `fields` under `prefix`. Empty ones are left out. */
const valuesOf = (form: FormData, fields: ProviderField[], prefix: string) =>
  Object.fromEntries(
    fields
      .map((f) => [f.name, String(form.get(`${prefix}.${f.name}`) ?? "")] as const)
      .filter(([, v]) => v !== NONE && v.trim() !== "")
      .map(([name, v]) => [name, v.trim()]),
  );

/** Import: copy the keys the sync's place holds into its environment, sealed by the gateway. */
function ImportModal({
  sync,
  system,
  onClose,
  onDone,
}: {
  sync: LiveSync;
  system: string;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [overwrite, setOverwrite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const affix = [sync.options.prefix, sync.options.suffix].filter(Boolean);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    send((r) => r.importSync(sync.id, overwrite)).then(
      (r) => {
        if (!r) return;
        if (r.error) {
          setError(errorText(r.error));
          setBusy(false);
          return;
        }
        onDone(`Imported from ${system}: ${importSummary(r)}`);
      },
      (err: Error) => {
        setError(err.message);
        setBusy(false);
      },
    );
  };
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label={`Import from ${system}`}>
        <ModalHeader icon={companyIcon(sync.provider)}>
          <ModalTitle>Import from {system}</ModalTitle>
          <ModalDescription>
            Copies the keys at {Object.values(sync.scope).join(" / ") || system} into {sync.env}. Locksmith reads them
            and encrypts each value to the environment key; the API never sees one.
          </ModalDescription>
          <DocsLink topic="integrations" />
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          {affix.length > 0 && (
            <FieldDescription>
              Only keys named with this sync's {sync.options.prefix ? <code>{sync.options.prefix}</code> : null}
              {sync.options.prefix && sync.options.suffix ? " and " : null}
              {sync.options.suffix ? <code>{sync.options.suffix}</code> : null} are imported, without it.
            </FieldDescription>
          )}
          <Field orientation="horizontal">
            <Switch id="import-overwrite" checked={overwrite} onCheckedChange={setOverwrite} />
            <FieldLabel htmlFor="import-overwrite">Replace values {sync.env} already has</FieldLabel>
          </Field>
          <FieldDescription>
            {overwrite
              ? `A key ${sync.env} already has gets ${system}'s value as a new version; the old one stays in its history.`
              : `Off: a key ${sync.env} already has keeps its value. Only keys it does not have are added.`}
          </FieldDescription>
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
          <Button type="submit" disabled={busy}>
            {busy ? "Importing…" : "Import"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Add a sync. `connectionId` picks the connection, as right after connecting one; `fresh` says it was just made. */
export function SyncModal({
  project,
  projects = [],
  onProject,
  connections,
  providers,
  connectionId,
  fresh,
  onConnectNew,
  onClose,
  onMade,
}: {
  project: string;
  /** Set where no project is open (the Integrations page): the projects to pick the sync's from. */
  projects?: string[];
  onProject?: (project: string) => void;
  connections: Connection[];
  providers: IntegrationProvider[];
  connectionId?: string;
  fresh?: boolean;
  /** Opens Add connection; the sync step comes back on the connection made there. */
  onConnectNew?: () => void;
  onClose: () => void;
  onMade: (y: LiveSync) => void;
}) {
  const envs = envsOf(project);
  const asksProject = !!onProject && projects.length > 1;
  const [connId, setConnId] = useState(connectionId ?? connections[0]?.id ?? "");
  const conn = connections.find((c) => c.id === connId);
  const provider = providers.find((p) => p.id === conn?.provider);
  const [keep, setKeep] = useState(false);
  // Keys the other system already has that this sync did not write: left alone unless the user says otherwise.
  const [existing, setExisting] = useState<"skip" | "take-over" | "fail">("skip");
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
          existing,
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
      <FormSteps
        label="Add a sync"
        icon={fresh && conn && companyIcon(conn.provider)}
        header={
          <>
            <ModalTitle>{fresh && conn ? `Sync to ${conn.name}` : "Add a sync"}</ModalTitle>
            <ModalDescription>
              {fresh
                ? conn?.status === "ok"
                  ? "Connected and checked. Now choose what to copy there."
                  : "Connected. The first sync checks the sign-in. Now choose what to copy there."
                : "Copy one environment to a place in a connected system."}
            </ModalDescription>
            <DocsLink topic="integrations" />
          </>
        }
        submit="Add sync"
        busy={busy}
        disabled={!conn}
        error={error}
        cancel={fresh ? "Later" : "Cancel"}
        onSubmit={submit}
        steps={[
          {
            name: "Details",
            body: (
              <>
                {/* Side by side when both are asked, so the step fits. */}
                <div className={asksProject ? "grid gap-5 sm:grid-cols-2" : "contents"}>
                  {asksProject && (
                    <Field>
                      <FieldLabel required>Project</FieldLabel>
                      <Dropdown aria-required value={project} onChange={onProject} aria-label="Project">
                        {projects.map((x) => (
                          <Option key={x}>{x}</Option>
                        ))}
                      </Dropdown>
                    </Field>
                  )}
                  <Field>
                    <FieldLabel required>Environment</FieldLabel>
                    <Dropdown aria-required key={project} name="env" aria-label="Environment">
                      {envs.map((e) => (
                        <Option key={e}>{e}</Option>
                      ))}
                    </Dropdown>
                  </Field>
                </div>
                <Field>
                  <FieldLabel htmlFor="sync-prefix">Name prefix</FieldLabel>
                  <Input id="sync-prefix" name="prefix" maxLength={64} placeholder="APP_" autoComplete="off" />
                  <FieldDescription>
                    Put before every key name. <code>{"{env}"}</code> and <code>{"{project}"}</code> become the names.
                  </FieldDescription>
                </Field>
                {/* Here for every system: the next step holds only the target it asks for. */}
                <Field>
                  <FieldLabel required>Connection</FieldLabel>
                  <Dropdown aria-required value={connId} onChange={setConnId} aria-label="Connection">
                    {connections.map((c) => (
                      <Option key={c.id} value={c.id}>
                        {c.name}
                      </Option>
                    ))}
                  </Dropdown>
                  {onConnectNew && (
                    <FieldDescription>
                      Not listed?{" "}
                      <Button type="button" variant="link" className="h-auto p-0" onClick={onConnectNew}>
                        Connect another system
                      </Button>
                    </FieldDescription>
                  )}
                </Field>
              </>
            ),
          },
          {
            name: "Destination",
            body: (
              <>
                {provider?.scope.map((f) => (
                  <ScopeField
                    key={`${connId}.${f.name}`}
                    f={f}
                    connectionId={connId}
                    listed={provider.options.includes(f.name)}
                  />
                ))}
              </>
            ),
          },
          {
            name: "Options",
            body: (
              <>
                <Field>
                  <FieldLabel required htmlFor="sync-name">
                    Name
                  </FieldLabel>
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
                  <FieldLabel>Keys already there</FieldLabel>
                  <Dropdown
                    value={existing}
                    onChange={(v) => setExisting(v as typeof existing)}
                    aria-label="Keys already there"
                  >
                    <Option value="skip">Leave them as they are</Option>
                    <Option value="take-over">Overwrite them with this environment's values</Option>
                    <Option value="fail">Stop the sync and list them</Option>
                  </Dropdown>
                  <FieldDescription>
                    {existing === "take-over"
                      ? "A key with the same name is replaced, and this sync manages it from now on."
                      : existing === "fail"
                        ? "Nothing is written while a key with the same name is there; the run names them."
                        : "A key with the same name that this sync did not write is skipped and named in the run."}
                  </FieldDescription>
                </Field>
                <Field orientation="horizontal">
                  <Switch data-plain="" id="sync-keep" checked={keep} onCheckedChange={setKeep} />
                  <FieldLabel htmlFor="sync-keep">Keep keys there when they are removed here</FieldLabel>
                </Field>
                <Field orientation="horizontal">
                  <Switch id="sync-auto" checked={auto} onCheckedChange={setAuto} />
                  <FieldLabel htmlFor="sync-auto">Sync by itself when a secret changes</FieldLabel>
                </Field>
                <FieldDescription>Off: nothing is sent until someone presses Run now.</FieldDescription>
                <FieldDescription>
                  Locksmith reads the values there only to skip the ones that did not change. They stay in Locksmith and
                  are never stored.
                </FieldDescription>
              </>
            ),
          },
        ]}
      />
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
  // The sync an import dialog is open for.
  const [importing, setImporting] = useState<LiveSync>();
  // Removing a sync can take the keys it wrote with it, where the other system lets them be deleted.
  const [wipe, setWipe] = useState(false);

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
  // A sync whose system gives values back, so its keys can be imported.
  const importable = (y: LiveSync) => !!providers.find((x) => x.id === y.provider)?.capabilities.import;
  // A sync that wrote keys to a system that lets them be deleted.
  const wipeable = (y: LiveSync) => y.managed > 0 && !!providers.find((x) => x.id === y.provider)?.capabilities.delete;
  const count = (env: string) => secrets.filter((x) => x.project === p && x.env === env).length;
  const place = (y: LiveSync) => Object.values(y.scope).join(" / ");

  const setAuto = (y: LiveSync, on: boolean) => {
    send((r) => r.setAutoSync(p, y.id, on)).then(
      (done) => done && setSyncs((all) => all.map((x) => (x.id === done.id ? done : x))),
      (e: Error) => say(e.message),
    );
  };

  // A sync's run shows without a reload: read again when the server says a sync changed. Where the server has no live
  // updates, look now and then while a sync waits for its automatic run, and only while the page is visible and in use
  // (pollingAllowed): a tab left open must not keep the database awake.
  const readSyncs = () =>
    send((r) => r.listSyncs(p)).then(
      (ys) => ys && setSyncs(ys),
      () => {},
    );
  useLive("syncs", readSyncs);
  const due = syncs.some((y) => y.auto_sync && (y.stale || y.state === "running" || y.next_run_at));
  useEffect(() => {
    if (!due) return;
    const t = setInterval(() => pollingAllowed() && void readSyncs(), 10_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- readSyncs reads only p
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
        <Button type="button" onClick={() => setSheet(connections.length === 0 ? "connect" : "sync")}>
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
                    {y.last_run_at ? ago(Date.parse(y.last_run_at) / 1000) : "Never"}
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
                        actions={[
                          ...(importable(y)
                            ? [{ label: `Import from ${providerName(y.provider)}`, run: () => setImporting(y) }]
                            : []),
                          { label: "Remove", run: () => setRemoving({ kind: "sync", y }), danger: true },
                        ]}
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
        <AddConnection
          providers={providers}
          project={p}
          onClose={() => setSheet((s) => (s === "connect" ? null : s))}
          onConnect={async ({ project: home, body }) => {
            const c = await send((r) => r.createConnection(home, body));
            if (!c) return;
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
          onConnectNew={() => {
            setJustMade(undefined);
            setSheet("connect");
          }}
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
      {importing && (
        <ImportModal
          sync={importing}
          system={providerName(importing.provider)}
          onClose={() => setImporting(undefined)}
          onDone={(message) => {
            setImporting(undefined);
            say(message);
            // New values change the environment: its syncs are out of date now.
            load();
          }}
        />
      )}
      {loaded && !failed && <KubernetesClusters project={p} say={say} />}

      {removing && (
        <ConfirmDialog
          danger
          open
          onClose={() => {
            setRemoving(undefined);
            setWipe(false);
          }}
          title={removing.kind === "sync" ? `Remove ${removing.y.name}?` : `Remove ${removing.c.name}?`}
          confirmLabel="Remove"
          onConfirm={() => {
            const r = removing;
            const keys = wipe && r.kind === "sync" && wipeable(r.y);
            setRemoving(undefined);
            setWipe(false);
            if (r.kind === "sync")
              send((x) => x.deleteSync(r.y.id, keys)).then(
                () => {
                  setSyncs((all) => all.filter((y) => y.id !== r.y.id));
                  setConnections((all) =>
                    all.map((c) => (c.id === r.y.connection_id ? { ...c, syncs: Math.max(0, c.syncs - 1) } : c)),
                  );
                  say(keys ? "Removed the sync and the keys it wrote" : "Removed the sync");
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
          {removing.kind === "sync" && wipeable(removing.y) ? (
            <div className="grid gap-3">
              <p className="m-0">Locksmith stops copying this environment.</p>
              <Field orientation="horizontal">
                <Switch id="sync-wipe" checked={wipe} onCheckedChange={setWipe} />
                <FieldLabel htmlFor="sync-wipe">
                  Also delete the {plural(removing.y.managed, "key")} it wrote in {providerName(removing.y.provider)}
                </FieldLabel>
              </Field>
              <FieldDescription>
                {wipe
                  ? "Only keys this sync wrote are deleted. If any can't be, the sync is kept."
                  : "Off: what it wrote stays there."}
              </FieldDescription>
            </div>
          ) : removing.kind === "sync" ? (
            "Locksmith stops copying this environment. What it already wrote stays there; nothing is deleted."
          ) : (
            `Its ${plural(removing.c.syncs, "sync")} stop too. What they wrote stays there; nothing is deleted.`
          )}
        </ConfirmDialog>
      )}
    </section>
  );
}
