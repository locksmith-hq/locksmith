/**
 * API keys of users: a user's own on User settings (`MyApiKeys`), and everyone's with the workspace's rules on
 * Administration > API keys (`WorkspaceApiKeys`). A key's text is in the answer that makes it and nowhere else, so it is
 * shown once, in a window that only "I have copied it" closes.
 */
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { KeyRound } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { apiAddress } from "./agentLogin";
import { projects } from "./data";
import { FormSteps } from "./FormSteps";
import { DAY, Head, NOW, Switch, When, warn } from "./kit";
import {
  type ApiKeyRules,
  type ApiKeyView,
  apiKeyRules,
  apiKeys,
  createApiKey,
  emailOfUser,
  isLive,
  projectIdOf,
  projectNameOf,
  replaceApiKey,
  revokeApiKey,
  setApiKeyRules,
} from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { cidrProblem } from "./NewAgent";
import { withFreshCode } from "./stepUp";
import { localDate } from "./time";

/** What a key may be given: each area, the levels the API takes for it, and whether it covers the whole workspace. */
const AREAS: { area: string; title: string; levels: string[]; workspace?: boolean }[] = [
  { area: "projects", title: "Projects and environments", levels: ["none", "view", "change"] },
  { area: "secrets", title: "Secrets", levels: ["none", "view", "change_only", "change"] },
  { area: "agent_access", title: "Agent access", levels: ["none", "view", "change"], workspace: true },
  { area: "agent_setup", title: "Agent setup", levels: ["none", "view"], workspace: true },
  { area: "users", title: "Users", levels: ["none", "view"], workspace: true },
  { area: "audit_log", title: "Audit log", levels: ["none", "view"], workspace: true },
];
const LEVEL: Record<string, string> = {
  none: "No access",
  view: "View",
  change_only: "Change only",
  change: "View and change",
};
/** How long a replaced key goes on working. */
const OVERLAP: [hours: number, label: string][] = [
  [0, "Ends now"],
  [24, "1 day"],
  [168, "7 days"],
];
const lasts = (days: number) => (days === 365 ? "1 year" : `${days} days`);
const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

const ago = (days: number) => new Date((NOW - days * DAY) * 1000).toISOString();
const sample = (n: number, more: Partial<ApiKeyView>): ApiKeyView => ({
  id: `key_sample${n}`,
  user_id: "sample-tomer",
  name: "laptop scripts",
  prefix: "lsuk_",
  last4: "x7Qa",
  access: { projects: "view", secrets: "change" },
  all_projects: true,
  project_ids: [],
  allowed_cidrs: [],
  state: "active",
  created_at: ago(12),
  expires_at: ago(-78),
  last_used_at: ago(0.1),
  last_used_ip: "203.0.113.7",
  ...more,
});
/** Sample data, for the console without a control plane. */
const SAMPLE: ApiKeyView[] = [
  sample(1, {}),
  sample(2, {
    name: "terraform",
    last4: "m2Kd",
    access: { projects: "change", secrets: "view", audit_log: "view" },
    allowed_cidrs: ["203.0.113.0/24"],
    created_at: ago(85),
    expires_at: ago(-5),
    last_used_at: ago(2),
  }),
  sample(3, {
    name: "old report",
    last4: "9vTe",
    access: { audit_log: "view" },
    state: "expired",
    created_at: ago(120),
    expires_at: ago(30),
    last_used_at: undefined,
    last_used_ip: undefined,
  }),
];
const SAMPLE_RULES: ApiKeyRules = {
  enabled: true,
  max_days: 365,
  max_days_presets: [30, 60, 90, 180, 365],
  max_per_user: 10,
};

/** The levels of a key in one line: "Secrets: view and change". */
const accessText = (k: ApiKeyView) =>
  AREAS.filter((a) => (k.access[a.area] ?? "none") !== "none")
    .map((a) => `${a.title}: ${(LEVEL[k.access[a.area]!] ?? k.access[a.area]!).toLowerCase()}`)
    .join(", ") || "No access";
const placesText = (k: ApiKeyView) =>
  k.all_projects
    ? "All projects"
    : k.project_ids.map((id) => projectNameOf(id) ?? "A project you cannot open").join(", ") || "No project left";

function State({ k }: { k: ApiKeyView }) {
  if (k.state === "revoked") return <Pill>Revoked</Pill>;
  if (k.state === "expired") return <Pill>Expired</Pill>;
  return k.replaced_by ? <Pill tone="warning">Replaced</Pill> : <Pill tone="live">Active</Pill>;
}

type Asking = { key: ApiKeyView; what: "revoke" | "replace" } | null;

/** The keys as a table, with what can be done to each one. */
function KeyTable({
  items,
  everyone = false,
  empty,
  onRevoked,
  onReplaced,
  say,
}: {
  items: ApiKeyView[] | null;
  /** Whose key it is gets a column, and only revoking is offered: a key's text belongs to its user. */
  everyone?: boolean;
  empty: React.ReactNode;
  onRevoked: (id: string) => void;
  onReplaced?: () => void;
  say: (note: string) => void;
}) {
  const [asking, setAsking] = useState<Asking>(null);
  const revoke = async (k: ApiKeyView) => {
    setAsking(null);
    try {
      if (isLive()) await withFreshCode(() => revokeApiKey(k.id));
      onRevoked(k.id);
      say(`${k.name} is revoked`);
    } catch (e) {
      warn(messageOf(e));
    }
  };
  const rows: DataTableRow[] = (items ?? []).map((k) => ({
    id: k.id,
    name: (
      <span className="flex flex-col">
        <span>{k.name}</span>
        <code className="text-muted-foreground text-xs">
          {k.prefix}…{k.last4}
        </code>
      </span>
    ),
    user: emailOfUser(k.user_id) ?? (isLive() ? "Former user" : "tomer@acme.example"),
    access: (
      <span className="flex flex-col">
        <span>{accessText(k)}</span>
        <span className="text-muted-foreground text-xs">
          {placesText(k)}
          {k.allowed_cidrs.length > 0 && `, from ${k.allowed_cidrs.join(", ")}`}
        </span>
      </span>
    ),
    used: (
      <span className="flex flex-col">
        <span>{k.last_used_at ? <When at={Date.parse(k.last_used_at) / 1000} /> : "Never"}</span>
        {k.last_used_ip && <span className="text-muted-foreground text-xs">{k.last_used_ip}</span>}
      </span>
    ),
    ends: localDate(Date.parse(k.expires_at) / 1000),
    state: <State k={k} />,
    act:
      k.state === "active" ? (
        <RowActions
          name={k.name}
          actions={[
            ...(everyone || k.replaced_by
              ? []
              : [{ label: "Replace", run: () => setAsking({ key: k, what: "replace" }) }]),
            { label: "Revoke", danger: true, run: () => setAsking({ key: k, what: "revoke" }) },
          ]}
        />
      ) : null,
  }));
  return (
    <>
      <DataTable
        columns={[
          { key: "name", label: "Name" },
          ...(everyone ? [{ key: "user", label: "User" }] : []),
          { key: "access", label: "Access" },
          { key: "used", label: "Last used" },
          { key: "ends", label: "Expires" },
          { key: "state", label: "Status" },
          { key: "act", label: "" },
        ]}
        rows={rows}
        loading={items === null}
        empty={empty}
      />
      <ConfirmDialog
        danger
        open={asking?.what === "revoke"}
        onClose={() => setAsking(null)}
        onConfirm={() => (asking ? revoke(asking.key) : undefined)}
        title={`Revoke ${asking?.key.name ?? "this key"}?`}
        confirmLabel="Revoke key"
      >
        Whatever uses it stops working immediately. A revoked key cannot be turned on again.
      </ConfirmDialog>
      {asking?.what === "replace" && (
        <ReplaceKey
          k={asking.key}
          onClose={(replaced) => {
            setAsking(null);
            if (replaced) onReplaced?.();
          }}
        />
      )}
    </>
  );
}

/** The key, once: only "I have copied it" closes this. */
function KeyMade({ name, secret, onClose }: { name: string; secret: string; onClose: () => void }) {
  const real = isLive();
  const address = apiAddress();
  const line = address && `curl -H "Authorization: Bearer $LOCKSMITH_API_KEY" \\\n  ${address}/v1/api-keys/current`;
  return (
    <Modal onClose={onClose} wide locked>
      <ModalHeader icon={<KeyRound />}>
        <ModalTitle>Copy the key for {name}</ModalTitle>
        <ModalDescription>
          It is shown once and cannot be retrieved again. Keep it in a secret store, never in code.
        </ModalDescription>
      </ModalHeader>
      <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-4">
        {/* Blocked in Session Replay: the API key. */}
        <InputGroup data-sentry-block>
          <InputGroupInput readOnly aria-label={`API key for ${name}`} className="font-mono text-xs" value={secret} />
          <InputGroupAddon align="inline-end">
            <CopyButton value={real ? secret : ""} label="API key" disabled={!real} />
          </InputGroupAddon>
        </InputGroup>
        {line && (
          <>
            <p className="m-0">
              Put it in <code>LOCKSMITH_API_KEY</code>, then check that it works:
            </p>
            <CodeBlock size="sm">
              <CodeBlockContent language="bash">{line}</CodeBlockContent>
              <CodeBlockActions>
                <CodeBlockCopyButton value={line} />
              </CodeBlockActions>
            </CodeBlock>
          </>
        )}
      </ModalBody>
      <ModalFooter>
        <Button type="button" onClick={onClose}>
          I have copied it
        </Button>
      </ModalFooter>
    </Modal>
  );
}

const SAMPLE_KEY = "lsuk_sample_not_a_real_key";

function ReplaceKey({ k, onClose }: { k: ApiKeyView; onClose: (replaced: boolean) => void }) {
  const [hours, setHours] = useState(24);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  if (secret !== null) return <KeyMade name={k.name} secret={secret} onClose={() => onClose(true)} />;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setBusy(true);
    setError(null);
    try {
      setSecret(isLive() ? (await withFreshCode(() => replaceApiKey(k.id, hours))).key : SAMPLE_KEY);
    } catch (err) {
      setError(messageOf(err));
    }
    setBusy(false);
  };
  return (
    <Modal onClose={() => !busy && onClose(false)}>
      <form className="contents" aria-label="Replace API key" noValidate onSubmit={(e) => void submit(e)}>
        <ModalHeader>
          <ModalTitle>Replace {k.name}</ModalTitle>
          <ModalDescription>Makes a new key with the same access, for the same length of time.</ModalDescription>
        </ModalHeader>
        <ModalBody>
          <Field data-invalid={!!error}>
            <FieldLabel id="api-key-overlap">The old key works for</FieldLabel>
            <ToggleGroup
              type="single"
              value={String(hours)}
              onValueChange={(v) => v && setHours(Number(v))}
              aria-labelledby="api-key-overlap"
              className="w-full"
            >
              {OVERLAP.map(([h, label]) => (
                <ToggleGroupItem key={h} value={String(h)} className="flex-1 px-2">
                  {label}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            {error ? (
              <FieldError>{error}</FieldError>
            ) : (
              <FieldDescription>Time to put the new key everywhere the old one is used.</FieldDescription>
            )}
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" disabled={busy} onClick={() => onClose(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "Replacing…" : "Replace key"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function NewApiKey({ rules, onClose }: { rules: ApiKeyRules; onClose: (made: boolean) => void }) {
  const [name, setName] = useState("");
  const [days, setDays] = useState(Math.min(90, rules.max_days));
  const [cidrs, setCidrs] = useState<string[]>([]);
  const [everywhere, setEverywhere] = useState(true);
  const [chosen, setChosen] = useState<string[]>([]);
  const [levels, setLevels] = useState<Record<string, string>>({ projects: "view", secrets: "view" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const trimmed = name.trim();
  if (secret !== null) return <KeyMade name={trimmed} secret={secret} onClose={() => onClose(true)} />;

  const areas = AREAS.filter((a) => everywhere || !a.workspace);
  const access = Object.fromEntries(
    areas.map((a) => [a.area, levels[a.area] ?? "none"] as const).filter(([, l]) => l !== "none"),
  );
  const someAccess = Object.keys(access).length > 0;
  const somewhere = everywhere || chosen.length > 0;
  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      const made = isLive()
        ? await withFreshCode(() =>
            createApiKey({
              name: trimmed,
              access,
              all_projects: everywhere,
              project_ids: everywhere ? [] : chosen.flatMap((p) => projectIdOf(p) ?? []),
              allowed_cidrs: cidrs,
              expires_in_days: days,
            }),
          )
        : { key: SAMPLE_KEY };
      setSecret(made.key);
    } catch (e) {
      setError(messageOf(e));
    }
    setBusy(false);
  };
  return (
    <Modal onClose={() => !busy && onClose(false)} wide>
      <FormSteps
        label="New API key"
        header={
          <>
            <ModalTitle>New API key</ModalTitle>
            <ModalDescription>
              For your own scripts and tools. It acts as you, never does more than you may, and never reads a secret's
              value.
            </ModalDescription>
          </>
        }
        submit="Create key"
        busy={busy}
        busyLabel="Creating…"
        error={error}
        onSubmit={() => void create()}
        steps={[
          {
            name: "Details",
            check: () => !!trimmed,
            body: (tried) => (
              <>
                <Field data-invalid={tried && !trimmed}>
                  <FieldLabel required htmlFor="api-key-name">
                    Name
                  </FieldLabel>
                  <Input
                    id="api-key-name"
                    value={name}
                    autoFocus
                    aria-required
                    maxLength={100}
                    autoComplete="off"
                    placeholder="Backup script on my laptop"
                    aria-invalid={tried && !trimmed}
                    onChange={(e) => setName(e.target.value)}
                  />
                  {tried && !trimmed && <FieldError>Give the key a name.</FieldError>}
                </Field>
                <Field>
                  <FieldLabel id="api-key-days">Expires in</FieldLabel>
                  <ToggleGroup
                    type="single"
                    value={String(days)}
                    onValueChange={(v) => v && setDays(Number(v))}
                    aria-labelledby="api-key-days"
                    className="w-full flex-wrap"
                  >
                    {rules.max_days_presets
                      .filter((d) => d <= rules.max_days)
                      .map((d) => (
                        <ToggleGroupItem key={d} value={String(d)} className="min-w-fit flex-1 px-2">
                          {lasts(d)}
                        </ToggleGroupItem>
                      ))}
                  </ToggleGroup>
                </Field>
                <TagsInput
                  label="IP allow-list"
                  value={cidrs}
                  onChange={setCidrs}
                  mono
                  placeholder="203.0.113.0/24"
                  validate={(v) => (cidrs.length >= 20 ? "At most 20 addresses or ranges." : cidrProblem(v))}
                  help="The key works only from these addresses or ranges. Leave empty to allow any."
                />
              </>
            ),
          },
          {
            name: "Projects",
            check: () => somewhere,
            body: (tried) => (
              <Field data-invalid={tried && !somewhere}>
                <FieldLabel id="api-key-places">Works in</FieldLabel>
                <ToggleGroup
                  type="single"
                  value={everywhere ? "all" : "some"}
                  onValueChange={(v) => v && setEverywhere(v === "all")}
                  aria-labelledby="api-key-places"
                  className="w-full"
                >
                  <ToggleGroupItem value="all" className="flex-1">
                    All my projects
                  </ToggleGroupItem>
                  <ToggleGroupItem value="some" className="flex-1">
                    Chosen projects
                  </ToggleGroupItem>
                </ToggleGroup>
                {everywhere ? (
                  <FieldDescription>Every project you can open, new ones included.</FieldDescription>
                ) : (
                  <div className="grid max-h-64 gap-2 overflow-y-auto" role="group" aria-label="Projects">
                    {projects.map((p) => (
                      <label key={p.id} className="flex items-center gap-2 text-sm">
                        <Checkbox
                          checked={chosen.includes(p.id)}
                          onCheckedChange={() =>
                            setChosen((had) => (had.includes(p.id) ? had.filter((x) => x !== p.id) : [...had, p.id]))
                          }
                        />
                        {p.id}
                      </label>
                    ))}
                  </div>
                )}
                {tried && !somewhere && <FieldError>Choose at least one project.</FieldError>}
              </Field>
            ),
          },
          {
            name: "Access",
            check: () => someAccess,
            body: (tried) => (
              <Field data-invalid={tried && !someAccess}>
                <ul
                  aria-label="What the key may do"
                  className="m-0 list-none divide-y divide-border rounded-lg border border-border p-0"
                >
                  {areas.map((a) => (
                    <li key={a.area} className="flex items-center justify-between gap-3 px-3 py-1.5 text-sm">
                      <span>{a.title}</span>
                      <Select
                        value={levels[a.area] ?? "none"}
                        onValueChange={(v) => setLevels((had) => ({ ...had, [a.area]: v }))}
                      >
                        <SelectTrigger aria-label={`${a.title} access`} className="w-[170px]">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {a.levels.map((l) => (
                            <SelectItem key={l} value={l}>
                              {LEVEL[l]}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </li>
                  ))}
                </ul>
                {tried && !someAccess ? (
                  <FieldError>Give the key access to at least one area.</FieldError>
                ) : (
                  !everywhere && (
                    <FieldDescription>
                      The other areas (agents, users and the audit log) cover the whole workspace, so they need a key
                      for all your projects.
                    </FieldDescription>
                  )
                )}
              </Field>
            ),
          },
        ]}
      />
    </Modal>
  );
}

/** The list and the workspace's rules, read together; `absent` on an API older than this console. */
function useKeys(all: boolean) {
  const live = isLive();
  const [items, setItems] = useState<ApiKeyView[] | null>(live ? null : SAMPLE);
  const [rules, setRules] = useState<ApiKeyRules | null>(live ? null : SAMPLE_RULES);
  const [next, setNext] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [absent, setAbsent] = useState(false);
  const load = useCallback(() => {
    if (!live) return;
    setFailed(null);
    Promise.all([apiKeys(all, null), apiKeyRules()]).then(
      ([page, r]) => {
        setItems(page.items);
        setNext(page.next);
        setRules(r);
      },
      (e: unknown) => {
        if ((e as { status?: number }).status === 404) setAbsent(true);
        else setFailed(messageOf(e));
      },
    );
  }, [live, all]);
  useEffect(load, [load]);
  const more = () => {
    if (next === null) return;
    apiKeys(all, next).then(
      (page) => {
        setItems((had) => [...(had ?? []), ...page.items]);
        setNext(page.next);
      },
      (e: unknown) => warn(messageOf(e)),
    );
  };
  const revoked = (id: string) =>
    setItems((had) => (had ?? []).map((k) => (k.id === id ? { ...k, state: "revoked" } : k)));
  return { items, rules, setRules, next, more, failed, absent, load, revoked };
}

const Failed = ({ why, retry }: { why: string; retry: () => void }) => (
  <EmptyState
    kind="error"
    size="compact"
    title="The API keys did not load"
    action={
      <Button variant="outline" type="button" onClick={retry}>
        Try again
      </Button>
    }
  >
    {why}
  </EmptyState>
);
const More = ({ next, more }: { next: string | null; more: () => void }) =>
  next !== null && (
    <Button variant="outline" size="sm" type="button" className="mt-3" onClick={more}>
      Show more
    </Button>
  );

/** User settings > API keys: the signed-in user's keys in the workspace on screen. */
export function MyApiKeys({ say }: { say: (note: string) => void }) {
  const { items, rules, next, more, failed, absent, load, revoked } = useKeys(false);
  const [making, setMaking] = useState(false);
  if (absent) return null;
  const off = rules !== null && !rules.enabled;
  return (
    <Card variant="panel" className="panel block mb-4" role="region" aria-labelledby="my-api-keys">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="my-api-keys">API keys</h2>
          <p className="text-muted-foreground">
            {off
              ? "API keys of users are turned off in this workspace. Yours do not work until an admin turns them on."
              : "For scripts and tools that call the Locksmith API as you, in this workspace."}
          </p>
        </div>
        {rules?.enabled && (
          <Button variant="outline" type="button" onClick={() => setMaking(true)}>
            New API key
          </Button>
        )}
      </div>
      <div className="mt-3">
        {failed !== null ? (
          <Failed why={failed} retry={load} />
        ) : (
          <>
            <KeyTable
              items={items}
              onRevoked={revoked}
              onReplaced={load}
              say={say}
              empty={<EmptyState kind="no-results" title="You have no API keys" />}
            />
            <More next={next} more={more} />
          </>
        )}
      </div>
      {making && rules && (
        <NewApiKey
          rules={rules}
          onClose={(made) => {
            setMaking(false);
            if (made) load();
          }}
        />
      )}
    </Card>
  );
}

/** Administration > API keys: every user's keys and the workspace's rules for them. */
export function WorkspaceApiKeys({ say }: { say: (note: string) => void }) {
  const { items, rules, setRules, next, more, failed, absent, load, revoked } = useKeys(true);
  const [stopping, setStopping] = useState(false);
  const [saving, setSaving] = useState(false);
  const save = async (change: { enabled?: boolean; max_days?: number }, note: string) => {
    setStopping(false);
    setSaving(true);
    try {
      const now = isLive()
        ? await withFreshCode(() => setApiKeyRules(change))
        : { ...(rules ?? SAMPLE_RULES), ...change };
      setRules(now);
      say(note);
    } catch (e) {
      warn(messageOf(e));
    }
    setSaving(false);
  };
  return (
    <section>
      <Head title="API keys" />
      {absent ? (
        <EmptyState size="compact" icon={<KeyRound />} title="API keys are not on this server">
          Update the server to use them.
        </EmptyState>
      ) : failed !== null ? (
        <Failed why={failed} retry={load} />
      ) : (
        <>
          <Card variant="panel" className="panel block mb-4" role="region" aria-label="Rules for API keys">
            <SettingRow
              title="API keys of users"
              about="Users can make keys that call the Locksmith API as them. Off stops every key until it is on again."
            >
              <Switch
                label="Let users have API keys"
                checked={rules?.enabled ?? false}
                disabled={rules === null || saving}
                onChange={(on) => (on ? void save({ enabled: true }, "API keys are on") : setStopping(true))}
              />
            </SettingRow>
            <SettingRow title="Longest expiry" about="For new keys. Keys made already keep their end.">
              <Select
                value={rules ? String(rules.max_days) : ""}
                disabled={rules === null || saving}
                onValueChange={(v) => void save({ max_days: Number(v) }, `New keys last at most ${lasts(Number(v))}`)}
              >
                <SelectTrigger aria-label="Longest expiry" className="w-[130px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(rules?.max_days_presets ?? []).map((d) => (
                    <SelectItem key={d} value={String(d)}>
                      {lasts(d)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </SettingRow>
          </Card>
          <KeyTable
            everyone
            items={items}
            onRevoked={revoked}
            say={say}
            empty={
              <EmptyState size="compact" icon={<KeyRound />} title="No API keys yet">
                Users make their own under User settings.
              </EmptyState>
            }
          />
          <More next={next} more={more} />
        </>
      )}
      <ConfirmDialog
        danger
        open={stopping}
        onClose={() => setStopping(false)}
        onConfirm={() => save({ enabled: false }, "API keys are off")}
        title="Turn off API keys?"
        confirmLabel="Turn off"
      >
        Every user's key stops working immediately, and no new one can be made. Turning this on again brings back the
        keys that have not ended.
      </ConfirmDialog>
    </section>
  );
}
