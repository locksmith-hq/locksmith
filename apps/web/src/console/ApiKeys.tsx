/**
 * API keys of users: a user's own on User settings (`MyApiKeys`), and everyone's with the workspace's rules on
 * Administration > API keys (`WorkspaceApiKeys`). A key's text is in the answer that makes it and nowhere else, so it is
 * shown once, in a window that only "I have copied it" closes. The keys of a service account are in
 * `ServiceAccountApi.tsx`, from the same parts.
 */
import { Button } from "@locksmith-hq/ui/button";
import { Calendar } from "@locksmith-hq/ui/calendar";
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
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import {
  Ban,
  Bot,
  CalendarDays,
  Eye,
  FolderKey,
  KeyRound,
  type LucideIcon,
  PencilLine,
  ScrollText,
  Settings2,
  SquarePen,
  Users,
} from "lucide-react";
import { useCallback, useEffect, useId, useState } from "react";
import { apiAddress } from "./agentLogin";
import { projects } from "./data";
import { FormSteps } from "./FormSteps";
import { DAY, Head, NOW, Switch, When, warn } from "./kit";
import {
  type ApiKeyRules,
  type ApiKeyRulesChange,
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

/**
 * What a key may be given: each area, what each level the API takes for it allows, and whether it covers the whole
 * workspace. The levels stand in one order, so that the same level is in the same column of every row.
 */
const AREAS: { area: string; title: string; icon: LucideIcon; levels: Record<string, string>; workspace?: boolean }[] =
  [
    {
      area: "projects",
      title: "Projects",
      icon: FolderKey,
      levels: {
        none: "Not visible",
        view: "See projects and environments",
        change: "Create, rename and delete them too",
      },
    },
    {
      area: "secrets",
      title: "Secrets",
      icon: KeyRound,
      levels: {
        none: "Not visible",
        view: "See names, versions and dates",
        change: "See them and save new values",
        change_only: "Save new values, see nothing",
      },
    },
    {
      area: "agent_access",
      title: "Agent access",
      icon: Bot,
      levels: {
        none: "Not visible",
        view: "See what agents may use",
        change: "Block agents and end sessions too",
      },
      workspace: true,
    },
    {
      area: "agent_setup",
      title: "Agent setup",
      icon: Settings2,
      levels: { none: "Not visible", view: "See bindings, limits and servers" },
      workspace: true,
    },
    {
      area: "users",
      title: "Users",
      icon: Users,
      levels: { none: "Not visible", view: "See users, roles and groups" },
      workspace: true,
    },
    {
      area: "audit_log",
      title: "Audit log",
      icon: ScrollText,
      levels: { none: "Not visible", view: "Read the audit log" },
      workspace: true,
    },
  ];
const LEVEL: Record<string, string> = { none: "None", view: "View", change: "Change", change_only: "Change only" };
const LEVEL_ICON: Record<string, LucideIcon> = { none: Ban, view: Eye, change: SquarePen, change_only: PencilLine };
/** How long a replaced key goes on working. */
const OVERLAP: [hours: number, label: string][] = [
  [0, "Ends now"],
  [24, "1 day"],
  [168, "7 days"],
];
const lasts = (days: number) => (days === 365 ? "1 year" : `${days} days`);
export const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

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
  outlasting: [
    { max_days: 30, keys: 2 },
    { max_days: 60, keys: 2 },
  ],
  max_per_user: 10,
};

/** The levels of a key in one line: "Secrets: change". */
export const accessText = (k: Pick<ApiKeyView, "access">) =>
  AREAS.filter((a) => (k.access[a.area] ?? "none") !== "none")
    .map((a) => `${a.title}: ${(LEVEL[k.access[a.area]!] ?? k.access[a.area]!).toLowerCase()}`)
    .join(", ") || "No access";
export const placesText = (k: Pick<ApiKeyView, "all_projects" | "project_ids">) =>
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
export function KeyTable({
  items,
  rules = null,
  whose = "mine",
  empty,
  onRevoked,
  onReplaced,
  say,
}: {
  items: ApiKeyView[] | null;
  /** What a replacement may be given; without it nothing is replaced here. */
  rules?: ApiKeyRules | null;
  /**
   * `users`: whose key it is gets a column, and only revoking is offered, because a key's text belongs to whoever uses it.
   * `account`: a service account's keys, which all have the account's access, so only the addresses and production differ.
   */
  whose?: "mine" | "users" | "account";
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
    owner: k.service_account_id
      ? "A service account"
      : ((k.user_id && emailOfUser(k.user_id)) ?? (isLive() ? "Former user" : "tomer@acme.example")),
    access: (
      <span className="flex flex-col">
        <span>{accessText(k)}</span>
        <span className="text-muted-foreground text-xs">
          {placesText(k)}
          {k.allowed_cidrs.length > 0 && `, from ${k.allowed_cidrs.join(", ")}`}
        </span>
      </span>
    ),
    from: k.allowed_cidrs.join(", ") || "Any address",
    production: k.reads_production ? "Can read" : "No access",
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
            ...(whose === "users" || k.replaced_by || rules?.enabled === false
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
          ...(whose === "users" ? [{ key: "owner", label: "Belongs to" }] : []),
          ...(whose === "account"
            ? [
                { key: "from", label: "Allowed addresses" },
                { key: "production", label: "Production secrets" },
              ]
            : [{ key: "access", label: "Access" }]),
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
      {asking?.what === "replace" && rules && (
        <ReplaceKey
          k={asking.key}
          rules={rules}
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
export function KeyMade({
  name,
  secret,
  reads = false,
  onClose,
}: {
  name: string;
  secret: string;
  /** A service account's key, which also reads secrets for a command. */
  reads?: boolean;
  onClose: () => void;
}) {
  const real = isLive();
  const address = apiAddress();
  const run =
    reads &&
    address &&
    `export LOCKSMITH_CONTROL_PLANE_URL=${address}\nsmith run --server --project PROJECT --env ENVIRONMENT -- ./start.sh`;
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
        {run && (
          <>
            <p className="m-0">To start a command with the secrets the service account can read:</p>
            <CodeBlock size="sm">
              <CodeBlockContent language="bash">{run}</CodeBlockContent>
              <CodeBlockActions>
                <CodeBlockCopyButton value={run} />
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

/** The day a key ends, one of its own for every key: up to the longest the workspace allows. */
export function Expires({
  days,
  onChange,
  rules,
}: {
  days: number;
  onChange: (days: number) => void;
  rules: ApiKeyRules;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const now = new Date();
  const dayIn = (n: number) => new Date(now.getFullYear(), now.getMonth(), now.getDate() + n);
  const pick = (n: number) => {
    onChange(n);
    setOpen(false);
  };
  return (
    <Field>
      <FieldLabel required htmlFor={id}>
        Expiration date
      </FieldLabel>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button id={id} variant="outline" type="button" className="w-full justify-start font-normal">
            <CalendarDays aria-hidden />
            {dayIn(days).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}
            <span className="ml-auto text-muted-foreground">{days === 1 ? "in 1 day" : `in ${days} days`}</span>
          </Button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-auto" aria-label="Expiration date">
          <Calendar
            mode="single"
            required
            autoFocus
            className="mx-auto"
            weekStartsOn={1}
            defaultMonth={dayIn(days)}
            selected={dayIn(days)}
            disabled={{ before: dayIn(1), after: dayIn(rules.max_days) }}
            // Rounded, because a day on which the clocks change is not 24 hours long.
            onSelect={(day) => pick(Math.round((day.getTime() - dayIn(0).getTime()) / (DAY * 1000)))}
          />
          <div className="grid grid-cols-3 gap-1.5">
            {rules.max_days_presets
              .filter((d) => d <= rules.max_days)
              .map((d) => (
                <Button key={d} variant="outline" size="sm" type="button" onClick={() => pick(d)}>
                  {lasts(d)}
                </Button>
              ))}
          </div>
        </PopoverContent>
      </Popover>
    </Field>
  );
}

const SAMPLE_KEY = "lsuk_sample_not_a_real_key";

function ReplaceKey({
  k,
  rules,
  onClose,
}: {
  k: ApiKeyView;
  rules: ApiKeyRules;
  onClose: (replaced: boolean) => void;
}) {
  // As long as the old one had, until another day is picked.
  const had = Math.round((Date.parse(k.expires_at) - Date.parse(k.created_at)) / (DAY * 1000));
  const [days, setDays] = useState(Math.min(Math.max(had, 1), rules.max_days));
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
      setSecret(isLive() ? (await withFreshCode(() => replaceApiKey(k.id, hours, days))).key : SAMPLE_KEY);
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
          <ModalDescription>Makes a new key with the same access.</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <Expires days={days} onChange={setDays} rules={rules} />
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

/** Which projects: all of them, or the ones ticked. */
export function Places({
  everywhere,
  setEverywhere,
  chosen,
  setChosen,
  missing,
  all: [all, allHelp],
}: {
  everywhere: boolean;
  setEverywhere: (all: boolean) => void;
  chosen: string[];
  setChosen: React.Dispatch<React.SetStateAction<string[]>>;
  /** Nothing is chosen, and the form was sent. */
  missing: boolean;
  all: [label: string, help: string];
}) {
  const id = useId();
  return (
    <Field data-invalid={missing}>
      <FieldLabel id={id}>Works in</FieldLabel>
      <ToggleGroup
        type="single"
        value={everywhere ? "all" : "some"}
        onValueChange={(v) => v && setEverywhere(v === "all")}
        aria-labelledby={id}
        className="w-full"
      >
        <ToggleGroupItem value="all" className="flex-1">
          {all}
        </ToggleGroupItem>
        <ToggleGroupItem value="some" className="flex-1">
          Chosen projects
        </ToggleGroupItem>
      </ToggleGroup>
      {everywhere ? (
        <FieldDescription>{allHelp}</FieldDescription>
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
      {missing && <FieldError>Choose at least one project.</FieldError>}
    </Field>
  );
}

/** The levels to send: no closed area, and no area of the whole workspace for chosen projects. */
export const accessOf = (levels: Record<string, string>, everywhere: boolean): Record<string, string> =>
  Object.fromEntries(
    AREAS.filter((a) => everywhere || !a.workspace)
      .map((a) => [a.area, levels[a.area] ?? "none"] as const)
      .filter(([, l]) => l !== "none"),
  );

/** A level for each area, as a row of toggles. */
export function Levels({
  label,
  everywhere,
  levels,
  setLevels,
  missing = false,
}: {
  label: string;
  everywhere: boolean;
  levels: Record<string, string>;
  setLevels: React.Dispatch<React.SetStateAction<Record<string, string>>>;
  /** Everything is closed, and the form was sent. */
  missing?: boolean;
}) {
  return (
    <Field data-invalid={missing}>
      <ul aria-label={label} className="m-0 list-none divide-y divide-border rounded-lg border border-border p-0">
        {AREAS.filter((a) => everywhere || !a.workspace).map((a) => {
          const level = levels[a.area] ?? "none";
          return (
            <li key={a.area} className="flex items-center justify-between gap-4 px-3 py-2">
              <div className="flex min-w-0 items-center gap-2.5">
                <a.icon aria-hidden className="size-4 shrink-0 text-muted-foreground" />
                <div className="min-w-0">
                  <div className="text-sm font-medium">{a.title}</div>
                  <div className="text-xs text-muted-foreground">{a.levels[level]}</div>
                </div>
              </div>
              <ToggleGroup
                type="single"
                size="sm"
                value={level}
                onValueChange={(v) => v && setLevels((had) => ({ ...had, [a.area]: v }))}
                aria-label={a.title}
                // One width on every row, however many levels it has. The chosen level says its name.
                className="w-38 shrink-0 sm:w-58"
              >
                {Object.keys(a.levels).map((l) => {
                  const Icon = LEVEL_ICON[l]!;
                  return (
                    <ToggleGroupItem
                      key={l}
                      value={l}
                      aria-label={LEVEL[l]}
                      title={LEVEL[l]}
                      className="min-w-0 flex-1 px-1 sm:data-[state=on]:flex-none sm:data-[state=on]:px-2.5"
                    >
                      <Icon aria-hidden />
                      {l === level && <span className="max-sm:hidden">{LEVEL[l]}</span>}
                    </ToggleGroupItem>
                  );
                })}
              </ToggleGroup>
            </li>
          );
        })}
      </ul>
      {missing ? (
        <FieldError>Choose what it may do in at least one area.</FieldError>
      ) : (
        !everywhere && (
          <FieldDescription>
            The other areas (agents, users and the audit log) cover the whole workspace, so they need all projects.
          </FieldDescription>
        )
      )}
    </Field>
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

  const access = accessOf(levels, everywhere);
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
                <Expires days={days} onChange={setDays} rules={rules} />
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
              <Places
                everywhere={everywhere}
                setEverywhere={setEverywhere}
                chosen={chosen}
                setChosen={setChosen}
                missing={tried && !somewhere}
                all={["All my projects", "Every project you can open, new ones included."]}
              />
            ),
          },
          {
            name: "Access",
            check: () => someAccess,
            body: (tried) => (
              <Levels
                label="What the key may do"
                everywhere={everywhere}
                levels={levels}
                setLevels={setLevels}
                missing={tried && !someAccess}
              />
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

export const Failed = ({ what = "API keys", why, retry }: { what?: string; why: string; retry: () => void }) => (
  <EmptyState
    kind="error"
    size="compact"
    title={`The ${what} did not load`}
    action={
      <Button variant="outline" type="button" onClick={retry}>
        Try again
      </Button>
    }
  >
    {why}
  </EmptyState>
);
export const More = ({ next, more }: { next: string | null; more: () => void }) =>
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
              rules={rules}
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

/** What a shorter limit does to the keys that outlast it: the admin says, because ending them sooner can stop a script. */
function ShorterLimit({
  days,
  keys,
  busy,
  onSave,
  onClose,
}: {
  days: number;
  keys: number;
  busy: boolean;
  onSave: (shorten: boolean) => void;
  onClose: () => void;
}) {
  const [shorten, setShorten] = useState(false);
  return (
    <Modal onClose={() => !busy && onClose()}>
      <form
        className="contents"
        aria-label="Shorter expiry"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          onSave(shorten);
        }}
      >
        <ModalHeader>
          <ModalTitle>New keys last at most {lasts(days)}</ModalTitle>
          <ModalDescription>
            {keys === 1 ? "1 key lasts longer than that." : `${keys} keys last longer than that.`}
          </ModalDescription>
        </ModalHeader>
        <ModalBody>
          <Field>
            <FieldLabel id="api-key-existing">Existing keys</FieldLabel>
            <ToggleGroup
              type="single"
              value={shorten ? "shorten" : "keep"}
              onValueChange={(v) => v && setShorten(v === "shorten")}
              aria-labelledby="api-key-existing"
              className="w-full"
            >
              <ToggleGroupItem value="keep" className="flex-1">
                Keep their dates
              </ToggleGroupItem>
              <ToggleGroupItem value="shorten" className="flex-1">
                Shorten them
              </ToggleGroupItem>
            </ToggleGroup>
            <FieldDescription>
              {shorten
                ? `They end ${lasts(days)} after they were made, but no sooner than 7 days from now. Their users get an email.`
                : "They work until their own expiration date. A key that is replaced gets the new limit."}
            </FieldDescription>
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Administration > API keys: every user's keys and the workspace's rules for them. */
export function WorkspaceApiKeys({ say }: { say: (note: string) => void }) {
  const { items, rules, setRules, next, more, failed, absent, load, revoked } = useKeys(true);
  const [stopping, setStopping] = useState(false);
  const [saving, setSaving] = useState(false);
  /** A shorter limit that waits for what to do with the keys that outlast it. */
  const [shorter, setShorter] = useState<{ days: number; keys: number } | null>(null);
  const limit = (days: number) => {
    const keys = rules?.outlasting.find((o) => o.max_days === days)?.keys ?? 0;
    if (rules && days < rules.max_days && keys > 0) setShorter({ days, keys });
    else void save({ max_days: days }, `New keys last at most ${lasts(days)}`);
  };
  const save = async (change: ApiKeyRulesChange, note: string) => {
    setStopping(false);
    setSaving(true);
    try {
      const now = isLive()
        ? await withFreshCode(() => setApiKeyRules(change))
        : { ...(rules ?? SAMPLE_RULES), ...change };
      setRules(now);
      setShorter(null);
      if (change.shorten_existing) load();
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
            <SettingRow title="Longest expiry" about="The longest a new key may last.">
              <Select
                value={rules ? String(rules.max_days) : ""}
                disabled={rules === null || saving}
                onValueChange={(v) => limit(Number(v))}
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
            whose="users"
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
      {shorter && (
        <ShorterLimit
          {...shorter}
          busy={saving}
          onClose={() => setShorter(null)}
          onSave={(shorten) =>
            void save(
              { max_days: shorter.days, shorten_existing: shorten },
              `New keys last at most ${lasts(shorter.days)}`,
            )
          }
        />
      )}
    </section>
  );
}
