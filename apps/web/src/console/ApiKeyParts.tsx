// The parts an API key's pages share: its table, its places and levels.
import {
  Ban,
  Bot,
  CalendarDays,
  Eye,
  FolderKey,
  KeyRound,
  PencilLine,
  ScrollText,
  Settings2,
  SquarePen,
  Users,
  type LucideIcon,
} from "lucide-react";
import { DAY, NOW, When, warn } from "./kit";
import { emailOfUser, isLive, projectNameOf, revokeApiKey, type ApiKeyRules, type ApiKeyView } from "./live";
import { useId, useState } from "react";
import { withFreshCode } from "./stepUp";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { localDate } from "./time";
import { ReplaceKey, State } from "./ApiKeys";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { apiAddress } from "./agentLogin";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Calendar } from "@locksmith-hq/ui/calendar";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { projects } from "./data";
import { Checkbox } from "@locksmith-hq/ui/checkbox";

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
export const OVERLAP: [hours: number, label: string][] = [
  [0, "Ends now"],
  [24, "1 day"],
  [168, "7 days"],
];
export const lasts = (days: number) => (days === 365 ? "1 year" : `${days} days`);
export const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const ago = (days: number) => new Date((NOW - days * DAY) * 1000).toISOString();

/** The levels of a key in one line: "Secrets: change". */
export const accessText = (k: Pick<ApiKeyView, "access">) =>
  AREAS.filter((a) => (k.access[a.area] ?? "none") !== "none")
    .map((a) => `${a.title}: ${(LEVEL[k.access[a.area]!] ?? k.access[a.area]!).toLowerCase()}`)
    .join(", ") || "No access";
export const placesText = (k: Pick<ApiKeyView, "all_projects" | "project_ids">) =>
  k.all_projects
    ? "All projects"
    : k.project_ids.map((id) => projectNameOf(id) ?? "A project you cannot open").join(", ") || "No project left";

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
