// Giving users and agents access, from any page.
import { memberName, members, projects, type Agent, type AgentScopeGrant, type PersonGrant } from "./data";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { DAY, HOUR, NOW, agentLogoOf, plural } from "./kit";
import { Badge } from "@locksmith-hq/ui/badge";
import { Bot, ShieldCheck, User, X } from "lucide-react";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { Button } from "@locksmith-hq/ui/button";
import {
  TargetPicker,
  TargetRow,
  describe,
  everyWord,
  targetFrom,
  touchesProduction,
  type Target,
} from "./TargetPicker";
import type { GrantsDb } from "./Grants";
import { useEffect, useRef, useState } from "react";
import { AGENT_TYPE } from "./agentName";
import { send } from "./live";
import { Modal, ModalDescription, ModalTitle } from "./Modal";
import { FormSteps } from "./FormSteps";
import { DocsLink } from "./docs";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { ChoiceCards } from "./ChoiceCards";
import { Input } from "@locksmith-hq/ui/input";

/** Who Give access can choose: a workspace user, or an agent. */
interface Recipient {
  value: string;
  kind: "user" | "agent";
  /** The member's email, or the agent's name. */
  id: string;
  title: string;
  sub: string;
  /** A user's picture; without one their initials show. */
  avatar?: string;
  agent?: Agent;
}

/** A user or an agent as one row: its picture, name, a line under it and what kind it is. */
function RecipientRow({ r }: { r: Recipient }) {
  const p = r.agent?.profile;
  return (
    <>
      {r.kind === "user" ? (
        <PictureAvatar name={r.title} src={r.avatar} />
      ) : (
        <AgentLogo logo={agentLogoOf(r.agent)} name={r.id} type={p?.type ?? "agent_identity"} size={32} />
      )}
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="truncate font-semibold text-foreground">{r.title}</span>
        <span className="small truncate font-normal text-muted-foreground">{r.sub}</span>
      </span>
      <TypeBadge kind={r.kind} />
    </>
  );
}

/** Whether a row is a user or an agent, so the two never look alike in one list. */
function TypeBadge({ kind }: { kind: "user" | "agent" }) {
  return kind === "user" ? (
    <Badge variant="secondary">
      <User />
      User
    </Badge>
  ) : (
    <Badge data-by="agent">
      <Bot />
      Agent
    </Badge>
  );
}

/** A picked user, agent or target as one row, with a way to take it out again. */
export function Picked({
  children,
  onRemove,
  label,
}: {
  children: React.ReactNode;
  onRemove: () => void;
  label: string;
}) {
  return (
    <Item variant="outline" size="sm" className="flex-nowrap gap-3 px-3 py-2">
      {children}
      <ItemActions>
        <Button type="button" variant="ghost" size="icon-sm" onClick={onRemove} aria-label={label}>
          <X />
        </Button>
      </ItemActions>
    </Item>
  );
}

/** How long what is given lasts. A user's access defaults to until removed, an agent's to 7 days. */
export const LASTS: [label: string, secs: number | null][] = [
  ["1 hour", HOUR],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["90 days", 90 * DAY],
  ["Until removed", null],
];
export const LASTS_AGENT = 2;
const LASTS_USER = 5;

/** "Lea Park", "Lea Park and Sam Ito", "3 users". */
function namesOr(names: string[], noun: string) {
  if (names.length === 1) return names[0]!;
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return plural(names.length, noun);
}

/** "a, b and c". */
const listed = (parts: string[]) =>
  parts.length <= 1 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;

/** What one Give access will do, in one sentence, before anything is given. */
function summary(
  users: string[],
  agents: string[],
  targets: Target[],
  canWrite: boolean,
): { line: string; grants: number; later: boolean; production: boolean } {
  // Names while they are few and of one kind; counts once users and agents are mixed.
  const mixed = users.length > 0 && agents.length > 0;
  const part = (names: string[], noun: string) =>
    names.length === 0 ? "" : mixed && names.length > 1 ? plural(names.length, noun) : namesOr(names, noun);
  const who = listed(
    [
      part(users.map(memberName), "user"),
      part(
        agents.map((a) => agentLabel(a).name),
        "agent",
      ),
    ].filter(Boolean),
  );
  const keys = targets.filter((t) => t.secret);
  const scopes = targets.filter((t) => !t.secret);
  const what =
    targets.length <= 3
      ? listed(targets.map(describe))
      : listed([...(keys.length ? [plural(keys.length, "key")] : []), ...scopes.map(describe)].slice(0, 4)) +
        (scopes.length > 3 ? ` and ${plural(scopes.length - 3, "more environment")}` : "");
  const verb = users.length && canWrite ? (agents.length ? "use (the users also change)" : "use and change") : "use";
  return {
    line: `${who} will be able to ${verb} ${what}.`,
    grants: (users.length + agents.length) * targets.length,
    later: scopes.length > 0,
    production: targets.some(touchesProduction),
  };
}

/**
 * Give access to any mix of users and agents, on any mix of keys, whole environments and whole projects, in one
 * call (PK-1). A whole environment or project includes secrets added later. A user's agents follow the user; an agent
 * here is an agent identity (whose grants are all it can use).
 */
export function GiveAccess({
  open,
  onClose,
  db,
  start,
  first = [],
  onGiven,
}: {
  open: boolean;
  onClose: () => void;
  db: GrantsDb;
  start: "person" | "agent";
  /** What is chosen when it opens, such as `key:<secret id>`. Read once. */
  first?: string[];
  onGiven: (given: { people: PersonGrant[]; scopes: AgentScopeGrant[] }) => void;
}) {
  // Not `autoFocus`: a second search list on the page takes the focus for itself as it draws its first row.
  const search = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => search.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, [open]);
  const services = db.agents.filter((a) => a.profile?.type !== "person");
  const recipients: Recipient[] = [
    ...members
      .filter((m) => !m.invited && m.email)
      .map((m): Recipient => ({
        value: `person:${m.email}`,
        kind: "user",
        id: m.email,
        title: m.name || m.email,
        sub: m.name ? `${m.email} · ${m.role}` : m.role,
        avatar: m.avatar,
      })),
    ...(services.length ? services : db.agents).map((a): Recipient => ({
      value: `agent:${a.name}`,
      kind: "agent",
      id: a.name,
      title: agentLabel(a.name).name,
      sub:
        a.profile?.type === "person"
          ? `${AGENT_TYPE.person}${a.profile.person?.email ? ` · ${a.profile.person.email}` : ""}`
          : `Agent identity${a.description ? ` · ${a.description}` : ""}`,
      agent: a,
    })),
  ];
  // The Users tab opens on users; the Agents tab on everyone.
  const [picked, setShow] = useState<"all" | "user" | "agent" | null>(null);
  const show = picked ?? (start === "person" ? "user" : "all");
  const [who, setWho] = useState<string[]>([]);
  const [what, setWhat] = useState<string[]>(first);
  const [canWrite, setCanWrite] = useState(false);
  const [expiry, setExpiry] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chosen = who.flatMap((v) => recipients.find((r) => r.value === v) ?? []);
  const users = chosen.filter((r) => r.kind === "user").map((r) => r.id);
  const agents = chosen.filter((r) => r.kind === "agent").map((r) => r.id);
  const targets = what.flatMap((v) => targetFrom(v, db.secrets) ?? []);
  // A user's own agent follows the user: it takes keys only.
  const followers = chosen.filter((r) => r.agent?.profile?.type === "person");
  const blocked = followers.length > 0 && targets.some((t) => !t.secret);
  const pickExpiry = expiry ?? (agents.length ? LASTS_AGENT : LASTS_USER);
  const toggle = (set: React.Dispatch<React.SetStateAction<string[]>>, v: string) =>
    set((xs) => (xs.includes(v) ? xs.filter((x) => x !== v) : [...xs, v]));
  const close = () => {
    if (busy) return;
    setError(null);
    setWhat([]);
    setWho([]);
    setShow(null);
    setExpiry(null);
    setCanWrite(false);
    setReason("");
    onClose();
  };
  const sum = chosen.length && targets.length ? summary(users, agents, targets, canWrite) : null;
  const give = (e: React.FormEvent) => {
    e.preventDefault();
    if (!sum || blocked) return;
    const secs = LASTS[pickExpiry]?.[1] ?? null;
    const expires = secs === null ? null : NOW + secs;
    const input = {
      users,
      agents,
      targets: targets.map((t) => ({ project: t.project, env: t.env, secret: t.secret?.id ?? null })),
      canWrite,
      expires,
      reason: reason.trim(),
    };
    setBusy(true);
    setError(null);
    send((w) => w.giveMany(input))
      .then((done) => {
        // On sample data nothing answers: show what the API would have made.
        const given = done ?? {
          people: users.flatMap((u) =>
            input.targets.map((t, i): PersonGrant => ({
              id: `local-${Date.now()}-${u}-${i}`,
              who: u,
              group: false,
              ...t,
              canWrite,
              expires,
              given: NOW,
              canManage: true,
            })),
          ),
          agentKeys: agents.flatMap((a) =>
            input.targets.flatMap((t) => (t.secret ? [{ secret: t.secret, agent: a, expires }] : [])),
          ),
          scopes: agents.flatMap((a) =>
            input.targets.flatMap((t, i): AgentScopeGrant[] =>
              t.secret
                ? []
                : [
                    {
                      id: `local-${Date.now()}-${a}-${i}`,
                      agent: a,
                      project: t.project,
                      env: t.env,
                      expires,
                      given: NOW,
                      includesRestricted: true,
                    },
                  ],
            ),
          ),
          unchanged: 0,
        };
        if (given.agentKeys.length)
          db.setSecrets((ss) =>
            ss.map((s) => {
              const add = given.agentKeys.filter(
                (k) => k.secret === s.id && !s.grants.some((g) => g.agent === k.agent),
              );
              return add.length
                ? {
                    ...s,
                    grants: [
                      ...s.grants,
                      ...add.map((k) => ({ agent: k.agent, expires: k.expires, mode: "relay" as const, given: NOW })),
                    ],
                  }
                : s;
            }),
          );
        onGiven({ people: given.people, scopes: given.scopes });
        db.say(`Access given: ${plural(sum.grants, "grant")}`);
        setBusy(false);
        close();
      })
      .catch((err: Error) => {
        setBusy(false);
        setError(err.message);
      });
  };
  const shownRecipients = recipients.filter((r) => (show === "all" || r.kind === show) && !who.includes(r.value));
  const userRows = shownRecipients.filter((r) => r.kind === "user");
  const agentRows = shownRecipients.filter((r) => r.kind === "agent");
  if (!open) return null;
  return (
    <Modal onClose={close} wide>
      <FormSteps
        label="Give access"
        header={
          <>
            <ModalTitle>Give access</ModalTitle>
            <ModalDescription>
              Nobody is handed a value: users see the key, and agents use it through Locksmith.
            </ModalDescription>
            <DocsLink topic="grants" />
          </>
        }
        submit="Give access"
        busy={busy}
        error={error}
        onSubmit={give}
        steps={[
          {
            name: "Who",
            check: () => chosen.length > 0,
            body: (tried) => (
              <Field>
                <div className="flex items-center justify-between gap-3">
                  <FieldLabel required id="give-who">
                    Who{chosen.length > 0 && ` (${chosen.length})`}
                  </FieldLabel>
                  <ToggleGroup
                    type="single"
                    value={show}
                    onValueChange={(v) => v && setShow(v as typeof show)}
                    aria-label="Show"
                    size="sm"
                  >
                    <ToggleGroupItem value="all">All</ToggleGroupItem>
                    <ToggleGroupItem value="user">Users</ToggleGroupItem>
                    <ToggleGroupItem value="agent">Agents</ToggleGroupItem>
                  </ToggleGroup>
                </div>
                {chosen.length > 0 && (
                  <div
                    className="grid max-h-28 gap-1.5 overflow-y-auto"
                    aria-label="Chosen users and agents"
                    role="list"
                  >
                    {chosen.map((r) => (
                      <div role="listitem" key={r.value}>
                        <Picked label={`Remove ${r.title}`} onRemove={() => toggle(setWho, r.value)}>
                          <RecipientRow r={r} />
                        </Picked>
                      </div>
                    ))}
                  </div>
                )}
                <Command
                  label="Search users and agents"
                  filter={everyWord}
                  className="h-auto rounded-md border shadow-none"
                >
                  <CommandInput aria-required ref={search} placeholder="Search users and agents" />
                  <CommandList className="max-h-52">
                    <CommandEmpty>No user or agent matches.</CommandEmpty>
                    {userRows.length > 0 && (
                      <CommandGroup heading="Users">
                        {userRows.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "user"]}
                            onSelect={() => toggle(setWho, r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                    {agentRows.length > 0 && (
                      <CommandGroup heading="Agents">
                        {agentRows.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "agent"]}
                            onSelect={() => toggle(setWho, r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                  </CommandList>
                </Command>
                {tried && chosen.length === 0 && <FieldError>Pick a user or an agent.</FieldError>}
              </Field>
            ),
          },
          {
            name: "Access",
            check: () => targets.length > 0 && !blocked,
            body: (tried) => (
              <>
                <Field>
                  <FieldLabel required id="give-what">
                    Access to{targets.length > 0 && ` (${targets.length})`}
                  </FieldLabel>
                  {targets.length > 0 && (
                    <div
                      className="grid max-h-28 gap-1.5 overflow-y-auto"
                      aria-label="Chosen keys, environments and projects"
                      role="list"
                    >
                      {targets.map((t) => (
                        <div role="listitem" key={t.value}>
                          <Picked label={`Remove ${describe(t)}`} onRemove={() => toggle(setWhat, t.value)}>
                            <TargetRow t={t} />
                          </Picked>
                        </div>
                      ))}
                    </div>
                  )}
                  <TargetPicker
                    among={projects}
                    secrets={db.secrets}
                    picked={what}
                    onPick={(v) => toggle(setWhat, v)}
                    required
                    listClass="max-h-40"
                  />
                  {tried && targets.length === 0 && <FieldError>Pick a key, an environment or a project.</FieldError>}
                  {targets.some((t) => !t.secret) && (
                    <FieldDescription>
                      Whole environments and projects stay current: secrets added later are included, and for a project,
                      new environments too.
                    </FieldDescription>
                  )}
                </Field>

                {blocked && (
                  <Alert variant="destructive">
                    <AlertDescription>
                      {listed(followers.map((r) => r.title))} {followers.length === 1 ? "follows" : "follow"} the user
                      who connected {followers.length === 1 ? "it" : "them"}, so{" "}
                      {followers.length === 1 ? "it takes" : "they take"} keys only. Give that user the environment or
                      project instead.
                    </AlertDescription>
                  </Alert>
                )}
              </>
            ),
          },
          {
            name: "Terms",
            body: (
              <>
                {users.length > 0 && targets.length > 0 && (
                  <FieldSet>
                    <FieldLegend variant="label">Users can</FieldLegend>
                    <ChoiceCards
                      id="give-can"
                      label="Users can"
                      className="grid-cols-2"
                      value={canWrite ? "write" : "use"}
                      onChange={(v) => setCanWrite(v === "write")}
                      options={[
                        { id: "use", title: "Use", about: "See the key; their agents use it." },
                        { id: "write", title: "Use and change", about: "Also save new versions." },
                      ]}
                    />
                  </FieldSet>
                )}

                {sum && (
                  <Field>
                    <FieldLabel id="give-lasts">Lasts for</FieldLabel>
                    <ToggleGroup
                      type="single"
                      value={String(pickExpiry)}
                      onValueChange={(v) => v && setExpiry(Number(v))}
                      aria-labelledby="give-lasts"
                      className="w-full flex-wrap"
                    >
                      {LASTS.map(([l], i) => (
                        <ToggleGroupItem key={l} value={String(i)} className="min-w-fit flex-1 px-2">
                          {l}
                        </ToggleGroupItem>
                      ))}
                    </ToggleGroup>
                    {agents.length > 0 && LASTS[pickExpiry]?.[1] === null && (
                      <FieldDescription>
                        An agent identity's grant with no end lasts 6 months while the workspace policy for agent
                        identity grants is on.
                      </FieldDescription>
                    )}
                  </Field>
                )}

                {sum && (
                  <Field>
                    <FieldLabel htmlFor="give-reason">Reason</FieldLabel>
                    <Input
                      id="give-reason"
                      value={reason}
                      maxLength={256}
                      placeholder="Kept with each grant"
                      onChange={(e) => setReason(e.target.value)}
                    />
                  </Field>
                )}

                {sum && !blocked && (
                  <Alert>
                    <ShieldCheck />
                    <AlertTitle>{plural(sum.grants, "grant")} to give</AlertTitle>
                    <AlertDescription>
                      {[
                        sum.line,
                        sum.later && "Secrets added later to these environments and projects are included.",
                        sum.production && "This includes production.",
                        users.length > 0 && "The users' agents follow their access.",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                    </AlertDescription>
                  </Alert>
                )}
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}
