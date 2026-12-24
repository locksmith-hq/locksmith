// Agents > New agent: an agent identity made in steps. Details (name and purpose), the projects it works in, its access
// inside them, its limits (how long the access lasts, an end and an IP allow-list), a review, then its access key, shown once. Everything
// after the details can be skipped: an agent with no projects is workspace-wide, and access can be given later.
import { useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { Field, FieldContent, FieldDescription, FieldError, FieldLabel, FieldTitle } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { KeyRound } from "lucide-react";
import { SMITH_RELEASES, agentAddresses, agentLoginCommand } from "./agentLogin";
import { agentScopeGrants, projects, type Agent, type Secret } from "./data";
import { LASTS, LASTS_AGENT, Picked, TargetRow, describe, everyWord, targetFrom, type Target } from "./Grants";
import { DAY, NOW } from "./kit";
import { agentIdOf, send } from "./live";
import { FormSteps } from "./FormSteps";
import { FrameworkCode } from "./pages/mcpConnect";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

export interface NewAgentDb {
  agents: Agent[];
  secrets: Secret[];
  setAgents: React.Dispatch<React.SetStateAction<Agent[]>>;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  say: (note: string) => void;
}

/** An agent name as the API keeps it: lower case, digits and dashes. */
export const agentSlug = (raw: string) =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-");

/** How long until the agent itself ends. `"date"` is a date picked in the calendar. */
const ENDS: [label: string, days: number | null | "date"][] = [
  ["No end", null],
  ["30 days", 30],
  ["90 days", 90],
  ["1 year", 365],
  ["Pick a date", "date"],
];

/** Whether a text is an IPv6 address, as the browser's URL parser reads one. */
function isIpv6(addr: string) {
  if (!addr.includes(":") || !/^[0-9a-fA-F:.]+$/.test(addr)) return false;
  try {
    return new URL(`http://[${addr}]/`).hostname.length > 2;
  } catch {
    return false;
  }
}

/**
 * Why an IP allow-list entry is refused, or undefined when the API takes it: an IPv4 or IPv6 address, or a range
 * whose address has no bits set past its prefix (`203.0.113.0/24`, not `203.0.113.7/24`).
 */
export function cidrProblem(v: string): string | undefined {
  const bad = `${v} is not an address or a range, such as 203.0.113.0/24.`;
  const [addr = "", prefix, extra] = v.split("/");
  if (extra !== undefined) return bad;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
  if (!v4 && !isIpv6(addr)) return bad;
  if (v4 && v4.slice(1).some((o) => Number(o) > 255)) return bad;
  if (prefix === undefined) return undefined;
  const max = v4 ? 32 : 128;
  if (!/^\d{1,3}$/.test(prefix) || Number(prefix) > max) return bad;
  if (v4) {
    const n = v4.slice(1).reduce((acc, o) => acc * 256 + Number(o), 0);
    const bits = Number(prefix);
    const host = bits === 32 ? 0 : n % 2 ** (32 - bits);
    if (host !== 0) {
      const base = n - host;
      const net = [24, 16, 8, 0].map((s) => Math.floor(base / 2 ** s) % 256).join(".");
      return `${v} has host bits set: use ${net}/${bits}.`;
    }
  }
  return undefined;
}

/** `YYYY-MM-DD` of a time in seconds, in the browser's time zone. */
const day = (secs: number) => {
  const d = new Date(secs * 1000);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

/** The end of a picked day, in seconds. */
const endOfDay = (ymd: string) => Math.floor(new Date(`${ymd}T23:59:59`).getTime() / 1000);

/** What the agent ends at, in seconds, or null for no end. */
function endOf(pick: number, date: string): number | null {
  const d = ENDS[pick]?.[1] ?? null;
  if (d === null) return null;
  if (d === "date") return date ? endOfDay(date) : null;
  return NOW + d * DAY;
}

/** "14 Jan 2027". */
const longDate = (secs: number) =>
  new Date(secs * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });

/** How the agent will run, which decides what it needs. */
const RUNS = [
  ["code", "In my own code"],
  ["smith", "With the smith CLI"],
] as const;

/**
 * What connects the agent, shown once after it is made or its key is reset: for code, the two settings to paste into
 * its secret store or `.env` and the lines for its framework; for the CLI, the command and the access key it asks for.
 */
export function AgentKey({ name, secret }: { name: string; secret: string | null }) {
  const [runs, setRuns] = useState<(typeof RUNS)[number][0]>("code");
  const key = secret ?? "lse_sample_not_a_real_secret";
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-3">
      <ToggleGroup
        type="single"
        variant="outline"
        size="sm"
        value={runs}
        onValueChange={(v) => v && setRuns(v as typeof runs)}
        aria-label="How the agent runs"
      >
        {RUNS.map(([k, label]) => (
          <ToggleGroupItem key={k} value={k}>
            {label}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      {runs === "code" ? <InCode name={name} secret={key} /> : <WithSmith name={name} secret={key} real={!!secret} />}
    </div>
  );
}

function InCode({ name, secret }: { name: string; secret: string }) {
  const settings = `LOCKSMITH_AGENT_ID=${agentIdOf(name) ?? "agt_SampleOnly0000"}\nLOCKSMITH_ENROLLMENT_SECRET=${secret}`;
  return (
    <>
      <p className="m-0">
        Put these two settings where the code runs, from your secret store. The second is the agent's access key: it is
        shown once and cannot be retrieved again.
      </p>
      {/* Blocked in Session Replay: the agent's access key. */}
      <div data-sentry-block role="group" aria-label={`Settings for ${name}`}>
        <CodeBlock size="sm">
          <CodeBlockContent>{settings}</CodeBlockContent>
          <CodeBlockActions>
            <CodeBlockCopyButton value={settings} />
          </CodeBlockActions>
        </CodeBlock>
      </div>
      <FrameworkCode />
    </>
  );
}

function WithSmith({ name, secret, real }: { name: string; secret: string; real: boolean }) {
  const command = agentLoginCommand(agentAddresses());
  return (
    <>
      <p className="m-0">
        Run this on the agent's machine and paste the access key when smith asks for it. The key is shown once and
        cannot be retrieved again. In CI, put it in <code>LOCKSMITH_ENROLLMENT_SECRET</code> from your secret store
        instead.
      </p>
      <p className="muted m-0">
        No <code>smith</code> there yet? Download it for that machine's platform from a{" "}
        <a className="ls-link" href={SMITH_RELEASES} target="_blank" rel="noreferrer">
          Locksmith release
        </a>
        , check it against the release's signed <code>manifest.json</code>, and put it on the <code>PATH</code>.
      </p>
      <CodeBlock size="sm">
        <CodeBlockContent language="bash">{command}</CodeBlockContent>
        <CodeBlockActions>
          <CodeBlockCopyButton value={command} />
        </CodeBlockActions>
      </CodeBlock>
      {/* Blocked in Session Replay: the agent's access key. */}
      <InputGroup data-sentry-block>
        <InputGroupInput readOnly aria-label={`Access key for ${name}`} className="font-mono text-xs" value={secret} />
        <InputGroupAddon align="inline-end">
          <CopyButton value={real ? secret : ""} label="access key" disabled={!real} />
        </InputGroupAddon>
      </InputGroup>
    </>
  );
}

/** One line of the review: what it is, then what was chosen. */
function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-1 border-b border-border py-2.5 last:border-b-0 min-[561px]:grid-cols-[120px_minmax(0,1fr)] min-[561px]:gap-4">
      <dt className="small font-semibold text-muted-foreground">{label}</dt>
      <dd className="m-0 min-w-0 break-words">{children}</dd>
    </div>
  );
}

/** The New agent modal. `onClose` runs when it is closed, made or not. */
export function NewAgent({ db, onClose }: { db: NewAgentDb; onClose: () => void }) {
  const [rawName, setRawName] = useState("");
  const [purpose, setPurpose] = useState("");
  const [chosenProjects, setProjects] = useState<string[]>([]);
  const [what, setWhat] = useState<string[]>([]);
  const [lasts, setLasts] = useState(LASTS_AGENT);
  const [ends, setEnds] = useState(0);
  const [endDate, setEndDate] = useState("");
  const [cidrs, setCidrs] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // After Create: the agent's name and key, and a note when its access could not be given.
  const [made, setMade] = useState<{ name: string; secret: string | null; accessError: string | null } | null>(null);

  const name = agentSlug(rawName);
  const taken = db.agents.some((a) => a.name === name);
  const nameProblem = !name.replace(/-/g, "")
    ? "Give the agent a name."
    : taken
      ? `An agent named ${name} already exists.`
      : null;
  const purposeProblem = purpose.trim() ? null : "Say what the agent is for.";
  const inProject = (p: string) => chosenProjects.length === 0 || chosenProjects.includes(p);
  // Access stays inside the agent's projects: a project taken out takes its picks with it.
  const targets = what.flatMap((v) => targetFrom(v, db.secrets) ?? []).filter((t) => inProject(t.project));
  const endsAt = endOf(ends, endDate);
  const endProblem = ENDS[ends]?.[1] === "date" && !endDate ? "Pick the day the agent ends." : null;
  const lastsSecs = LASTS[lasts]?.[1] ?? null;
  // A grant never outlives its agent.
  const grantEnds = (() => {
    const g = lastsSecs === null ? null : NOW + lastsSecs;
    if (endsAt === null) return g;
    return g === null ? endsAt : Math.min(g, endsAt);
  })();

  const close = () => {
    if (busy) return;
    if (made) db.say(`Created ${made.name}`);
    onClose();
  };
  const toggle = (set: React.Dispatch<React.SetStateAction<string[]>>, v: string) =>
    set((xs) => (xs.includes(v) ? xs.filter((x) => x !== v) : [...xs, v]));

  const create = async () => {
    setBusy(true);
    setError(null);
    const description = purpose.trim();
    let secret: string | null = null;
    try {
      secret =
        (await send((r) =>
          r.createAgent(name, description, {
            expires: endsAt,
            allowedCidrs: cidrs,
          }),
        )) ?? null;
    } catch (e) {
      setBusy(false);
      setError((e as Error).message);
      return;
    }
    db.setAgents((as) => [
      { name, description, icon: "s_terminal", machine: "not enrolled yet", enrolled: NOW, lastSeen: null },
      ...as,
    ]);
    let accessError: string | null = null;
    if (targets.length) {
      const input = {
        users: [],
        agents: [name],
        targets: targets.map((t) => ({ project: t.project, env: t.env, secret: t.secret?.id ?? null })),
        canWrite: false,
        expires: grantEnds,
        reason: "",
      };
      try {
        const given = await send((w) => w.giveMany(input));
        // On sample data nothing answers: keep what the API would have made.
        const keys =
          given?.agentKeys ??
          input.targets.flatMap((t) => (t.secret ? [{ secret: t.secret, agent: name, expires: grantEnds }] : []));
        const scopes =
          given?.scopes ??
          input.targets.flatMap((t, i) =>
            t.secret
              ? []
              : [
                  {
                    id: `local-${Date.now()}-${name}-${i}`,
                    agent: name,
                    project: t.project,
                    env: t.env,
                    expires: grantEnds,
                    given: NOW,
                    includesRestricted: true,
                  },
                ],
          );
        agentScopeGrants.push(...scopes);
        if (keys.length)
          db.setSecrets((ss) =>
            ss.map((s) => {
              const add = keys.filter((k) => k.secret === s.id && !s.grants.some((g) => g.agent === k.agent));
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
      } catch (e) {
        accessError = (e as Error).message;
      }
    }
    setBusy(false);
    setMade({ name, secret, accessError });
  };

  const sortKey = (x: Secret) => `${x.project}/${x.env}/${x.name}`;
  const keys = db.secrets.filter((s) => inProject(s.project)).sort((x, y) => sortKey(x).localeCompare(sortKey(y)));
  const shownProjects = projects.filter((p) => inProject(p.id));
  const envs = shownProjects.flatMap((p) => p.envs.map((e) => `${p.id}/${e}`));
  const free = (v: string) => !what.includes(v);
  const option = (value: string, keywords: string) => {
    const t = targetFrom(value, db.secrets);
    return (
      t && (
        <CommandItem
          key={value}
          value={value}
          keywords={[keywords]}
          onSelect={() => toggle(setWhat, value)}
          className="gap-3"
        >
          <TargetRow t={t} />
        </CommandItem>
      )
    );
  };

  if (made)
    return (
      // The key is shown once: only "I have copied it" closes this.
      <Modal onClose={close} wide locked>
        <ModalHeader icon={<AgentLogo name={made.name} type="agent_identity" />} iconTone="plain">
          <ModalTitle>Connect {made.name}</ModalTitle>
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-4">
          {made.accessError && (
            <Alert variant="destructive">
              <AlertTitle>The agent was made without its access</AlertTitle>
              <AlertDescription>{made.accessError} Give it access from Grants.</AlertDescription>
            </Alert>
          )}
          <AgentKey name={made.name} secret={made.secret} />
        </ModalBody>
        <ModalFooter>
          <Button type="button" onClick={close}>
            I have copied it
          </Button>
        </ModalFooter>
      </Modal>
    );

  return (
    <Modal onClose={close} wide>
      <FormSteps
        label="New agent"
        header={
          <>
            <ModalTitle>New agent</ModalTitle>
            <ModalDescription>
              An agent identity, such as a CI job. It signs in with an access key and uses only the secrets it is given.
            </ModalDescription>
          </>
        }
        submit="Create agent"
        busy={busy}
        busyLabel="Creating…"
        error={error}
        onSubmit={() => void create()}
        steps={[
          {
            name: "Details",
            check: () => !nameProblem && !purposeProblem,
            body: (tried) => (
              <>
                <Field data-invalid={tried && !!nameProblem}>
                  <FieldLabel required htmlFor="agent-name">
                    Name
                  </FieldLabel>
                  <Input
                    id="agent-name"
                    value={rawName}
                    autoFocus
                    aria-required
                    placeholder="ci-deploy"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={tried && !!nameProblem}
                    onChange={(e) => setRawName(e.target.value)}
                  />
                  {tried && nameProblem ? (
                    <FieldError>{nameProblem}</FieldError>
                  ) : (
                    name &&
                    name !== rawName.trim() && (
                      <FieldDescription>
                        Saved as <code>{name}</code>
                      </FieldDescription>
                    )
                  )}
                </Field>
                <Field data-invalid={tried && !!purposeProblem}>
                  <FieldLabel required htmlFor="agent-purpose">
                    Purpose
                  </FieldLabel>
                  <Textarea
                    id="agent-purpose"
                    value={purpose}
                    aria-required
                    rows={3}
                    maxLength={500}
                    placeholder="Deploys acme-api to production from GitHub Actions"
                    aria-invalid={tried && !!purposeProblem}
                    onChange={(e) => setPurpose(e.target.value)}
                  />
                  {tried && purposeProblem ? (
                    <FieldError>{purposeProblem}</FieldError>
                  ) : (
                    <FieldDescription>Shown on the agent and in the audit log.</FieldDescription>
                  )}
                </Field>
              </>
            ),
          },
          {
            name: "Projects",
            next: chosenProjects.length ? undefined : "Skip",
            body: (
              <Field>
                <FieldLabel id="agent-projects">
                  Projects{chosenProjects.length > 0 && ` (${chosenProjects.length})`}
                </FieldLabel>
                <div className="grid max-h-80 gap-2 overflow-y-auto" role="group" aria-labelledby="agent-projects">
                  {projects.map((p) => (
                    <FieldLabel key={p.id} htmlFor={`agent-project-${p.id}`}>
                      <Field orientation="horizontal">
                        <Checkbox
                          id={`agent-project-${p.id}`}
                          checked={chosenProjects.includes(p.id)}
                          onCheckedChange={() => toggle(setProjects, p.id)}
                        />
                        <FieldContent>
                          <FieldTitle>{p.id}</FieldTitle>
                          {p.description && <FieldDescription>{p.description}</FieldDescription>}
                        </FieldContent>
                      </Field>
                    </FieldLabel>
                  ))}
                </div>
                <FieldDescription>
                  The next step offers access in these projects only. Pick none for a workspace-wide agent.
                </FieldDescription>
              </Field>
            ),
          },
          {
            name: "Access",
            next: targets.length ? undefined : "Skip",
            body: (
              <>
                <Field>
                  <FieldLabel id="agent-access">Access to{targets.length > 0 && ` (${targets.length})`}</FieldLabel>
                  {targets.length > 0 && (
                    <div
                      className="grid max-h-28 gap-1.5 overflow-y-auto"
                      aria-label="Chosen keys, environments and projects"
                      role="list"
                    >
                      {targets.map((t: Target) => (
                        <div role="listitem" key={t.value}>
                          <Picked label={`Remove ${describe(t)}`} onRemove={() => toggle(setWhat, t.value)}>
                            <TargetRow t={t} />
                          </Picked>
                        </div>
                      ))}
                    </div>
                  )}
                  <Command
                    label="Search keys, environments and projects"
                    filter={everyWord}
                    className="h-auto rounded-md border shadow-none"
                  >
                    <CommandInput placeholder="Search keys, environments and projects" />
                    <CommandList className="max-h-48">
                      <CommandEmpty>Nothing matches.</CommandEmpty>
                      {shownProjects.some((p) => free(`project:${p.id}`)) && (
                        <CommandGroup heading="Whole projects">
                          {shownProjects
                            .filter((p) => free(`project:${p.id}`))
                            .map((p) => option(`project:${p.id}`, `${p.id} all secrets every environment project`))}
                        </CommandGroup>
                      )}
                      {envs.some((e) => free(`env:${e}`)) && (
                        <CommandGroup heading="Whole environments">
                          {envs
                            .filter((e) => free(`env:${e}`))
                            .map((e) => option(`env:${e}`, `${e.replace("/", " ")} all secrets environment`))}
                        </CommandGroup>
                      )}
                      {keys.some((s) => free(`key:${s.id}`)) && (
                        <CommandGroup heading="Keys">
                          {keys
                            .filter((s) => free(`key:${s.id}`))
                            .map((s) => option(`key:${s.id}`, `${s.name} ${s.project} ${s.env} key`))}
                        </CommandGroup>
                      )}
                    </CommandList>
                  </Command>
                  <FieldDescription>
                    The agent uses these through the gateway and never sees a value. You can also give access later from
                    Grants.
                  </FieldDescription>
                </Field>
              </>
            ),
          },
          {
            name: "Limits",
            check: () => !endProblem,
            body: (tried) => (
              <>
                {targets.length > 0 && (
                  <Field>
                    <FieldLabel id="agent-lasts">Access lasts for</FieldLabel>
                    <ToggleGroup
                      type="single"
                      value={String(lasts)}
                      onValueChange={(v) => v && setLasts(Number(v))}
                      aria-labelledby="agent-lasts"
                      className="w-full flex-wrap"
                    >
                      {LASTS.map(([l], i) => (
                        <ToggleGroupItem key={l} value={String(i)} className="min-w-fit flex-1 px-2">
                          {l}
                        </ToggleGroupItem>
                      ))}
                    </ToggleGroup>
                    {lastsSecs === null && (
                      <FieldDescription>
                        An agent identity's grant with no end lasts 6 months while the workspace policy for agent
                        identity grants is on, then is renewed in one click.
                      </FieldDescription>
                    )}
                  </Field>
                )}
                <Field>
                  <FieldLabel id="agent-ends">Agent ends</FieldLabel>
                  <ToggleGroup
                    type="single"
                    value={String(ends)}
                    onValueChange={(v) => v && setEnds(Number(v))}
                    aria-labelledby="agent-ends"
                    className="w-full flex-wrap"
                  >
                    {ENDS.map(([l], i) => (
                      <ToggleGroupItem key={l} value={String(i)} className="min-w-fit flex-1 px-2">
                        {l}
                      </ToggleGroupItem>
                    ))}
                  </ToggleGroup>
                  {ENDS[ends]?.[1] === "date" && (
                    <DatePicker
                      label="End date"
                      required
                      value={endDate}
                      min={day(NOW + DAY)}
                      onChange={setEndDate}
                      error={tried && endProblem ? endProblem : undefined}
                    />
                  )}
                  <FieldDescription>
                    After its end the agent can never sign in again, and its grants end with it.
                  </FieldDescription>
                </Field>
                <TagsInput
                  label="IP allow-list"
                  value={cidrs}
                  onChange={setCidrs}
                  mono
                  placeholder="203.0.113.0/24"
                  validate={(v) => (cidrs.length >= 20 ? "At most 20 addresses or ranges." : cidrProblem(v))}
                  help="The access key works only from these addresses or ranges. Leave empty to allow any."
                />
              </>
            ),
          },
          {
            name: "Review",
            body: (
              <dl className="m-0 rounded-md border border-border px-4">
                <Fact label="Name">
                  <code>{name}</code>
                </Fact>
                <Fact label="Purpose">{purpose.trim()}</Fact>
                <Fact label="Access">
                  {targets.length ? (
                    <>
                      <ul className="m-0 grid list-none gap-1 p-0">
                        {targets.map((t) => (
                          <li key={t.value} className="flex items-center gap-2">
                            <KeyRound className="size-3.5 shrink-0 text-muted-foreground" />
                            <span className="min-w-0 truncate">{describe(t)}</span>
                          </li>
                        ))}
                      </ul>
                      <span className="small text-muted-foreground">
                        {grantEnds === null ? "Until removed" : `Until ${longDate(grantEnds)}`}
                      </span>
                    </>
                  ) : (
                    "None yet"
                  )}
                </Fact>
                <Fact label="Agent ends">{endsAt === null ? "No end" : longDate(endsAt)}</Fact>
                <Fact label="IP allow-list">
                  {cidrs.length ? <span className="mono">{cidrs.join(", ")}</span> : "Any address"}
                </Fact>
              </dl>
            ),
          },
        ]}
      />
    </Modal>
  );
}
