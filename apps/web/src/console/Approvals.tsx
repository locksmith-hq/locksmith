// Agent Gateway > Agents > Approvals: calls an agent's limits hold for approval (agent data model v2, V6).
// A limit with "Ask for approval first" holds a matching call: the agent is refused at once and asks again later. Here
// a user lets that exact call through once, lets calls to the same method, host and path through for a while, or
// refuses it. A push, a connection to a database and cloud credentials are held the same way, each approved on the
// terms the API offers for it. The list filters and pages; a row opens its details in the side panel; deciding is a centred modal (AGENTS.md,
// UI rules). Times show in the viewer's own time zone.
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Search } from "lucide-react";
import type { AgentApproval } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { Label } from "@locksmith-hq/ui/label";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@locksmith-hq/ui/sheet";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { Dropdown, Option } from "../Dropdown";
import { Head, ago } from "./kit";
import { agentApprovals, send } from "./live";
import { useLive } from "./live-updates";
import { withFreshCode } from "./stepUp";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { usePaging } from "./pages/kms-parts";
import { localDateTime } from "./time";

type State = AgentApproval["state"];
const STATE: Record<State, string> = {
  open: "Pending approval",
  approved: "Approved",
  denied: "Declined",
  expired: "Not answered",
  withdrawn: "Withdrawn",
};
const TONE: Record<State, "default" | "secondary" | "destructive" | "outline"> = {
  open: "default",
  approved: "secondary",
  denied: "destructive",
  expired: "outline",
  withdrawn: "outline",
};
/** How long an approval for a while can last, as offered. */
const LASTS: [minutes: number, label: string][] = [
  [15, "15 minutes"],
  [60, "1 hour"],
  [240, "4 hours"],
  [480, "8 hours"],
  [1440, "24 hours"],
];

type Action = NonNullable<AgentApproval["preview"]["action"]>;
type Push = Extract<Action, { kind: "git_push" }>;

/** "POST api.stripe.com/v1/refunds", "Push to github.com/acme/app". */
export function callLine({ preview: p }: Pick<AgentApproval, "preview">): string {
  switch (p.action?.kind) {
    case "git_push":
      return `Push to ${p.host}${p.path}`;
    case "database":
      return `Connect to ${p.action.database} on ${p.host}${p.action.role ? ` as ${p.action.role}` : ""}`;
    case "cloud_credentials":
      return `${p.action.provider === "gcp" ? "Google Cloud" : p.action.provider.toUpperCase()} credentials for ${p.action.role}`;
    case "ssh":
      return `Log in to ${p.host} as ${p.action.user}${p.action.port === 22 ? "" : ` on port ${p.action.port}`}`;
    default:
      return `${p.method} ${p.host}${p.path}`;
  }
}

const CHANGE: Record<Push["updates"][number]["change"], string> = {
  delete: "Deletes",
  force: "May drop commits from",
  update: "Adds commits to",
  create: "Creates",
};

/** "branch main", "tag v1", or the whole name of anything else. */
const refName = (ref: string) =>
  ref.startsWith("refs/heads/")
    ? `branch ${ref.slice("refs/heads/".length)}`
    : ref.startsWith("refs/tags/")
      ? `tag ${ref.slice("refs/tags/".length)}`
      : ref;

/** "May drop commits from branch main (1a2b3c4 to 5d6e7f8)". */
function updateLine(u: Push["updates"][number]): string {
  const commits = [u.old, u.new].filter((c): c is string => typeof c === "string").map((c) => c.slice(0, 7));
  return `${CHANGE[u.change]} ${refName(u.ref)}${commits.length ? ` (${commits.join(" to ")})` : ""}`;
}

/** The rest of a push with more changes than are listed. Those that remove something are listed first. */
export function moreLine({ updates, more }: Push): string {
  const last = updates.at(-1)?.change;
  return last === "delete" || last === "force"
    ? `And ${more} more, which may also delete or drop commits`
    : `And ${more} more that only add`;
}

/** What each kind of approval is called, and what an approval of it covers. */
const WORDS: Record<
  AgentApproval["kind"],
  { thing: string; approve: (agent: string) => string; once: string; exact: string; same: string; differs: string }
> = {
  http: {
    thing: "call",
    approve: (agent) => `Let ${agent}'s call through?`,
    once: "This call, once",
    exact:
      "The same method, address, headers and body, within an hour. If the call fails before it reaches the service, it can try again.",
    same: "Calls to this method, host and path",
    differs: "The query, headers and body may differ, and you won't see them.",
  },
  git_push: {
    thing: "push",
    approve: (agent) => `Let ${agent}'s push through?`,
    once: "This push, once",
    exact: "The same branches, tags and commits, within an hour.",
    same: "Pushes like this",
    differs: "",
  },
  database: {
    thing: "connection",
    approve: (agent) => `Let ${agent} connect to this database?`,
    once: "This connection, once",
    exact: "",
    same: "Connections to this database as this user",
    differs: "You won't see the queries it runs. Its open connections end when the time is up.",
  },
  ssh: {
    thing: "login",
    approve: (agent) => `Let ${agent} log in to this server?`,
    once: "This login, once",
    exact: "",
    same: "Logins to this server as this user",
    differs: "You won't see the commands it runs. A session that is open when the time is up stays open.",
  },
  cloud_credentials: {
    thing: "request for credentials",
    approve: (agent) => `Give ${agent} these credentials?`,
    once: "These credentials, once",
    exact: "The same role, permissions and lifetime, within an hour.",
    same: "The same credentials, each time it asks",
    differs: "The role, permissions and lifetime stay the same. You won't see what the agent does with them.",
  },
};

/** What an approved approval lets through, in words. */
export function passLine(a: AgentApproval): string | null {
  if (a.state !== "approved" || !a.pass_until) return null;
  const { once, same } = WORDS[a.kind];
  if (a.approve_scope === "rule") return `${same}, until ${localDateTime(a.pass_until)}`;
  return a.spent_at ? `${once}: used` : `${once}, until ${localDateTime(a.pass_until)}`;
}

/** How many approvals a call that needs several has, in words. */
const progress = (a: Pick<AgentApproval, "approvals_needed" | "approvals_given">) =>
  a.approvals_needed > 1 ? `${a.approvals_given} of ${a.approvals_needed} approvals` : null;

/** Who approves a call that the reader may only refuse. */
const whoApproves = (a: Pick<AgentApproval, "chosen_approvers" | "approvals_needed">) =>
  a.approvals_needed > 1
    ? "It waits for other approvers."
    : a.chosen_approvers
      ? "This environment's approvers, or an owner or admin, approve it."
      : "An owner or admin set this limit and approves it.";

/** Rows that match a search of the agent, the key and the call. */
export function matching(rows: readonly AgentApproval[], q: string): AgentApproval[] {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [...rows];
  return rows.filter((a) => {
    const text = `${a.agent_name} ${a.secret_name ?? ""} ${callLine(a)}`.toLowerCase();
    return words.every((w) => text.includes(w));
  });
}

export function Approvals({
  say,
  focus,
  load = agentApprovals,
}: {
  say: (s: string) => void;
  /** The approval a link names (`#/access/approvals/<id>`): opened once the list is here. */
  focus?: string;
  load?: typeof agentApprovals;
}) {
  const [state, setState] = useState<State | "all">(focus ? "all" : "open");
  const [rows, setRows] = useState<AgentApproval[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [deciding, setDeciding] = useState<{
    a: AgentApproval;
    approve: boolean;
  } | null>(null);
  useEffect(() => {
    let live = true;
    setRows(null);
    setError(null);
    load(state === "all" ? undefined : state).then(
      (r) => live && setRows(r),
      (e: unknown) => live && setError(e instanceof Error ? e.message : String(e)),
    );
    return () => {
      live = false;
    };
  }, [state, load]);
  // Once: closing the window must not open it again when the list changes.
  const linked = useRef(focus);
  useEffect(() => {
    if (!rows || !linked.current) return;
    const id = linked.current;
    linked.current = undefined;
    const show = (a: AgentApproval) =>
      a.state === "open" && a.can_approve ? setDeciding({ a, approve: true }) : setOpen(a.id);
    const missing = () =>
      say("That approval isn't in this workspace, isn't yours to see, or was decided too long ago to list here.");
    const listed = rows.find((x) => x.id === id);
    if (listed) return show(listed);
    // The list of every approval stops at the newest few hundred: one that still waits may only be among the open.
    load("open").then((waiting) => {
      const a = waiting.find((x) => x.id === id);
      if (!a) return missing();
      setRows((now) => (now?.some((x) => x.id === a.id) ? now : [...(now ?? []), a]));
      show(a);
    }, missing);
  }, [rows, load, say]);
  // Another approval came in, or someone else decided one: the rows change in place, with no loading state. An answer
  // for a filter the user has left meanwhile is dropped.
  const current = useRef(state);
  useEffect(() => {
    current.current = state;
  }, [state]);
  useLive("approvals", () => {
    load(state === "all" ? undefined : state).then(
      (r) => current.current === state && setRows(r),
      () => {},
    );
  });
  const shown = useMemo(() => matching(rows ?? [], q), [rows, q]);
  const { view, pager } = usePaging(shown, `${state}|${q}`, "approval");
  const chosen = rows?.find((a) => a.id === open);
  const decided = (a: AgentApproval) => {
    setRows((rs) => (rs ?? []).map((x) => (x.id === a.id ? a : x)).filter((x) => state === "all" || x.state === state));
    setOpen(null);
    const what = `${a.agent_name}'s ${WORDS[a.kind].thing}`;
    say(
      a.state === "approved"
        ? `Approved ${what}`
        : a.state === "open"
          ? `Approval recorded: ${what} has ${progress(a)}`
          : `Declined ${what}`,
    );
  };
  return (
    <section className="grid gap-4">
      <Head
        title="Approvals"
        tools={
          <>
            <InputGroup className="w-[320px]">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                aria-label="Search approvals"
                placeholder="Agent, key or call"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </InputGroup>
            <Dropdown aria-label="State" value={state} onChange={(v) => setState(v as State | "all")}>
              <Option value="open">Pending approval</Option>
              <Option value="approved">Approved</Option>
              <Option value="denied">Declined</Option>
              <Option value="expired">Not answered</Option>
              <Option value="all">All</Option>
            </Dropdown>
          </>
        }
      />
      {error ? (
        <p role="alert" className="m-0 text-(--destructive-text)">
          {error}
        </p>
      ) : rows === null ? (
        <p className="m-0 text-muted-foreground">Loading…</p>
      ) : shown.length === 0 ? (
        <EmptyState
          kind={q ? "no-results" : "first-use"}
          title={q ? "No approval matches" : state === "open" ? "Nothing is waiting for a yes" : "No approvals here"}
        >
          An agent asks here when one of its limits says to ask for approval first. The agent is told to wait and tries
          again once you decide; nobody answering in a day closes the approval.
        </EmptyState>
      ) : (
        <ul className="m-0 grid list-none gap-2 p-0" aria-label="Approvals">
          {view.rows.map((a) => (
            <li key={a.id}>
              <div className="flex flex-wrap items-center gap-3 rounded-[10px] border border-border px-3 py-2.5">
                <button
                  type="button"
                  className="grid min-w-0 flex-1 cursor-pointer gap-0.5 border-0 bg-transparent p-0 text-left"
                  onClick={() => setOpen(a.id)}
                >
                  <span className="flex items-center gap-2 text-[14px] font-semibold">
                    {a.agent_name}
                    <Badge variant={TONE[a.state]}>{STATE[a.state]}</Badge>
                  </span>
                  <span className="truncate font-mono text-[13px]">{callLine(a)}</span>
                  <span className="text-[13px] text-muted-foreground">
                    {a.secret_name ? `With ${a.secret_name}, ` : ""}asked {ago(Date.parse(a.created_at) / 1000)}
                    {a.state === "open" && progress(a) && `. ${progress(a)}`}
                    {a.state === "open" && !a.can_approve && `. ${whoApproves(a)}`}
                  </span>
                </button>
                {a.state === "open" && (
                  <span className="flex gap-2">
                    {a.can_approve && (
                      <Button size="sm" type="button" onClick={() => setDeciding({ a, approve: true })}>
                        Approve
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      type="button"
                      onClick={() => setDeciding({ a, approve: false })}
                    >
                      Decline
                    </Button>
                  </span>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
      {pager}
      <Sheet open={chosen !== undefined} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-[520px]">
          {chosen && (
            <>
              <SheetHeader icon={agentMark(chosen)} iconTone="plain" className="border-b border-border">
                <SheetTitle className="flex items-center gap-2">
                  {chosen.agent_name}
                  <Badge variant={TONE[chosen.state]}>{STATE[chosen.state]}</Badge>
                </SheetTitle>
                <SheetDescription className="font-mono">{callLine(chosen)}</SheetDescription>
              </SheetHeader>
              <dl className={`${FACTS} p-4`}>
                {chosen.preview.action ? (
                  <ActionFacts action={chosen.preview.action} preview={chosen.preview} />
                ) : (
                  <>
                    <dt>Method</dt>
                    <dd>{chosen.preview.method}</dd>
                    <dt>Host</dt>
                    <dd className="wrap-anywhere">{chosen.preview.host}</dd>
                    <dt>Path</dt>
                    <dd className="wrap-anywhere">{chosen.preview.path}</dd>
                  </>
                )}
                {chosen.preview.truncated && (
                  <>
                    <dt>Address</dt>
                    <dd>{CUT_ADDRESS}</dd>
                  </>
                )}
                {chosen.preview.query && (
                  <>
                    <dt>Query</dt>
                    <dd className="min-w-0">
                      <CallQuery query={chosen.preview.query} />
                    </dd>
                  </>
                )}
                {hasHeaders(chosen) && (
                  <>
                    <dt>Headers</dt>
                    <dd className="min-w-0">
                      <CallHeaders preview={chosen.preview} />
                    </dd>
                  </>
                )}
                {chosen.preview.body && (
                  <>
                    <dt>Body</dt>
                    <dd className="min-w-0">
                      <CallBody body={chosen.preview.body} />
                    </dd>
                  </>
                )}
                <dt>Key</dt>
                <dd>{chosen.secret_name ?? "—"}</dd>
                <dt>Asked</dt>
                <dd>{localDateTime(chosen.created_at)}</dd>
                {chosen.state === "open" ? (
                  <>
                    {progress(chosen) && (
                      <>
                        <dt>Approvals</dt>
                        <dd>{`${chosen.approvals_given} of ${chosen.approvals_needed}`}</dd>
                      </>
                    )}
                    <dt>Closes</dt>
                    <dd>{localDateTime(chosen.expires_at)}</dd>
                  </>
                ) : chosen.decided_at ? (
                  <>
                    <dt>Decided</dt>
                    <dd>{localDateTime(chosen.decided_at)}</dd>
                  </>
                ) : null}
                {passLine(chosen) && (
                  <>
                    <dt>Lets through</dt>
                    <dd>{passLine(chosen)}</dd>
                  </>
                )}
                {chosen.decision_note && (
                  <>
                    <dt>Note</dt>
                    <dd className="wrap-anywhere">{chosen.decision_note}</dd>
                  </>
                )}
              </dl>
              {chosen.kind === "http" && (
                <p className="m-0 px-4 text-[13px] text-muted-foreground">
                  {chosen.state === "open"
                    ? "Locksmith cuts credentials out of what it shows, and deletes the query, headers and body once the call is decided. An approval of this call matches them exactly. Headers that only describe the agent's client, such as User-Agent and Accept, are not listed."
                    : "The query, headers and body were deleted when this was decided."}
                </p>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>
      {deciding && (
        <Decide
          a={deciding.a}
          approve={deciding.approve}
          onClose={() => setDeciding(null)}
          onDecided={(a) => {
            setDeciding(null);
            decided(a);
          }}
        />
      )}
    </section>
  );
}

/** The logo of the agent that asked, as its own panel shows it. An agent identity acts for no user. */
const agentMark = (a: AgentApproval) => (
  <AgentLogo name={a.agent_name} type={a.requested_by ? "person" : "agent_identity"} />
);

const FACTS =
  "m-0 grid grid-cols-[120px_minmax(0,1fr)] gap-x-3.5 gap-y-1.5 text-[13px] [&>dd]:m-0 [&>dt]:text-muted-foreground";

const size = (bytes: number) => (bytes < 1024 ? `${bytes} bytes` : `${(bytes / 1024).toFixed(1)} KB`);

const CUT_ADDRESS = "Too long to show in full: only its start is shown";

const hasHeaders = (a: AgentApproval) => (a.preview.headers?.length ?? 0) > 0 || a.preview.headers_truncated === true;

/** Text a held call sends. A long one scrolls inside its box, by keyboard too. */
function Sent({ label, children, notes }: { label: string; children?: string; notes: (string | false)[] }) {
  const said = notes.filter(Boolean).join(", ");
  return (
    <div className="grid gap-1.5">
      {children !== undefined && (
        <pre
          tabIndex={0}
          aria-label={label}
          className="m-0 max-h-64 overflow-auto rounded-md border border-border bg-muted px-3 py-2 font-mono text-[12.5px] whitespace-pre-wrap wrap-anywhere"
        >
          {children}
        </pre>
      )}
      {said && <p className="m-0 text-[12.5px] text-muted-foreground first-letter:uppercase">{said}</p>}
    </div>
  );
}

/** What a held call would send, as the gateway shows it: text with its credentials cut out, or only its size. */
function CallBody({ body }: { body: NonNullable<AgentApproval["preview"]["body"]> }) {
  return (
    <Sent
      label="Request body"
      notes={[
        size(body.bytes),
        body.text == null && "not shown: it is not plain text, or holds files or XML",
        body.truncated && body.text != null && "only the start is shown",
        body.redacted && "credentials cut out",
      ]}
    >
      {body.text ?? undefined}
    </Sent>
  );
}

function CallQuery({ query }: { query: NonNullable<AgentApproval["preview"]["query"]> }) {
  return (
    <Sent
      label="Request query"
      notes={[query.truncated && "only the start is shown", query.redacted && "credentials cut out"]}
    >
      {query.text}
    </Sent>
  );
}

function CallHeaders({ preview }: { preview: AgentApproval["preview"] }) {
  const headers = preview.headers ?? [];
  return (
    <Sent
      label="Request headers"
      notes={[
        preview.headers_truncated === true && "there are more headers than are shown",
        headers.some((h) => h.truncated) && "a value ending in … is cut short",
      ]}
    >
      {headers.length > 0 ? headers.map((h) => `${h.name}: ${h.text}${h.truncated ? "…" : ""}`).join("\n") : undefined}
    </Sent>
  );
}

/** What a held push, connection or request for credentials is about, as rows of a definition list. */
function ActionFacts({ action, preview }: { action: Action; preview: AgentApproval["preview"] }) {
  const rows: [string, ReactNode][] =
    action.kind === "git_push"
      ? [
          ["Repository", `${preview.host}${preview.path}`],
          [
            "Changes",
            <ul key="changes" className="m-0 grid list-none gap-1 p-0" aria-label="Changes of this push">
              {action.updates.map((u) => (
                <li key={u.ref} className={u.change === "delete" || u.change === "force" ? "font-semibold" : undefined}>
                  {updateLine(u)}
                </li>
              ))}
              {(action.more ?? 0) > 0 && <li>{moreLine(action)}</li>}
            </ul>,
          ],
          ...(action.options?.length ? [["Push options", action.options.join(", ")] as [string, ReactNode]] : []),
        ]
      : action.kind === "database"
        ? [
            ["Database", action.database],
            ["Host", preview.host],
            ["User", action.role ?? "Made for each connection"],
          ]
        : action.kind === "ssh"
          ? [
              ["Server", preview.host],
              ["Port", String(action.port)],
              ["User", action.user],
            ]
          : [
              ["Role", action.role],
              ...(action.region ? [["Region", action.region] as [string, ReactNode]] : []),
              ["Lasts", `${Math.round(action.duration_secs / 60)} minutes`],
              [
                "Allows",
                action.allows?.length ? (
                  <ul key="allows" className="m-0 grid list-none gap-1 p-0" aria-label="What the credentials allow">
                    {action.allows.map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                ) : (
                  "Everything the role may do"
                ),
              ],
            ];
  return rows.map(([name, what]) => (
    <Fragment key={name}>
      <dt>{name}</dt>
      <dd className="min-w-0 wrap-anywhere">{what}</dd>
    </Fragment>
  ));
}

/** Everything a held call sends beside its method, host and path, for the window that approves it. */
function WhatItSends({ a }: { a: AgentApproval }) {
  const { query, body, truncated } = a.preview;
  const parts = [
    query && (["Query", <CallQuery key="query" query={query} />] as const),
    hasHeaders(a) && (["Headers", <CallHeaders key="headers" preview={a.preview} />] as const),
    body && (["Body", <CallBody key="body" body={body} />] as const),
  ];
  return (
    <>
      {truncated && <p className="m-0 text-[13px]">Address: {CUT_ADDRESS.toLowerCase()}.</p>}
      {parts.map(
        (part) =>
          part && (
            <div key={part[0]} className="grid gap-1.5">
              <p className="m-0 text-[13px] font-medium">{part[0]}</p>
              {part[1]}
            </div>
          ),
      )}
    </>
  );
}

function ForHowLong({ minutes, onChange }: { minutes: number; onChange: (minutes: number) => void }) {
  return (
    <Dropdown aria-label="For how long" value={String(minutes)} onChange={(v) => onChange(Number(v))}>
      {LASTS.map(([m, label]) => (
        <Option key={m} value={String(m)}>
          For {label}
        </Option>
      ))}
    </Dropdown>
  );
}

function Decide({
  a,
  approve,
  onClose,
  onDecided,
}: {
  a: AgentApproval;
  approve: boolean;
  onClose: () => void;
  onDecided: (a: AgentApproval) => void;
}) {
  const words = WORDS[a.kind];
  const once = a.can_approve_once;
  // With several approvals it is approved once, or for an hour where once is not possible.
  const several = a.approvals_needed > 1;
  const [scope, setScope] = useState<"call" | "rule">(once ? "call" : "rule");
  const [minutes, setMinutes] = useState(60);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      // Approving a delete in production asks a user with two-factor authentication on for a code first.
      const out = await withFreshCode(() =>
        send((r) =>
          approve
            ? r.approveAgentApproval(a.id, scope === "call" ? { scope } : { scope, minutes }, note || undefined)
            : r.denyAgentApproval(a.id, note || undefined),
        ),
      );
      onDecided(out ?? { ...a, state: approve ? "approved" : "denied" });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal onClose={onClose}>
      <ModalHeader icon={agentMark(a)} iconTone="plain">
        <ModalTitle>{approve ? words.approve(a.agent_name) : `Decline ${a.agent_name}'s ${words.thing}?`}</ModalTitle>
        <ModalDescription className="font-mono">{callLine(a)}</ModalDescription>
      </ModalHeader>
      <ModalBody className="grid gap-4">
        {approve && a.preview.action ? (
          <dl className={FACTS}>
            <ActionFacts action={a.preview.action} preview={a.preview} />
          </dl>
        ) : (
          approve && <WhatItSends a={a} />
        )}
        {approve && several && (
          <p className="m-0 text-[13px]">
            This needs {a.approvals_needed} approvals and has {a.approvals_given}. It goes through with the last one.
          </p>
        )}
        {approve && (!a.can_approve_for_a_while || (several && once)) ? (
          <p className="m-0 text-[13px] text-muted-foreground">
            {words.once}. {words.exact}
            {a.preview.method === "DELETE" && " Deletes are approved one at a time."}
          </p>
        ) : approve && !once ? (
          <div className="grid gap-1.5">
            <p className="m-0 text-[13px] text-muted-foreground">
              {words.same}, for {several ? "an hour" : "as long as you choose"}. {words.differs}
            </p>
            {!several && <ForHowLong minutes={minutes} onChange={setMinutes} />}
          </div>
        ) : approve ? (
          <FieldSet>
            <FieldLegend variant="label">What to let through</FieldLegend>
            <RadioGroup
              value={scope}
              onValueChange={(v) => setScope(v as "call" | "rule")}
              aria-label="What to let through"
            >
              {(
                [
                  ["call", words.once, words.exact],
                  ["rule", `${words.same}, for a while`, words.differs],
                ] as const
              ).map(([v, t, d]) => (
                <FieldLabel key={v} htmlFor={`approve-scope-${v}`}>
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldTitle>{t}</FieldTitle>
                      <FieldDescription>{d}</FieldDescription>
                    </FieldContent>
                    <RadioGroupItem value={v} id={`approve-scope-${v}`} />
                  </Field>
                </FieldLabel>
              ))}
            </RadioGroup>
            {scope === "rule" && <ForHowLong minutes={minutes} onChange={setMinutes} />}
          </FieldSet>
        ) : (
          <p className="m-0 text-[13px] text-muted-foreground">
            The agent is told no. The same {words.thing} is refused for an hour without asking again.
          </p>
        )}
        <div className="grid gap-1.5">
          <Label htmlFor="approval-note">Note</Label>
          <Textarea
            id="approval-note"
            maxLength={500}
            value={note}
            placeholder={approve ? "Why it is fine" : "Why not"}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
        {error && (
          <p role="alert" className="m-0 text-[13px] text-(--destructive-text)">
            {error}
          </p>
        )}
      </ModalBody>
      <ModalFooter>
        <Button variant="outline" type="button" onClick={onClose}>
          Cancel
        </Button>
        <Button type="button" variant={approve ? "default" : "destructive"} disabled={busy} onClick={() => void go()}>
          {approve ? "Approve" : "Decline"}
        </Button>
      </ModalFooter>
    </Modal>
  );
}
