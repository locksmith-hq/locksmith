// Agent Gateway > Agents > Approvals: calls an agent's limits hold for approval (agent data model v2, V6).
// A limit with "Ask for approval first" holds a matching call: the agent is refused at once and asks again later. Here
// a user lets that exact call through once, lets calls to the same method, host and path through for a while, or
// refuses it. The list filters and pages; a row opens its details in the side panel; deciding is a centred modal (AGENTS.md,
// UI rules). Times show in the viewer's own time zone.
import { useEffect, useMemo, useRef, useState } from "react";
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
  open: "Waiting",
  approved: "Approved",
  denied: "Denied",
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

/** "POST api.stripe.com/v1/refunds". */
export const callLine = (a: Pick<AgentApproval, "preview">) => `${a.preview.method} ${a.preview.host}${a.preview.path}`;

/** What an approved approval lets through, in words. */
export function passLine(a: AgentApproval): string | null {
  if (a.state !== "approved" || !a.pass_until) return null;
  if (a.approve_scope === "rule") return `Calls to this method, host and path, until ${localDateTime(a.pass_until)}`;
  return a.spent_at ? "This call, once: used" : `This call, once, until ${localDateTime(a.pass_until)}`;
}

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
    say(a.state === "approved" ? `Let ${a.agent_name}'s call through` : `Refused ${a.agent_name}'s call`);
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
              <Option value="open">Waiting</Option>
              <Option value="approved">Approved</Option>
              <Option value="denied">Denied</Option>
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
                    {a.state === "open" && !a.can_approve && ". An owner or admin set this limit and approves it."}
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
                      Deny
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
              <dl className="m-0 grid grid-cols-[120px_minmax(0,1fr)] gap-x-3.5 gap-y-1.5 p-4 text-[13px] [&>dd]:m-0 [&>dt]:text-muted-foreground">
                <dt>Method</dt>
                <dd>{chosen.preview.method}</dd>
                <dt>Host</dt>
                <dd className="wrap-anywhere">{chosen.preview.host}</dd>
                <dt>Path</dt>
                <dd className="wrap-anywhere">{chosen.preview.path}</dd>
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
              <p className="m-0 px-4 text-[13px] text-muted-foreground">
                {chosen.state === "open"
                  ? "Locksmith cuts credentials out of what it shows, and deletes the query, headers and body once the call is decided. An approval of this call matches them exactly. Headers that only describe the agent's client, such as User-Agent and Accept, are not listed."
                  : "The query, headers and body were deleted when this was decided."}
              </p>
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
  const [scope, setScope] = useState<"call" | "rule">("call");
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
        <ModalTitle>{approve ? `Let ${a.agent_name}'s call through?` : `Refuse ${a.agent_name}'s call?`}</ModalTitle>
        <ModalDescription className="font-mono">{callLine(a)}</ModalDescription>
      </ModalHeader>
      <ModalBody className="grid gap-4">
        {approve && <WhatItSends a={a} />}
        {approve && !a.can_approve_for_a_while ? (
          <p className="m-0 text-[13px] text-muted-foreground">
            This lets the call through once, within an hour, with the same method, address, headers and body.
            {a.preview.method === "DELETE" && " Deletes are approved one at a time."}
          </p>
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
                  [
                    "call",
                    "This call, once",
                    "The same method, address, headers and body, within an hour. If the call fails before it reaches the service, it can try again.",
                  ],
                  [
                    "rule",
                    "Calls to this method, host and path, for a while",
                    "The query, headers and body may differ, and you won't see them.",
                  ],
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
            {scope === "rule" && (
              <Dropdown aria-label="For how long" value={String(minutes)} onChange={(v) => setMinutes(Number(v))}>
                {LASTS.map(([m, label]) => (
                  <Option key={m} value={String(m)}>
                    For {label}
                  </Option>
                ))}
              </Dropdown>
            )}
          </FieldSet>
        ) : (
          <p className="m-0 text-[13px] text-muted-foreground">
            The agent is told no. The same call is refused for an hour without asking again.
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
          {approve ? "Approve" : "Deny"}
        </Button>
      </ModalFooter>
    </Modal>
  );
}
