// Approvals: requests for access, by users and by agents. Someone asks for secrets of one environment, for all of it, or
// for an MCP server, with a reason and a length; whoever may give the access approves or denies it, and it ends by itself. An agent's
// request waits for its own user first, who approves it when they have the access, or sends it on. The list filters and
// pages; a row opens its details in the side panel; asking and answering are centred modals (AGENTS.md, UI rules). Times
// show in the viewer's own time zone. Calls that an agent's limits hold are on Agents > Approvals (Approvals.tsx).
import type { AccessRequest } from "@locksmith/control-plane-client";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Label } from "@locksmith-hq/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@locksmith-hq/ui/sheet";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Clock, Search, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import { Asked, asker, byGroup, Groups, Mark, ofWhom, Reason as Why, RequestCard, Story } from "./AccessRequestView";
import { AskForAccess, lasting, LengthPicker, lengthsUpTo, levelLabel, longestIn, Reason } from "./AskForAccess";
import { account, type Project, type Secret } from "./data";
import { Head, warn } from "./kit";
import { accessRequests, send } from "./live";
import { useLive } from "./live-updates";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { usePaging } from "./pages/kms-parts";
import { withFreshCode } from "./stepUp";
import { localDateTime } from "./time";

type State = AccessRequest["state"];
/** What the list can be narrowed to. "now" is what still matters: it waits, or gives access. */
const SHOW = {
  now: ["Waiting and active", ["draft", "open", "active"]],
  waiting: ["Waiting", ["draft", "open"]],
  active: ["Active", ["active"]],
  over: ["Over", ["ended", "denied", "withdrawn", "expired"]],
  all: ["All", ["draft", "open", "active", "ended", "denied", "withdrawn", "expired"]],
} satisfies Record<string, [string, State[]]>;
type Show = keyof typeof SHOW;
type Whose = "all" | "approval" | "me";

/** "your", for the viewer's own access; else "Dana's". */
const whoseAccess = (r: AccessRequest) => (r.can_extend && !r.agent_id ? "your" : `${asker(r)}'s`);

/** "DATABASE_URL", "STRIPE_KEY and 2 more", "Every secret", and for an MCP server "Queries only". */
export function whatLine({ items, server }: Pick<AccessRequest, "items" | "server">): string {
  if (server) return levelLabel(server.risk_max);
  const [first, ...rest] = items;
  if (!first) return "Every secret";
  return rest.length === 0
    ? first.name
    : rest.length === 1
      ? `${first.name} and ${rest[0]!.name}`
      : `${first.name} and ${rest.length} more`;
}
const whereLine = (r: Pick<AccessRequest, "project_name" | "environment_name" | "server">) =>
  r.server ? r.server.name : `${r.project_name} / ${r.environment_name}`;

/** Why there is nothing to approve about the MCP server an agent asked for, if so. */
const nothingToGive = ({ server }: Pick<AccessRequest, "server">): string | null =>
  !server
    ? null
    : server.id
      ? server.opens === 0
        ? "It would open no more tools: they are open already, or a rule keeps them closed, or nobody reviewed them yet"
        : null
      : `This workspace has no MCP server called ${server.name}`;

/** Rows that match a search of who asked, what for, where and why. */
export function matching(rows: readonly AccessRequest[], q: string): AccessRequest[] {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [...rows];
  return rows.filter((r) => {
    const text = [asker(r), r.user_name, whereLine(r), r.reason, ...r.items.map((s) => s.name)].join(" ").toLowerCase();
    return words.every((w) => text.includes(w));
  });
}

/** Who was asked before the others, and when those are asked too. */
function askedFirst(r: AccessRequest): string | null {
  const name = r.asked_first && r.asked_first_name;
  if (r.state !== "open" || !name) return null;
  const me = account.userId;
  if (!r.others_asked_at)
    return r.asked_first === me
      ? "You are their manager. Everyone else who can approve it was asked too"
      : `Waits for ${name} and everyone else who can approve it`;
  const who =
    r.asked_first === me
      ? "You are asked first, as their manager"
      : `Waits for ${name}, ${me !== undefined && r.user_id === me ? "your" : "their"} manager`;
  return `${who}. Everyone else who can approve it is asked ${localDateTime(r.others_asked_at)}`;
}

/** What the viewer does next, or who does. */
function nextLine(r: AccessRequest): string | null {
  const nothing = r.state === "draft" || r.state === "open" ? nothingToGive(r) : null;
  if (nothing) return nothing;
  if (r.state === "draft")
    return r.can_send
      ? "You don't have this access, so send it to someone who can approve it"
      : r.can_approve
        ? "Your agent waits for you"
        : "Its user has not sent it yet";
  const first = askedFirst(r);
  if (first) return first;
  if (r.state === "open" && !r.can_approve)
    return r.server
      ? "Waits for a steward of the server or an admin of the workspace"
      : "Waits for an admin of the project or the workspace";
  if (r.state === "active" && r.ends_at) return `Until ${localDateTime(r.ends_at)}`;
  if (r.can_approve) return r.agent_id ? "Only this agent gets it" : "Their agents get it too";
  return null;
}

type Doing = {
  what: "approve" | "deny" | "more" | "end" | "withdraw";
  r: AccessRequest;
};

export function AccessRequests({
  say,
  focus,
  ask,
  projects,
  secrets,
  load = accessRequests,
}: {
  say: (s: string) => void;
  /** The request a link names (`#/approvals/<id>`): opened once it is read. */
  focus?: string;
  /** The form is open (`#/approvals/ask`), with the secret or the MCP server chosen that the address names. */
  ask?: { secret?: string; server?: string };
  /** What the viewer can see, to ask for. */
  projects: Project[];
  secrets: Secret[];
  load?: typeof accessRequests;
}) {
  const [whose, setWhose] = useState<Whose>("all");
  const [show, setShow] = useState<Show>("now");
  const [rows, setRows] = useState<AccessRequest[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<AccessRequest | null>(null);
  const [doing, setDoing] = useState<Doing | null>(null);
  const [asking, setAsking] = useState(ask !== undefined);
  const read = useCallback(() => load(whose === "all" ? undefined : whose), [load, whose]);
  useEffect(() => {
    let live = true;
    setRows(null);
    setError(null);
    read().then(
      (r) => live && setRows(r),
      (e: unknown) => live && setError(e instanceof Error ? e.message : String(e)),
    );
    return () => {
      live = false;
    };
  }, [read]);
  // Someone asked or answered: the rows change in place. An answer for a filter the viewer has left is dropped.
  const current = useRef(read);
  useEffect(() => {
    current.current = read;
  }, [read]);
  useLive("approvals", () => {
    read().then(
      (r) => {
        if (current.current !== read) return;
        // A first try that failed is over: its message goes with it.
        setError(null);
        setRows(r);
      },
      () => {},
    );
  });
  // A link's request may be older than the list goes, so it is read by itself. Once: closing it does not open it again.
  const linked = useRef(focus);
  useEffect(() => {
    const id = linked.current;
    linked.current = undefined;
    if (!id) return;
    send((r) => r.getAccessRequest(id)).then(
      (r) => r && (r.can_approve ? setDoing({ what: "approve", r }) : setOpen(r)),
      (e: Error & { status?: number }) =>
        warn(e.status === 404 ? "That request isn't in this workspace, or isn't yours to see." : e.message),
    );
  }, []);

  const shown = useMemo(
    () => byGroup(matching(rows ?? [], q).filter((r) => (SHOW[show][1] as State[]).includes(r.state))),
    [rows, q, show],
  );
  const { view, pager } = usePaging(shown, `${whose}|${show}|${q}`, "request");
  const changed = (r: AccessRequest, said: string) => {
    setRows((rs) => (rs?.some((x) => x.id === r.id) ? rs.map((x) => (x.id === r.id ? r : x)) : [r, ...(rs ?? [])]));
    setOpen(null);
    setDoing(null);
    say(said);
  };
  const sendOn = (r: AccessRequest) =>
    send((c) => c.sendAccessRequest(r.id)).then(
      (now) =>
        changed(now ?? { ...r, state: "open", can_send: false, can_deny: false }, "Sent to those who can approve it"),
      (e: Error) => warn(e.message),
    );
  const closeForm = () => {
    setAsking(false);
    // The form's address gives way to the page's own, so a reload or Back does not open it again.
    if (ask) history.replaceState(null, "", "#/approvals");
  };

  return (
    <section className="grid gap-4">
      <Head
        title="Approvals"
        tools={
          <>
            <InputGroup className="w-[280px]">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                aria-label="Search requests"
                placeholder="User, agent, secret, server or reason"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </InputGroup>
            <Dropdown aria-label="Whose" value={whose} onChange={(v) => setWhose(v as Whose)}>
              <Option value="all">All requests</Option>
              <Option value="approval">For me to answer</Option>
              <Option value="me">Mine and my agents'</Option>
            </Dropdown>
            <Dropdown aria-label="State" value={show} onChange={(v) => setShow(v as Show)}>
              {Object.entries(SHOW).map(([k, [label]]) => (
                <Option key={k} value={k}>
                  {label}
                </Option>
              ))}
            </Dropdown>
          </>
        }
      >
        <Button type="button" size="sm" onClick={() => setAsking(true)}>
          Ask for access
        </Button>
      </Head>
      {error ? (
        <p role="alert" className="m-0 text-(--destructive-text)">
          {error}
        </p>
      ) : rows === null ? (
        <p className="m-0 text-muted-foreground">Loading…</p>
      ) : shown.length === 0 ? (
        <EmptyState
          kind={q ? "no-results" : "first-use"}
          title={q ? "No request matches" : whose === "approval" ? "Nothing waits for your answer" : "No requests here"}
        >
          Ask for a secret, an environment or an MCP server you need for a while. Someone who can give it answers, and
          the access ends by itself. Your agents can ask too, and you hear it first. Calls that an agent's limits hold
          are on <a href="#/access/approvals">the agents' own page</a>.
        </EmptyState>
      ) : (
        <Groups rows={view.rows} all={shown}>
          {(r) => (
            <RequestCard key={r.id} r={r} next={nextLine(r)} onOpen={() => setOpen(r)}>
              <Answers r={r} onDo={setDoing} onSend={() => sendOn(r)} />
            </RequestCard>
          )}
        </Groups>
      )}
      {pager}
      <Sheet open={open !== null} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-[520px]">
          {open && (
            <>
              <SheetHeader icon={<Mark r={open} />} iconTone="plain" className="border-b border-border">
                <SheetTitle className="wrap-anywhere">{asker(open)}</SheetTitle>
                <SheetDescription>{ofWhom(open) ?? "Asks for themselves and their agents"}</SheetDescription>
              </SheetHeader>
              <div className="grid min-h-0 flex-1 content-start gap-6 overflow-y-auto p-5">
                <Asked r={open} note={nothingToGive(open)} state />
                <Story r={open} next={nextLine(open)} />
              </div>
              {(open.can_approve ||
                open.can_deny ||
                open.can_send ||
                open.can_extend ||
                open.can_withdraw ||
                open.can_end) && (
                <div className="flex flex-wrap justify-end gap-2 border-t border-border bg-secondary px-5 py-3">
                  {open.can_withdraw && !open.can_deny && (
                    <Button
                      size="sm"
                      variant="outline"
                      type="button"
                      onClick={() => setDoing({ what: "withdraw", r: open })}
                    >
                      Take back
                    </Button>
                  )}
                  {open.can_end && (
                    <Button
                      size="sm"
                      variant="outline"
                      type="button"
                      onClick={() => setDoing({ what: "end", r: open })}
                    >
                      End access now
                    </Button>
                  )}
                  {open.can_extend && (
                    <Button size="sm" type="button" onClick={() => setDoing({ what: "more", r: open })}>
                      Ask for more time
                    </Button>
                  )}
                  <Answers r={open} onDo={setDoing} onSend={() => sendOn(open)} />
                </div>
              )}
            </>
          )}
        </SheetContent>
      </Sheet>
      {(doing?.what === "approve" || doing?.what === "deny") && (
        <Answer
          r={doing.r}
          approve={doing.what === "approve"}
          onClose={() => setDoing(null)}
          onAnswered={(r) =>
            changed(r, doing.what === "approve" ? `${asker(r)} has access` : `Denied ${asker(r)}'s request`)
          }
        />
      )}
      {doing?.what === "more" && (
        <MoreTime
          r={doing.r}
          onClose={() => setDoing(null)}
          onAsked={(r) => changed(r ?? doing.r, "Asked for more time")}
        />
      )}
      <ConfirmDialog
        danger
        open={doing?.what === "end"}
        onClose={() => setDoing(null)}
        title={doing ? `End ${whoseAccess(doing.r)} access now?` : ""}
        confirmLabel="End access"
        onConfirm={() => act(doing!.r, "end", changed)}
      >
        It stops within 10 seconds. An SSH session that is open stays open. Having the access again takes a new request.
      </ConfirmDialog>
      <ConfirmDialog
        open={doing?.what === "withdraw"}
        onClose={() => setDoing(null)}
        title="Take this request back?"
        confirmLabel="Take back"
        onConfirm={() => act(doing!.r, "withdraw", changed)}
      >
        Nobody can approve it any more. You can ask again.
      </ConfirmDialog>
      {asking && (
        <AskForAccess
          projects={projects}
          secrets={secrets}
          secret={ask?.secret}
          server={ask?.server}
          onClose={closeForm}
          onAsked={(r) => {
            closeForm();
            if (r) changed(r, "Asked for access");
            else say("Asked for access");
          }}
        />
      )}
    </section>
  );
}

/** Deny, send on, approve: the ones the viewer may press, the one that gives access last. */
function Answers({ r, onDo, onSend }: { r: AccessRequest; onDo: (d: Doing) => void; onSend: () => Promise<void> }) {
  return (
    <>
      {r.can_deny && (
        <Button size="sm" variant="outline" type="button" onClick={() => onDo({ what: "deny", r })}>
          Deny
        </Button>
      )}
      {r.can_send && <SendButton onSend={onSend} />}
      {r.can_approve && (
        <Button size="sm" type="button" onClick={() => onDo({ what: "approve", r })}>
          Approve
        </Button>
      )}
    </>
  );
}

/** Ends the access or takes the request back. A failed try stays in its window, with the reason in a message. */
const act = (r: AccessRequest, what: "end" | "withdraw", done: (r: AccessRequest, said: string) => void) =>
  send((c) => (what === "end" ? c.endRequestedAccess(r.id) : c.withdrawAccessRequest(r.id))).then(
    (now) =>
      done(
        now ?? {
          ...r,
          state: what === "end" ? "ended" : "withdrawn",
          can_end: false,
          can_extend: false,
        },
        what === "end" ? `Ended ${whoseAccess(r)} access` : "Request taken back",
      ),
    (e: Error) => {
      warn(e.message);
      throw e;
    },
  );

function SendButton({ onSend }: { onSend: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  return (
    <Button
      size="sm"
      type="button"
      disabled={busy}
      onClick={() => {
        setBusy(true);
        void onSend().finally(() => setBusy(false));
      }}
    >
      {busy ? "Sending…" : "Send"}
    </Button>
  );
}

/** How long an approver gives it for: a tap each when there are few lengths, else a list. */
function GiveFor({ longest, value, onChange }: { longest: number; value: number; onChange: (m: number) => void }) {
  const lengths = lengthsUpTo(longest, longest);
  return (
    <div className="grid gap-2">
      <Label id="answer-length-label" htmlFor="answer-length" required>
        Give it for
      </Label>
      {lengths.length === 1 ? (
        <output id="answer-length" className="font-semibold">
          {lasting(longest)}
        </output>
      ) : lengths.length > 4 ? (
        <LengthPicker id="answer-length" longest={longest} asked={longest} value={value} onChange={onChange} />
      ) : (
        <ToggleGroup
          id="answer-length"
          type="single"
          aria-labelledby="answer-length-label"
          value={String(value)}
          onValueChange={(v) => v && onChange(Number(v))}
          className="w-full"
        >
          {lengths.map((m) => (
            <ToggleGroupItem key={m} value={String(m)} className="flex-1">
              {lasting(m)}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      )}
      <p className="m-0 flex items-center gap-1.5 text-[13px] text-muted-foreground" aria-live="polite">
        <Clock className="size-3.5 shrink-0" aria-hidden />
        Ends by itself {localDateTime(new Date(Date.now() + value * 60_000).toISOString())}
      </p>
    </div>
  );
}

function Answer({
  r,
  approve,
  onClose,
  onAnswered,
}: {
  r: AccessRequest;
  approve: boolean;
  onClose: () => void;
  onAnswered: (r: AccessRequest) => void;
}) {
  const [minutes, setMinutes] = useState(r.longest_minutes);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const go = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const why = note.trim() ? { note: note.trim() } : {};
    try {
      // Production, and tools that delete, ask a user with two-factor authentication on for a code first.
      const now = await withFreshCode(() =>
        send((c) =>
          c.answerAccessRequest(
            r.id,
            approve ? { decision: "approve", minutes, ...why } : { decision: "deny", ...why },
          ),
        ),
      );
      onAnswered(
        now ?? {
          ...r,
          state: approve ? "active" : "denied",
          can_approve: false,
          can_deny: false,
          can_send: false,
        },
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
    }
  };
  const title = approve ? `Give ${asker(r)} access?` : `Deny ${asker(r)}'s request?`;
  return (
    <Modal onClose={onClose} label={title}>
      <form className="contents" onSubmit={(e) => void go(e)} aria-label={title}>
        <ModalHeader icon={<Mark r={r} />} iconTone="plain">
          <ModalTitle>{title}</ModalTitle>
          <ModalDescription>
            {approve
              ? r.agent_id
                ? `${ofWhom(r)}. Only this agent gets it.`
                : "Their agents get it too."
              : `${r.agent_id ? `${ofWhom(r)}. ` : ""}The same request can be made again in an hour.`}
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid gap-4">
          <Asked r={r} note={nothingToGive(r)} />
          <Why r={r} />
          {approve && <GiveFor longest={r.longest_minutes} value={minutes} onChange={setMinutes} />}
          <div className="grid gap-1.5">
            <Label htmlFor="answer-note">Note</Label>
            <Textarea
              id="answer-note"
              rows={2}
              maxLength={500}
              value={note}
              placeholder={approve ? "Whoever asked reads it" : "Why not"}
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
          {approve && r.needs_code && (
            <p className="m-0 flex items-center gap-1.5 text-[13px] text-muted-foreground">
              <ShieldCheck className="size-3.5 shrink-0" aria-hidden />
              With two-factor authentication on, you enter a code next.
            </p>
          )}
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button variant="outline" type="button">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" variant={approve ? "default" : "destructive"} disabled={busy}>
            {busy && <Spinner />}
            {approve ? "Approve" : "Deny"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function MoreTime({
  r,
  onClose,
  onAsked,
}: {
  r: AccessRequest;
  onClose: () => void;
  onAsked: (r: AccessRequest | undefined) => void;
}) {
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const go = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    send((c) => c.askForMoreTime(r.id, { minutes, reason: reason.trim() })).then(onAsked, (e: Error) => {
      setError(e.message);
      setBusy(false);
    });
  };
  return (
    <Modal onClose={onClose} unsaved={reason.trim() !== ""} label="Ask for more time">
      <form className="contents" onSubmit={go} aria-label="Ask for more time">
        <ModalHeader icon={<Mark r={r} />} iconTone="plain">
          <ModalTitle>Ask for more time</ModalTitle>
          <ModalDescription>
            Someone approves it, as before. What you have now ends when it was going to.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="more-length" required>
              For how long, from the approval
            </Label>
            <LengthPicker id="more-length" longest={longestIn(r.needs_code)} value={minutes} onChange={setMinutes} />
          </div>
          <Reason value={reason} onChange={setReason} />
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button variant="outline" type="button">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" disabled={busy}>
            {busy && <Spinner />}
            Ask
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
