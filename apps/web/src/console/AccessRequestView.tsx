// How a request for access looks on Approvals: its card in the list, and what is asked for with everything that has
// happened to it. What can be done with a request is in AccessRequests.tsx; these pieces only show it.
import type { AccessRequest } from "@locksmith/control-plane-client";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Badge } from "@locksmith-hq/ui/badge";
import { LeaseTimer } from "@locksmith-hq/ui/lease-timer";
import { Pill } from "@locksmith-hq/ui/pill";
import { ScopeChip } from "@locksmith-hq/ui/scope-chip";
import { Timeline, type TimelineItemProps } from "@locksmith-hq/ui/timeline";
import { Clock, Layers } from "lucide-react";
import type { ReactNode } from "react";
import { lasting, levelLabel } from "./AskForAccess";
import { ago, plural } from "./kit";
import { ServerLogo } from "./pages/mcp-logo";
import { localDateTime } from "./time";

/** Who gets the access: the agent that asked, else the user. */
export const asker = (r: Pick<AccessRequest, "agent_name" | "user_name">) =>
  r.agent_name ?? r.user_name ?? "A former user";

const waits = (r: AccessRequest) => r.state === "draft" || r.state === "open";
/** No yes can give anything: there is no such MCP server, or its tools are open or closed already. */
const givesNothing = ({ server }: AccessRequest) => !!server && (!server.id || server.opens === 0);
/** Whether the viewer is the one who acts next: they can say yes or send it on, or a no is all there is to say. */
const isYours = (r: AccessRequest) => r.can_approve || r.can_send || (waits(r) && r.can_deny && givesNothing(r));

/** The list's groups, in the order they show. Every state is in exactly one. */
const GROUPS: [title: string, has: (r: AccessRequest) => boolean][] = [
  ["Waits for you", isYours],
  ["Waits for someone else", (r) => waits(r) && !isYours(r)],
  ["Has access now", (r) => r.state === "active"],
  ["Over", (r) => !waits(r) && r.state !== "active"],
];
const groupOf = (r: AccessRequest) => GROUPS.findIndex(([, has]) => has(r));
/** The rows group by group, each group in the order the rows came. */
export const byGroup = (rows: readonly AccessRequest[]) =>
  GROUPS.flatMap((_, g) => rows.filter((r) => groupOf(r) === g));

/** The rows of one page under their groups' titles. `all` is every row there is, for the counts. */
export function Groups({
  rows,
  all,
  children,
}: {
  rows: readonly AccessRequest[];
  all: readonly AccessRequest[];
  children: (r: AccessRequest) => ReactNode;
}) {
  return GROUPS.map(([title, has]) => {
    const here = rows.filter(has);
    return here.length === 0 ? null : (
      <section key={title} className="grid gap-2.5" aria-label={title}>
        <h2 className="m-0 flex items-center gap-2 text-[13px] font-semibold text-muted-foreground">
          {title}
          <span className="rounded-sm bg-(--track) px-1.5 font-mono text-[11px] leading-[18px] text-foreground">
            {all.filter(has).length}
          </span>
        </h2>
        <ul className="m-0 grid list-none gap-2.5 p-0" aria-label={`${title}: requests`}>
          {here.map(children)}
        </ul>
      </section>
    );
  });
}

export function Mark({ r, size = 32 }: { r: AccessRequest; size?: 32 | 36 }) {
  return r.agent_id ? (
    <AgentLogo name={r.agent_name ?? "agent"} type={r.user_id ? "person" : "agent_identity"} size={size} />
  ) : (
    <PictureAvatar name={asker(r)} className={size === 36 ? "size-9" : "size-8"} />
  );
}

/** Whose agent it is; nothing for a user, whose name says it. */
export const ofWhom = (r: AccessRequest) =>
  !r.agent_id
    ? null
    : r.can_withdraw || r.can_extend
      ? "Your agent"
      : r.user_name
        ? `Agent of ${r.user_name}`
        : "Agent of the workspace";

/** What is asked for: key tags, or the MCP server and which of its tools. `most` keys show, then how many more. */
function What({ r, most = 2 }: { r: AccessRequest; most?: number }) {
  if (r.server)
    return (
      <span className="inline-flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1.5 font-semibold">
          {r.server.id && (
            <ServerLogo catalogKey={r.server.catalog_key} icon={r.server.icon} name={r.server.name} size={16} />
          )}
          {r.server.name}
        </span>
        <span className="text-muted-foreground">{levelLabel(r.server.risk_max)}</span>
      </span>
    );
  if (!r.items.length) return <ScopeChip icon={<Layers />}>every secret</ScopeChip>;
  return (
    <span className="inline-flex max-w-full flex-wrap items-center gap-1.5">
      {r.items.slice(0, most).map((s) => (
        <ScopeChip key={s.id} className="max-w-full">
          <span className="truncate">{s.name}</span>
        </ScopeChip>
      ))}
      {r.items.length > most && (
        <span className="text-[13px] text-muted-foreground">+{r.items.length - most} more</span>
      )}
    </span>
  );
}

function Where({ r }: { r: AccessRequest }) {
  if (r.server) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-2 text-[13px] text-muted-foreground">
      <span className="wrap-anywhere">
        {r.project_name} / {r.environment_name}
      </span>
      {/* An environment whose name says production needs no second word for it. */}
      {r.production && !/^prod/i.test(r.environment_name ?? "") && <Badge variant="outline">Production</Badge>}
    </span>
  );
}

const DAY = 86_400_000;

function StateMark({ r }: { r: AccessRequest }) {
  // Only the last day counts down: before it, a number of hours says less than the date beside it.
  if (r.state === "active")
    return r.ends_at && Date.parse(r.ends_at) - Date.now() <= DAY ? (
      <LeaseTimer label="Access" expiresAt={Date.parse(r.ends_at)} total={minutesOf(r) * 60_000} />
    ) : (
      <Pill tone="live">Has access</Pill>
    );
  if (r.state === "denied") return <Pill tone="danger">Denied</Pill>;
  if (waits(r)) return isYours(r) ? <Pill tone="warning">Waits for you</Pill> : <Pill>Waiting</Pill>;
  return <Pill>{r.state === "ended" ? "Ended" : r.state === "expired" ? "Not answered" : "Taken back"}</Pill>;
}

/** How long the access was given for: an approver may give less than was asked. */
const minutesOf = (r: AccessRequest) =>
  r.decided_at && r.ends_at
    ? Math.max(1, Math.round((Date.parse(r.ends_at) - Date.parse(r.decided_at)) / 60_000))
    : r.minutes;

/** One request in the list. `next` says why it is the viewer's to answer, or who answers; `children` are its buttons. */
export function RequestCard({
  r,
  next,
  onOpen,
  children,
}: {
  r: AccessRequest;
  next: string | null;
  onOpen: () => void;
  children?: ReactNode;
}) {
  const yours = isYours(r);
  return (
    <li className="overflow-hidden rounded-xl border border-border bg-card shadow-(--shadow-xs)">
      <button
        type="button"
        onClick={onOpen}
        className="grid w-full cursor-pointer grid-cols-[auto_minmax(0,1fr)] gap-x-3 border-0 bg-transparent p-4 text-left hover:bg-(--state-hover)"
      >
        <Mark r={r} size={36} />
        <span className="grid min-w-0 gap-2">
          <span className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1.5">
            <span className="min-w-0">
              <span className="block text-[14px] leading-5 font-semibold wrap-anywhere">{asker(r)}</span>
              <span className="block text-[13px] text-muted-foreground">
                {[ofWhom(r), `asked ${ago(Date.parse(r.created_at) / 1000)}`].filter(Boolean).join(" · ")}
              </span>
            </span>
            {/* The group says whose turn it is, so a card that waits for the viewer says how long it is for instead. */}
            {yours ? (
              <span className="inline-flex items-center gap-1.5 text-[13px] whitespace-nowrap text-muted-foreground">
                <Clock className="size-3.5" aria-hidden /> for {lasting(r.minutes)}
              </span>
            ) : (
              <StateMark r={r} />
            )}
          </span>
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px]">
            <What r={r} />
            <Where r={r} />
          </span>
          <span className="line-clamp-2 text-[13px] wrap-anywhere">“{r.reason}”</span>
          {!yours && next && <span className="text-[13px] text-muted-foreground">{next}</span>}
        </span>
      </button>
      {yours && (
        <div className="flex flex-wrap items-center gap-2 border-t border-border bg-secondary px-4 py-2.5">
          <span className="mr-auto min-w-0 text-[13px] text-muted-foreground">{next}</span>
          {children}
        </div>
      )}
    </li>
  );
}

/** What is asked for, whole. On its own in the answer's window; in the side panel with its state. */
export function Asked({ r, note, state = false }: { r: AccessRequest; note?: string | null; state?: boolean }) {
  const s = r.server;
  const more = s
    ? note
      ? `${note}.`
      : typeof s.opens === "number" && s.opens > 0
        ? `Opens ${plural(s.opens, "tool")}; ${s.stays_closed ? `${s.stays_closed} stay closed` : "none stay closed"}`
        : null
    : [
        r.items.length ? null : "New secrets of the environment are included.",
        r.can_change ? "Can also save new versions." : null,
      ]
        .filter(Boolean)
        .join(" ");
  return (
    <div className="grid justify-items-start gap-2.5 rounded-xl border border-border bg-(--well) p-4 text-[13px]">
      {state && (
        <span className="flex w-full items-center justify-between gap-3">
          <span className="font-semibold">Access to</span>
          <StateMark r={r} />
        </span>
      )}
      <What r={r} most={10} />
      <Where r={r} />
      {more && <span className="text-muted-foreground">{more}</span>}
    </div>
  );
}

/** The reason, word for word. An agent's is its own claim, and says so. */
export const Reason = ({ r }: { r: AccessRequest }) => (
  <p className="m-0 text-[13px] whitespace-pre-wrap wrap-anywhere">
    <span className="text-foreground">{r.reason}</span>
    {r.agent_id && <span className="text-muted-foreground"> The agent wrote this. Nobody checked it.</span>}
  </p>
);

const BASIS: Record<string, string> = {
  own_agent: "For their own agent",
  manager: "As their manager",
  project_admin: "As an admin of the project",
  steward: "As a steward of the server",
  owner: "As an owner or admin of the workspace",
};

/** Everything that happened to a request and what comes next, on one rail. `next` is who answers. */
export function Story({ r, next }: { r: AccessRequest; next: string | null }) {
  const items: TimelineItemProps[] = [
    {
      title: `${asker(r)} asked`,
      when: localDateTime(r.created_at),
      state: "done",
      children: <Reason r={r} />,
    },
  ];
  if (waits(r)) {
    items.push(
      {
        title: isYours(r) ? (r.can_send ? "You send it on" : "You answer") : "Someone answers",
        when: "Now",
        state: "current",
        children: (
          <>
            {next && <span className="block">{next}</span>}
            <span className="block">Closes {localDateTime(r.closes_at)} if nobody answers</span>
          </>
        ),
      },
      {
        title: "Access starts",
        when: "Next",
        state: "upcoming",
        children: `For ${lasting(r.minutes)}`,
      },
      { title: "Access ends by itself", when: "After that", state: "upcoming" },
    );
  } else if (r.state === "expired" || r.state === "withdrawn") {
    items.push(
      r.state === "expired"
        ? {
            title: "Nobody answered",
            when: localDateTime(r.closes_at),
            state: "done",
          }
        : { title: "Taken back", state: "done" },
    );
  } else {
    const basis = r.basis ? BASIS[r.basis] : undefined;
    const denied = r.state === "denied";
    items.push({
      title: `${r.decided_by_name ?? "A former user"} ${denied ? "denied it" : "approved it"}`,
      when: r.decided_at ? localDateTime(r.decided_at) : undefined,
      ...(denied ? { tone: "danger" as const } : { state: "done" as const }),
      children:
        basis || r.note ? (
          <>
            {basis && <span className="block">{basis}</span>}
            {r.note && <span className="block text-foreground wrap-anywhere">“{r.note}”</span>}
          </>
        ) : undefined,
    });
    if (r.state === "active")
      items.push({
        title: "Has access",
        when: "Now",
        state: "current",
        children: r.ends_at && `Ends by itself ${localDateTime(r.ends_at)}`,
      });
    if (r.state === "ended") {
      const early = r.ended_at && r.ends_at && Date.parse(r.ended_at) < Date.parse(r.ends_at);
      items.push({
        title: early ? "Access was ended early" : "Access ended by itself",
        when: localDateTime((r.ended_at ?? r.ends_at)!),
        state: "done",
      });
    }
  }
  return <Timeline items={items} />;
}
