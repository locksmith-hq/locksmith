import { useImperativeHandle, useRef, type ComponentProps, type ReactNode } from "react";
import { ArrowUp, Check } from "lucide-react";
import { cn } from "cn";
import { AgentLogo } from "../agent-logo";
import { Badge } from "../badge";
import { ScopeChip } from "../scope-chip";
import { useArrivals } from "./arrivals.js";

export { useArrivals };

export interface TimelineProps extends Omit<ComponentProps<"ol">, "children"> {
  /** The entries, newest first for a log or first to last for a plan. Each takes `TimelineItem`'s props; `key` keeps an entry's place when the list changes. */
  items?: TimelineItemProps[];
  /** `TimelineItem`s, instead of `items`. */
  children?: ReactNode;
  /**
   * The entries rise into place one after another and the rail draws down between them, once, when the list
   * appears. Off under reduced motion. Leave it off on a list that updates live: `newestFirst` moves what is new there.
   * @default false
   */
  reveal?: boolean;
  /**
   * The rail runs on above the entries into an arrow up, "Newest first": new ones come in at the top. For a log, whose `items` or
   * `children` you pass in that order; not for a plan, nor under a `TimelineSubject`, whose own rail is there.
   * An entry that is added on top later slides in and pushes the others down, once; give each a `key` that stays. It does
   * not while the user has scrolled down, nor under reduced motion.
   * @default false
   */
  newestFirst?: boolean;
}

// What happened, or what is planned, on a rail of lamps: each entry is a key-tag node on the rail, its title and
// time, and a detail line under them. Tones colour the lamp as the Pill does, violet marks what an agent did, and a
// plan's states fill the rail in the brand colour up to the entry in progress. Put a TimelineSubject right before it
// to hang the rail from the session, project or secret the entries belong to.
export function Timeline({
  items,
  reveal = false,
  newestFirst = false,
  className,
  children,
  ref,
  ...props
}: TimelineProps) {
  const list = useRef<HTMLOListElement>(null);
  useImperativeHandle(ref, () => list.current!);
  useArrivals(list, { on: newestFirst });
  return (
    <>
      {newestFirst ? (
        <p data-slot="timeline-order" className="ls-timeline-order">
          <ArrowUp aria-hidden="true" /> Newest first
        </p>
      ) : null}
      <ol
        ref={list}
        data-slot="timeline"
        data-reveal={reveal || undefined}
        className={cn("ls-timeline", className)}
        {...props}
      >
        {children ?? (items || []).map(({ key, ...it }, i) => <TimelineItem key={key ?? i} {...it} />)}
      </ol>
    </>
  );
}

export interface TimelineItemProps extends Omit<ComponentProps<"li">, "title"> {
  /** What happened, as a short heading: "Push signed for acme/payments-api". */
  title: ReactNode;
  /** When, as text: "2 min ago", "12 March". On a plan, where the entry stands: "Done", "In progress", "Next". */
  when?: ReactNode;
  /** The machine-readable time for `when`, as an ISO string. */
  dateTime?: string;
  /** `agent` paints the node violet and adds the "by agent" badge. */
  by?: "agent";
  /** `live`, `warning` or `danger` colours the node, as the Pill colours its lamp. */
  tone?: "live" | "warning" | "danger";
  /**
   * A step of a plan: `done` fills the node and the rail below it in the brand colour, `current` rings the node and
   * lets it breathe, `upcoming` leaves it hollow on a dashed rail. Leave it out for a log of events.
   */
  state?: "done" | "current" | "upcoming";
  /** A small icon in the node, instead of the lamp. A `done` entry shows a check without one. */
  icon?: ReactNode;
  /** What the entry used, one key tag each: `git`, `http`, `stripe-live`. */
  tags?: string[];
}

// One entry. `children` is its detail line.
export function TimelineItem({
  title,
  when,
  dateTime,
  by,
  tone,
  state,
  icon,
  tags = [],
  className,
  children,
  ...props
}: TimelineItemProps) {
  const mark = icon ?? (state === "done" ? <Check /> : null);
  return (
    <li
      data-slot="timeline-item"
      data-tone={tone}
      data-by={by}
      data-state={state}
      aria-current={state === "current" ? "step" : undefined}
      className={cn("ls-timeline-item", className)}
      {...props}
    >
      <span className="ls-timeline-node" aria-hidden="true">
        {mark}
      </span>
      <div className="ls-timeline-body">
        <div className="ls-timeline-head">
          <span className="ls-timeline-title">
            {title}
            {by ? (
              <>
                {" "}
                <Badge data-by="agent">by agent</Badge>
              </>
            ) : null}
          </span>
          {when != null ? <time dateTime={dateTime}>{when}</time> : null}
        </div>
        {children ? <div className="ls-timeline-detail ls-muted">{children}</div> : null}
        {tags.length ? (
          <div className="ls-timeline-tags">
            {tags.map((t) => (
              <ScopeChip key={t}>{t}</ScopeChip>
            ))}
          </div>
        ) : null}
      </div>
    </li>
  );
}

export interface TimelineSubjectProps extends Omit<ComponentProps<"div">, "title"> {
  /** The agent's product mark (`AgentLogo`'s `logo`): `claude`, `cursor`, `openai`... Drawn at the head of the rail. */
  logo?: string | null | undefined;
  /** Any other icon at the head of the rail, when there is no `logo`: the brand `Mark`, a lucide icon. */
  icon?: ReactNode;
  /** What the entries belong to: the agent's name, the project, the secret. */
  title: ReactNode;
  /** A short id or note after the title, in mono: the session's token id. */
  badge?: ReactNode;
  /** One line under the title: the command and project, what the plan is for. */
  detail?: ReactNode;
  /** The right-hand side: a `Pill`, a `LeaseTimer`. */
  aside?: ReactNode;
}

// The head of a timeline: the session, project or secret its entries belong to, with the rail hanging from its mark,
// as the landing page shows an agent session with its activity under it. Place it right before the Timeline.
export function TimelineSubject({
  logo,
  icon,
  title,
  badge,
  detail,
  aside,
  className,
  ...props
}: TimelineSubjectProps) {
  return (
    <div data-slot="timeline-subject" className={cn("ls-timeline-subject", className)} {...props}>
      {logo !== undefined && logo !== null ? (
        <AgentLogo logo={logo} size={32} className="ls-timeline-subject-mark" />
      ) : (
        <span className="ls-timeline-subject-mark ls-timeline-subject-icon" aria-hidden="true">
          {icon}
        </span>
      )}
      <div className="ls-timeline-subject-main">
        <div className="ls-timeline-subject-title">
          <span className="ls-timeline-subject-name">{title}</span>
          {badge ? <span className="ls-timeline-subject-badge">{badge}</span> : null}
        </div>
        {detail ? <div className="ls-timeline-subject-detail">{detail}</div> : null}
      </div>
      {aside ? <div className="ls-timeline-subject-aside">{aside}</div> : null}
    </div>
  );
}
