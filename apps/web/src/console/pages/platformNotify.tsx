// Notification center: inbox, channels and rules. Sample data; nothing is sent.
import { Check, Undo2 } from "lucide-react";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Card } from "@locksmith-hq/ui/card";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { Dropdown, Option } from "../../Dropdown";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Switch } from "@locksmith-hq/ui/switch";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import type { NotificationChannels, NotificationRule, NotifyKind } from "@locksmith/control-plane-client";
import { live } from "../data";
import { can } from "../permissions";
import { remote, write } from "../live";
import { Crumbs, Empty, Head, Icon, NOW, ago, localDateTime, plural, type IconName, type PageProps } from "../kit";
import { timeTitle } from "../time";
import {
  CHANNEL_NAME,
  EVENTS,
  META,
  WHO,
  useChannels,
  useNotices,
  useRules,
  type Channel,
  type ChannelId,
  type Notice,
  type NoticeMeta,
  type Rule,
  type Who,
} from "./platform-store";
import "../settings.css";
import "./platform.css";
import { paid } from "../paid";
import { GateBadge, Locked, useLocked } from "../plans";

export const PRODUCT_ICON: Record<string, IconName> = {
  "Agent Gateway": "relay",
  "Secret Management": "key",
  Security: "search",
  Certificates: "doc",
  "Access Broker": "db",
  Organization: "sessions",
};
const TABS: [string, string][] = [
  ["", "Inbox"],
  ["channels", "Channels"],
  ["rules", "Rules"],
];

/** Channels and rules are for whoever manages notifications; a member's notification center is the inbox alone. */
const sets = () => !live.on || can("notifications.manage");
const tabsFor = () => (sets() ? TABS : TABS.filter(([k]) => k === ""));

const FALLBACK: NoticeMeta = {
  action: "Open",
  sent: [{ channel: "inapp", to: "You", ok: true, note: "Delivered" }],
};
const needsAction = (n: Notice) => n.level !== "info";
/** What makes two notices repeats of one: how urgent they are, what happened and why. */
const sameNotice = (n: Notice) => [n.level, n.title, n.body].join("\n");
const dayOf = (at: number) => {
  const d = Math.floor((NOW - at) / 86400);
  return d < 1 ? "Today" : d < 2 ? "Yesterday" : d < 7 ? "Earlier this week" : "Older";
};

export function Tabs({ at, unread }: { at: string; unread: number }) {
  return (
    <>
      <PageTabs
        label="Notification center"
        current={at || "index"}
        className="mb-5"
        items={tabsFor().map(([k, label]) => ({
          id: k || "index",
          href: k ? `#/notifications/${k}` : "#/notifications",
          label: (
            <>
              {label}
              {k === "" && unread > 0 && <span className="n">{unread} unread</span>}
              {k === "channels" && <GateBadge feature="channels" />}
            </>
          ),
        }))}
      />
    </>
  );
}

export function Notifications({ sub, say }: PageProps) {
  const noChannels = useLocked("channels");
  const Channels = paid.pages["notifications/channels"];
  const [notices] = useNotices();
  const unread = notices.filter((x) => !x.read).length;
  // A member who opens Channels or Rules by address gets the inbox: those tabs are not theirs.
  const at = !sub ? "" : TABS.some(([k]) => k === sub) ? (tabsFor().some(([k]) => k === sub) ? sub : "") : "detail";
  return (
    <section>
      {at === "detail" ? (
        <Detail id={sub ?? ""} say={say} />
      ) : (
        <>
          {at === "" && <Inbox say={say} unread={unread} />}
          {at === "channels" &&
            (Channels && !noChannels ? (
              <Channels say={say} unread={unread} />
            ) : (
              <>
                <Head title="Notifications" />
                <Tabs at="channels" unread={unread} />
                <Locked feature="channels" />
              </>
            ))}
          {at === "rules" && (live.on ? <LiveRules unread={unread} say={say} /> : <Rules unread={unread} />)}
        </>
      )}
    </section>
  );
}

/* ---------- Inbox ---------- */

function Inbox({ say, unread }: { say: PageProps["say"]; unread: number }) {
  const [notices, setNotices] = useNotices();
  // The inbox holds what is still unread; marking one read clears it from there into Read, like clearing a pile.
  const [view, setView] = useState<"inbox" | "action" | "read">("inbox");
  const inView = (x: Notice) => (view === "read" ? x.read : !x.read && (view === "inbox" || needsAction(x)));
  const shown = notices.filter(inView).sort((a, b) => b.at - a.at);
  // Rows on their way out of the inbox: they slide away, then move to Read.
  const [leaving, setLeaving] = useState<Set<string>>(new Set());
  const still = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  const clear = (ids: string[], read: boolean) => {
    if (still()) return ids.forEach((id) => setRead(id, read));
    setLeaving((l) => new Set([...l, ...ids]));
    setTimeout(() => {
      ids.forEach((id) => setRead(id, read));
      setLeaving((l) => new Set([...l].filter((id) => !ids.includes(id))));
    }, 220);
  };
  const days = [...new Set(shown.map((x) => dayOf(x.at)))];
  const setRead = (id: string, read: boolean) =>
    write(
      (r) => r.readNotices(id),
      () => setNotices((ns) => ns.map((x) => (x.id === id ? { ...x, read } : x))),
      (m) => say(m),
    );

  // Repeats of one notice on one day (the same agent blocked again and again) show as one row with a count, which
  // opens to every one of them. Only notices that say the same thing: one that needs action never folds under a row
  // that does not, and one reason never stands for another.
  const [open, setOpen] = useState<Set<string>>(new Set());
  const groups = (list: Notice[]) => {
    const by = new Map<string, Notice[]>();
    for (const x of list) by.set(sameNotice(x), [...(by.get(sameNotice(x)) ?? []), x]);
    return [...by.values()];
  };
  const markAll = (xs: Notice[]) =>
    clear(
      xs.filter((x) => !x.read).map((x) => x.id),
      true,
    );
  const group = (xs: Notice[]) => {
    const [first, ...rest] = xs as [Notice, ...Notice[]];
    if (rest.length === 0) return row(first);
    const key = `${dayOf(first.at)}|${sameNotice(first)}`;
    const shownAll = open.has(key);
    const toggle = () =>
      setOpen((o) => {
        const n = new Set(o);
        if (n.has(key)) n.delete(key);
        else n.add(key);
        return n;
      });
    return (
      <Fragment key={key}>
        {row(first, {
          count: xs.length,
          unread: xs.filter((x) => !x.read).length,
          more: (
            <Button variant="ghost" size="sm" type="button" aria-expanded={shownAll} onClick={toggle}>
              {shownAll ? "Hide repeats" : `Show all ${xs.length}`}
            </Button>
          ),
          readAll: () => markAll(xs),
        })}
        {shownAll && rest.map((x) => row(x))}
      </Fragment>
    );
  };

  const row = (
    x: Notice,
    many?: {
      count: number;
      unread: number;
      more: ReactNode;
      readAll: () => void;
    },
  ) => {
    const meta = META[x.id] ?? FALLBACK;
    return (
      <li
        key={x.id}
        className="row grid grid-cols-[32px_minmax(0,1fr)] gap-3.5 px-4 py-3.5 not-first:border-t not-first:border-border pf-row"
        data-unread={!x.read}
        data-leaving={leaving.has(x.id) || undefined}
      >
        <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground">
          <Icon name={PRODUCT_ICON[x.product] ?? "alert"} />
        </span>
        <div className="pf-main">
          {/* Where it came from and how urgent, then what happened; the actions sit beside the first line, or last on a phone. */}
          <div className="pf-meta">
            <span className="pf-when" title={timeTitle(x.at)}>
              {x.product} · {many ? `last ${ago(x.at)}` : ago(x.at)}
            </span>
            {x.level === "urgent" && (
              <span className="pf-flag" data-l="urgent">
                Urgent
              </span>
            )}
            {x.level === "action" && (
              <span className="pf-flag" data-l="action">
                Needs action
              </span>
            )}
            {many && <span className="pf-flag">{many.count} times</span>}
          </div>
          <a className="pf-title" href={`#/notifications/${x.id}`}>
            {x.title}
          </a>
          <p className="pf-body">{x.body}</p>
          <span className="pf-acts">
            {x.href && (
              // One quiet button per row: the Urgent and Needs action flags carry the weight, not a column of fills.
              <Button asChild size="sm" variant="outline">
                <a href={x.href}>{meta.action}</a>
              </Button>
            )}
            {many?.more}
            {many && many.unread > 0 && (
              <Button variant="ghost" size="sm" type="button" onClick={many.readAll}>
                Mark all read
              </Button>
            )}
            {/* Connected, read is for good: the API keeps no "mark unread". */}
            {!many && !(live.on && x.read) && (
              <Button
                variant="ghost"
                size="icon-sm"
                type="button"
                aria-label={x.read ? `Move back to the inbox: ${x.title}` : `Mark read: ${x.title}`}
                title={x.read ? "Move back to the inbox" : "Mark read"}
                onClick={() => clear([x.id], !x.read)}
              >
                {x.read ? <Undo2 /> : <Check />}
              </Button>
            )}
          </span>
        </div>
      </li>
    );
  };

  return (
    <>
      <Head title="Notifications">
        <Button
          variant="outline"
          type="button"
          disabled={unread === 0}
          onClick={() =>
            write(
              (r) => r.readNotices(),
              () => {
                setNotices((ns) => ns.map((x) => ({ ...x, read: true })));
                say("Marked everything read");
              },
              (m) => say(m),
            )
          }
        >
          Mark all read
        </Button>
      </Head>
      <Tabs at="" unread={unread} />
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(view)} aria-label="Show">
          {(
            [
              ["inbox", "Unread", unread],
              ["action", "Needs action", notices.filter((x) => !x.read && needsAction(x)).length],
              ["read", "Read", notices.length - unread],
            ] as const
          ).map(([k, label, count]) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setView(k)}>
              {label}
              <span className="n">{count}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <Empty icon="alert">
          <b>{view === "read" ? "Nothing read yet." : "All caught up."}</b> When an agent is blocked or a key needs
          attention, it shows up here.
        </Empty>
      ) : (
        days.map((d) => (
          <div key={d}>
            <h2 className="pf-day">{d}</h2>
            <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs pf-list">
              {groups(shown.filter((x) => dayOf(x.at) === d)).map(group)}
            </ul>
          </div>
        ))
      )}
    </>
  );
}

/** One notice and who was told: the place to see that a Slack or webhook delivery failed. */
function Detail({ id, say }: { id: string; say: PageProps["say"] }) {
  const [notices, setNotices] = useNotices();
  const x = notices.find((v) => v.id === id);
  if (!x) {
    return (
      <>
        <Head title="Notification not found" />
        <Empty icon="search">
          <b>No notification with that address.</b> <a href="#/notifications">Back to the inbox</a>.
        </Empty>
      </>
    );
  }
  const meta = META[x.id] ?? FALLBACK;
  const failed = meta.sent.filter((s) => !s.ok).length;
  return (
    <>
      <Crumbs trail={[["Notifications", "#/notifications"], [x.title]]} />
      <Head title={x.title}>
        {!x.read && (
          <Button
            variant="outline"
            type="button"
            onClick={() =>
              write(
                (r) => r.readNotices(x.id),
                () => {
                  setNotices((ns) => ns.map((v) => (v.id === x.id ? { ...v, read: true } : v)));
                  say("Marked read");
                },
                (m) => say(m),
              )
            }
          >
            <Check />
            Mark read
          </Button>
        )}
        {x.href && (
          <Button asChild>
            <a href={x.href}>{meta.action}</a>
          </Button>
        )}
      </Head>
      {/* What happened first, then who heard about it. */}
      <Card variant="panel" className="panel block pf-block">
        <p className="pf-detail-body">{x.body}</p>
        <dl className="pf-facts">
          <div>
            <dt>Product</dt>
            <dd>
              <Icon name={PRODUCT_ICON[x.product] ?? "alert"} />
              {x.product}
            </dd>
          </div>
          <div>
            <dt>Received</dt>
            <dd title={timeTitle(x.at)}>{localDateTime(x.at)}</dd>
          </div>
          <div>
            <dt>Urgency</dt>
            <dd>
              {x.level === "info" ? (
                "For your information"
              ) : (
                <span className="pf-flag" data-l={x.level}>
                  {x.level === "urgent" ? "Urgent" : "Needs action"}
                </span>
              )}
            </dd>
          </div>
          <div>
            <dt>Status</dt>
            <dd>{x.read ? "Read" : "Unread"}</dd>
          </div>
        </dl>
      </Card>
      <Card variant="panel" className="panel block">
        <h2>Who was told</h2>
        <p className="text-muted-foreground">
          {failed
            ? `${plural(failed, "delivery")} failed. The inbox copy still arrived.`
            : "Every delivery went through."}
        </p>
        <div className="table-wrap pf-scroll pf-gap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Channel</TableHead>
                <TableHead>Sent to</TableHead>
                <TableHead>Result</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {meta.sent.map((s) => (
                <TableRow key={s.channel}>
                  <TableCell className="font-medium">{CHANNEL_NAME[s.channel]}</TableCell>
                  <TableCell className="[overflow-wrap:anywhere]">{s.to}</TableCell>
                  <TableCell>
                    <span className="pf-res" data-ok={s.ok}>
                      {s.ok ? "Delivered" : `Failed: ${s.note}`}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
        {sets() && (
          <p className="hint">
            Who is told, and where, is set by <a href="#/notifications/rules">the rules</a>.
          </p>
        )}
      </Card>
    </>
  );
}

/* ---------- Rules ---------- */

function Rules({ unread }: { unread: number }) {
  const [chs] = useChannels();
  const [rules, setRules] = useRules();
  const cols = chs.filter((c) => c.status !== "off");
  const toggle = (ev: string, ch: ChannelId) =>
    setRules((r) => {
      const cur = r[ev] ?? { on: [], who: "Owners and admins" as Who };
      return {
        ...r,
        [ev]: {
          ...cur,
          on: cur.on.includes(ch) ? cur.on.filter((x) => x !== ch) : [...cur.on, ch],
        },
      };
    });
  const setWho = (ev: string, who: Who) => setRules((r) => ({ ...r, [ev]: { on: r[ev]?.on ?? [], who } }));
  return (
    <>
      <Head title="Notifications" />
      <Tabs at="rules" unread={unread} />
      <div className="table-wrap pf-scroll">
        <Table className="pf-matrix">
          <TableHeader>
            <TableRow>
              <TableHead>Event</TableHead>
              <TableHead>Who is told</TableHead>
              {cols.map((c) => (
                <TableHead key={c.id} className="pf-c">
                  {CHANNEL_NAME[c.id]}
                  <small>
                    {c.status === "attention" ? "Needs attention" : c.id === "inapp" ? "Always on" : "Connected"}
                  </small>
                </TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {EVENTS.map((e, i) => (
              <RuleRows
                key={e.id}
                id={e.id}
                label={e.label}
                about={e.about}
                product={e.product}
                first={e.product !== EVENTS[i - 1]?.product}
                cols={cols}
                rule={rules[e.id]}
                toggle={toggle}
                setWho={setWho}
              />
            ))}
          </TableBody>
        </Table>
      </div>
      <p className="hint">
        The in-app inbox always receives everything. A column appears here once its channel is connected under{" "}
        <a href="#/notifications/channels">Channels</a>.
      </p>
    </>
  );
}

function RuleRows({
  id,
  label,
  about,
  product,
  first,
  cols,
  rule,
  toggle,
  setWho,
}: {
  id: string;
  label: string;
  about: string;
  product: string;
  first: boolean;
  cols: Channel[];
  rule: Rule | undefined;
  toggle: (ev: string, ch: ChannelId) => void;
  setWho: (ev: string, who: Who) => void;
}) {
  return (
    <>
      {first && (
        <TableRow className="area">
          <TableHead colSpan={cols.length + 2} scope="colgroup">
            {product}
          </TableHead>
        </TableRow>
      )}
      <TableRow>
        <TableCell>
          <span className="font-medium">{label}</span>
          <br />
          <span className="text-muted-foreground">{about}</span>
        </TableCell>
        <TableCell>
          <Dropdown
            aria-label={`Who is told about ${label}`}
            value={rule?.who ?? "Owners and admins"}
            onChange={(x) => setWho(id, x as Who)}
          >
            {WHO.map((w) => (
              <Option key={w}>{w}</Option>
            ))}
          </Dropdown>
        </TableCell>
        {cols.map((c) => {
          const locked = c.id === "inapp";
          return (
            <TableCell key={c.id} className="pf-c">
              <Checkbox
                checked={locked || (rule?.on.includes(c.id) ?? false)}
                disabled={locked}
                aria-label={`${label}: ${CHANNEL_NAME[c.id]}${locked ? " (always on)" : ""}`}
                title={locked ? "Always on" : undefined}
                onCheckedChange={() => toggle(id, c.id)}
              />
            </TableCell>
          );
        })}
      </TableRow>
    </>
  );
}

/* ---------- Rules, connected to the API ---------- */

/** What each kind is, in the words of the rules page, grouped by product as in the sample matrix. */
const KINDS: {
  kind: NotifyKind;
  product: string;
  label: string;
  about: string;
}[] = [
  {
    kind: "agents.paused",
    product: "Agent Gateway",
    label: "All agents paused",
    about: "Someone stopped every agent at once.",
  },
  {
    kind: "agents.resumed",
    product: "Agent Gateway",
    label: "Agents resumed",
    about: "The agents may work again.",
  },
  {
    kind: "session.revoked",
    product: "Agent Gateway",
    label: "Agent session revoked",
    about: "A live session, or all of them, was ended.",
  },
  {
    kind: "agent.deleted",
    product: "Agent Gateway",
    label: "Agent deleted",
    about: "Its tokens and grants stop working.",
  },
  {
    kind: "grant.revoked",
    product: "Agent Gateway",
    label: "Grant revoked",
    about: "An agent lost access to a secret.",
  },
  {
    kind: "relay.denied",
    product: "Agent Gateway",
    label: "Request blocked",
    about: "Locksmith refused an agent's request.",
  },
  {
    kind: "git.denied",
    product: "Agent Gateway",
    label: "Git request blocked",
    about: "Locksmith refused a git call.",
  },
  {
    kind: "workspace.held",
    product: "Organization",
    label: "Workspace activity paused",
    about: "Billing, security or a quota stopped part or all of the workspace.",
  },
  {
    kind: "workspace.released",
    product: "Organization",
    label: "Workspace activity resumed",
    about: "What was paused works again.",
  },
  {
    kind: "audit_stream.failing",
    product: "Organization",
    label: "Audit stream failing",
    about: "A destination has refused every batch for an hour.",
  },
  {
    kind: "notification_channel.failing",
    product: "Organization",
    label: "Alert channel failing",
    about: "Alerts no longer reach a Slack or Microsoft Teams channel. Owners and admins are told.",
  },
  {
    kind: "scim.needs_attention",
    product: "Organization",
    label: "SCIM provisioning needs attention",
    about:
      "What your identity provider asks for was refused for over an hour. Owners and admins are told, at most once a day.",
  },
  {
    kind: "sso.needs_attention",
    product: "Organization",
    label: "Single sign-on needs attention",
    about:
      "Users were refused for over an hour, or the identity provider's certificate expires within 30 days. Owners and admins are told.",
  },
  {
    kind: "mcp.server_needs_attention",
    product: "Agent Gateway",
    label: "MCP server needs attention",
    about:
      "An MCP server stopped working: its secret was deleted, or agents that have access kept failing to reach it for over a minute. Owners and admins are told.",
  },
  {
    kind: "mcp.server_reconnected",
    product: "Agent Gateway",
    label: "MCP server connected again",
    about: "A disconnected MCP server answers again. Owners and admins are told in the inbox.",
  },
  {
    kind: "access_request.opened",
    product: "Agent Gateway",
    label: "Agent asks for access",
    about: "An agent asked for access it does not have. Its user is told, and approves it or sends it on.",
  },
  {
    kind: "access_request.sent",
    product: "Secret Management",
    label: "Access request to answer",
    about: "A user or an agent asked for access. The project's admins and the workspace's owners and admins are told.",
  },
  {
    kind: "access_request.decided",
    product: "Secret Management",
    label: "Access request answered",
    about: "A request was approved, denied or closed. Whoever asked, or whose agent did, is told.",
  },
  {
    kind: "secret.change_requested",
    product: "Secret Management",
    label: "Secret change needs approval",
    about: "Someone changed a secret where changes need approval. The users who may approve it are told.",
  },
  {
    kind: "secret.change_decided",
    product: "Secret Management",
    label: "Secret change decided",
    about: "A change that waited was approved, denied or closed. The user who asked is told.",
  },
  {
    kind: "secret.change_approval_given",
    product: "Secret Management",
    label: "Secret change to approve next",
    about: "A change got the approvals of one step. The users who approve the next one are told.",
  },
  {
    kind: "secret.change_bypassed",
    product: "Secret Management",
    label: "Secret changed without approval",
    about: "Someone used the emergency bypass on their own change. Owners, admins and its approvers are told.",
  },
  {
    kind: "project.restored",
    product: "Secret Management",
    label: "Project restored",
    about: "Someone restored a project to an earlier moment (point-in-time recovery).",
  },
  {
    kind: "integration.sync_failing",
    product: "Secret Management",
    label: "Sync failing",
    about:
      "A sync failed and Locksmith will not retry it on its own. Told once until a run works again; owners and admins are told.",
  },
  {
    kind: "lease.cleanup_failed",
    product: "Secret Management",
    label: "Dynamic secret cleanup failing",
    about:
      "A login made for an agent could not be removed after several tries. Locksmith keeps trying; owners and admins are told.",
  },
  {
    kind: "rotation.failed",
    product: "Secret Management",
    label: "Rotation failed",
    about: "A secret could not be rotated and keeps its value. Owners, admins and the project's admins are told.",
  },
  {
    kind: "rotation.old_value_kept",
    product: "Secret Management",
    label: "Old value still works",
    about: "A replaced value was due to end, but something still uses it or a sync has not delivered the new one.",
  },
  {
    kind: "rotation.due",
    product: "Secret Management",
    label: "Secret due for rotation",
    about: "A secret with a reminder is due to be replaced by hand.",
  },
  {
    kind: "certificate.expiring",
    product: "Certificates",
    label: "Certificate expires soon",
    about: "A certificate or an authority comes close to its end date.",
  },
  {
    kind: "honey.triggered",
    product: "Security",
    label: "Decoy used",
    about: "Someone used a decoy secret.",
  },
  {
    kind: "agent.quarantined",
    product: "Security",
    label: "Agent quarantined",
    about: "An automatic security response blocked an agent.",
  },
  {
    kind: "auth.sign_in_pass.given",
    product: "Security",
    label: "Sign-in pass given",
    about: "A user may sign in without the email code for 24 hours.",
  },
];

/**
 * The rules as the API keeps them: for each kind, whether it reaches the owners' inbox and their email. Email alerts
 * to owners are in every plan; email to other people, Slack and webhooks are the Team plan's channels.
 */
function LiveRules({ unread, say }: { unread: number; say: PageProps["say"] }) {
  const [state, setState] = useState<{
    rules: NotificationRule[];
    channels: NotificationChannels;
  } | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    remote.notificationSettings().then(setState, (e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  }, []);
  const on = (kind: NotifyKind, channel: "inbox" | "email") =>
    state?.rules.find((r) => r.kind === kind && r.channel === channel)?.enabled ?? false;
  const toggle = (kind: NotifyKind, channel: "inbox" | "email", enabled: boolean) =>
    write(
      (r) => r.setNotificationRule({ kind, channel, enabled }),
      (rules) => rules && setState((s) => s && { ...s, rules }),
      (m) => say(m),
    );
  const email = state?.channels.email;
  return (
    <>
      <Head title="Notifications" />
      <Tabs at="rules" unread={unread} />
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            {/forbidden|403/i.test(error) ? "Only owners and admins can see and change the rules." : error}
          </AlertDescription>
        </Alert>
      ) : !state ? null : (
        <>
          <Card variant="panel" className="panel block mb-5">
            <SettingRow
              title="Email alerts"
              about={
                email?.available
                  ? "Security events also go to the owners by email. Choose which ones below."
                  : "This server has no email set up, so alerts stay in the inbox."
              }
            >
              <Switch
                data-plain=""
                aria-label="Email alerts"
                checked={!!email?.enabled}
                disabled={!email?.available}
                onCheckedChange={(enabled) =>
                  write(
                    async (r) => {
                      await r.setEmailAlerts(enabled);
                      // Turning email on switches the default kinds back on: read the rules again.
                      return r.notificationSettings();
                    },
                    (next) => next && setState(next),
                    (m) => say(m),
                  )
                }
              />
            </SettingRow>
            {email?.available && (
              <SettingRow title="Test email" about="Sends one email to you, to check that alerts reach your inbox.">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    write(
                      (r) => r.sendTestEmail(),
                      (s) =>
                        say(s === "queued" ? "Test email sent. It should arrive in a minute." : "Email is not set up"),
                      (m) => say(m),
                    )
                  }
                >
                  Send a test email
                </Button>
              </SettingRow>
            )}
            {email?.delivery_failed && (
              <Alert variant="destructive" className="mt-3">
                <AlertDescription>
                  The last email alert could not be delivered. The inbox copy arrived.
                </AlertDescription>
              </Alert>
            )}
          </Card>
          <div className="table-wrap pf-scroll">
            <Table className="pf-matrix">
              <TableHeader>
                <TableRow>
                  <TableHead>Event</TableHead>
                  <TableHead className="pf-c">In-app</TableHead>
                  {email?.available && <TableHead className="pf-c">Email</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {KINDS.map((k, i) => (
                  <LiveRuleRow
                    key={k.kind}
                    {...k}
                    first={k.product !== KINDS[i - 1]?.product}
                    cols={email?.available ? 3 : 2}
                    inbox={on(k.kind, "inbox")}
                    email={email?.available ? on(k.kind, "email") : undefined}
                    emailOff={!email?.enabled}
                    toggle={toggle}
                  />
                ))}
              </TableBody>
            </Table>
          </div>
          <p className="hint">
            Everything here goes to the workspace owners. Email to other users, Slack and webhooks are under{" "}
            <a href="#/notifications/channels">Channels</a>.
          </p>
        </>
      )}
    </>
  );
}

function LiveRuleRow(props: {
  kind: NotifyKind;
  product: string;
  label: string;
  about: string;
  first: boolean;
  cols: number;
  inbox: boolean;
  email: boolean | undefined;
  emailOff: boolean;
  toggle: (kind: NotifyKind, channel: "inbox" | "email", enabled: boolean) => void;
}) {
  const { kind, product, label, about, first, cols, inbox, email, emailOff, toggle } = props;
  return (
    <>
      {first && (
        <TableRow className="area">
          <TableHead colSpan={cols} scope="colgroup">
            {product}
          </TableHead>
        </TableRow>
      )}
      <TableRow>
        <TableCell>
          <span className="font-medium">{label}</span>
          <br />
          <span className="text-muted-foreground">{about}</span>
        </TableCell>
        <TableCell className="pf-c">
          <Checkbox
            checked={inbox}
            aria-label={`${label}: in-app`}
            onCheckedChange={(v) => toggle(kind, "inbox", v === true)}
          />
        </TableCell>
        {email !== undefined && (
          <TableCell className="pf-c">
            <Checkbox
              checked={email && !emailOff}
              disabled={emailOff}
              aria-label={`${label}: email`}
              title={emailOff ? "Email alerts are off" : undefined}
              onCheckedChange={(v) => toggle(kind, "email", v === true)}
            />
          </TableCell>
        )}
      </TableRow>
    </>
  );
}
