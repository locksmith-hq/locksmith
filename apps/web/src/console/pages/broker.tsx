// Access Broker: databases and servers reached through brokered, recorded sessions. Sample data, except Sessions, which
// on a workspace connected to the API is ./broker-live.tsx.
// All five pages and their detail views read one shared store, so a change on one page shows on the others.
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Card } from "@locksmith-hq/ui/card";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Dropdown, Option } from "../../Dropdown";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Check } from "lucide-react";
import { useState } from "react";
import {
  Crumbs,
  Empty,
  Head,
  Icon,
  MIN,
  HOUR,
  DAY,
  NOW,
  Switch,
  agents,
  ago,
  createStore,
  members,
  plural,
  type PageProps,
  type Pages,
  SectionHead,
  SettingsBar,
  changedIn,
} from "../kit";
import { isLive } from "../live";
import { LiveSessions } from "./broker-live";
import { isoUtc, localDateTime, timeTitle } from "../time";
import "../settings.css";
import "./broker.css";

const kinds = ["Postgres", "MySQL", "SSH server", "Kubernetes"] as const;
type Kind = (typeof kinds)[number];
const ME = "Tomer Levy";
const dur = (s: number) =>
  s < MIN
    ? `${Math.max(0, s)}s`
    : s < HOUR
      ? `${Math.floor(s / MIN)}m ${s % MIN}s`
      : `${Math.floor(s / HOUR)}h ${Math.floor((s % HOUR) / MIN)}m`;
const people = [
  ...members.map((m) => m.name),
  "Group: Platform",
  "Group: Billing",
  ...agents.map((a) => `Agent: ${a.name}`),
];
const whoOptions = [...members.map((m) => m.name), ...agents.map((a) => `Agent: ${a.name}`)];
const MAXLEN: Record<string, number> = { "1 hour": HOUR, "4 hours": 4 * HOUR, "8 hours": 8 * HOUR };

const H = "#/app/broker";
const dec = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};
const sl = (id: string) => `${H}/sessions/${encodeURIComponent(id)}`;
const cl = (id: string) => `${H}/recordings/${encodeURIComponent(id)}`;

type Level = "read" | "write" | "admin";
const LEVEL: Record<Level, string> = { read: "Read only", write: "Read and write", admin: "Administrator" };

interface Acct {
  id: string;
  name: string;
  res: string;
  level: Level;
  who: string[];
}
const A = (name: string, res: string, level: Level, who: string[]): Acct => ({
  id: `${name}@${res}`,
  name,
  res,
  level,
  who,
});
const ACCTS: Acct[] = [
  A("readonly", "billing-db", "read", ["Group: Billing", "Agent: codex-billing"]),
  A("admin", "billing-db", "admin", ["Dana Okafor", "Tomer Levy"]),
  A("readonly", "orders-db", "read", ["Group: Platform", "Agent: claude-laptop"]),
  A("migrate", "orders-db", "write", ["Agent: ci-deploy"]),
  A("report", "analytics-mysql", "read", ["Group: Billing", "Lea Fischer"]),
  A("deploy", "web-1.internal.acme.example", "write", ["Agent: ci-deploy", "Ravi Menon"]),
  A("deploy", "web-2.internal.acme.example", "write", ["Agent: ci-deploy"]),
  A("ops", "web-1.internal.acme.example", "admin", ["Tomer Levy"]),
  A("viewer", "prod-eks", "read", ["Group: Platform", "Agent: review-bot"]),
  A("readonly", "staging-db", "read", ["Group: Platform", "Agent: claude-laptop"]),
];

interface Res {
  name: string;
  kind: Kind;
  where: string;
  problem?: string;
  fix?: string;
}
const RES: Res[] = [
  { name: "billing-db", kind: "Postgres", where: "Production · eu-west-1 private network" },
  { name: "orders-db", kind: "Postgres", where: "Production · eu-west-1 private network" },
  { name: "analytics-mysql", kind: "MySQL", where: "Staging · us-east-1 private network" },
  {
    name: "staging-db",
    kind: "Postgres",
    where: "Staging · us-east-1 private network",
    problem: "Connection refused on port 5432",
    fix: "Check that the database is running and that its firewall lets the broker in, then test again.",
  },
  { name: "web-1.internal.acme.example", kind: "SSH server", where: "Production · office VPN" },
  { name: "web-2.internal.acme.example", kind: "SSH server", where: "Production · office VPN" },
  {
    name: "prod-eks",
    kind: "Kubernetes",
    where: "Production · AWS account Production",
    problem: "Certificate expired 2 days ago",
    fix: "Renew the cluster's API certificate, then test again.",
  },
];

interface Sess {
  id: string;
  who: string;
  acct: string;
  res: string;
  started: number;
  ended: number | null;
  how: string;
  reason: string;
  by: string;
}
const S = (
  id: string,
  who: string,
  acct: string,
  res: string,
  startedAgo: number,
  endedAgo: number | null,
  how: string,
  reason: string,
  by: string,
): Sess => ({
  id,
  who,
  acct,
  res,
  started: NOW - startedAgo,
  ended: endedAgo === null ? null : NOW - endedAgo,
  how,
  reason,
  by,
});
const SESS: Sess[] = [
  S(
    "ses_8f2",
    "Agent: codex-billing",
    "readonly",
    "billing-db",
    12 * MIN,
    null,
    "",
    "Count overdue invoices for the month-end report",
    "Dana Okafor",
  ),
  S(
    "ses_8f1",
    "Dana Okafor",
    "admin",
    "billing-db",
    3 * HOUR + 20 * MIN,
    null,
    "",
    "Fix a stuck payout batch",
    "Tomer Levy",
  ),
  S(
    "ses_8e9",
    "Agent: ci-deploy",
    "deploy",
    "web-1.internal.acme.example",
    6 * MIN,
    null,
    "",
    "Deploy acme-web 4.18.2",
    "Ravi Menon",
  ),
  S(
    "ses_8e4",
    "Agent: claude-laptop",
    "readonly",
    "orders-db",
    41 * MIN,
    null,
    "",
    "Find why order 5512 shows no shipping date",
    "Tomer Levy",
  ),
  S(
    "ses_8d7",
    "Ravi Menon",
    "deploy",
    "web-1.internal.acme.example",
    3 * HOUR,
    2 * HOUR + 10 * MIN,
    "Ended by Ravi Menon",
    "Roll out the login redirect fix",
    "Dana Okafor",
  ),
  S(
    "ses_8d2",
    "Agent: review-bot",
    "viewer",
    "prod-eks",
    5 * HOUR,
    4 * HOUR + 30 * MIN,
    "Ended by the agent",
    "Check the api deployment before reviewing PR 912",
    "Tomer Levy",
  ),
  S(
    "ses_8c8",
    "Tomer Levy",
    "ops",
    "web-1.internal.acme.example",
    4 * DAY,
    4 * DAY - 70 * MIN,
    "Time limit reached",
    "Disk is filling up on web-1",
    "Dana Okafor",
  ),
  S(
    "ses_8c1",
    "Lea Fischer",
    "report",
    "analytics-mysql",
    5 * HOUR + 20 * MIN,
    5 * HOUR,
    "Ended by Lea Fischer",
    "Weekly plan breakdown",
    "Not needed",
  ),
  S(
    "ses_8b6",
    "Agent: ci-deploy",
    "migrate",
    "orders-db",
    3 * DAY,
    3 * DAY - 90,
    "Ended by the agent",
    "Add shipped_at to orders",
    "Tomer Levy",
  ),
  S(
    "ses_8b2",
    "Agent: codex-billing",
    "readonly",
    "billing-db",
    26 * HOUR,
    26 * HOUR - 8 * MIN,
    "Terminated by Dana Okafor",
    "Look at failed payouts",
    "Dana Okafor",
  ),
];

type Line = [at: number, text: string, flag?: string, end?: boolean];
const DROP = "Flagged: DROP deletes a whole table and everything in it.";
const RM = "Flagged: rm -rf deletes files and folders without asking.";
const CONNECTED: Line = [0, "Connected through the broker. The password was typed in for you and is not shown."];
/** What a live session has run so far (lines are shown up to the time the session has been open). */
const LIVE: Record<string, Line[]> = {
  ses_8f2: [
    [2, "SELECT count(*) FROM invoices WHERE status = 'overdue';"],
    [31, "SELECT id, total FROM invoices WHERE customer_email = '[redacted]' LIMIT 20;"],
    [95, "\\d payouts"],
    [240, "SELECT date_trunc('day', paid_at) AS day, sum(total) FROM payouts GROUP BY 1 ORDER BY 1 DESC LIMIT 30;"],
    [
      412,
      "UPDATE invoices SET status = 'void' WHERE id = 4411;",
      "Flagged: this account is read-only, so the database refused the change.",
    ],
    [640, "SELECT * FROM refunds ORDER BY created_at DESC LIMIT 10;"],
  ],
  ses_8f1: [
    [6, "\\dt"],
    [40, "SELECT id, status, attempts FROM payout_batches WHERE status = 'stuck';"],
    [300, "UPDATE payout_batches SET status = 'retry' WHERE id = 3318;"],
    [900, "SELECT count(*) FROM payouts WHERE batch_id = 3318;"],
    [4200, "TRUNCATE payouts_staging;"],
    [9000, "SELECT status, count(*) FROM payout_batches GROUP BY 1;"],
  ],
  ses_8e9: [
    [4, "cd /srv/acme-web && git pull --ff-only"],
    [30, "npm ci --omit=dev"],
    [120, "sudo systemctl restart acme-web"],
    [200, "sudo shutdown -h now"],
    [240, "journalctl -u acme-web -n 20 --no-pager"],
  ],
  ses_8e4: [
    [5, "\\d orders"],
    [60, "SELECT id, status, shipped_at FROM orders WHERE id = 5512;"],
    [420, "SELECT count(*) FROM orders WHERE shipped_at IS NULL AND status = 'shipped';"],
    [1500, "SELECT id FROM orders WHERE shipped_at IS NULL AND status = 'shipped' LIMIT 20;"],
  ],
};
const ENDED: Record<string, Line[]> = {
  ses_8d7: [
    [3, "cd /srv/acme-web && git pull --ff-only"],
    [20, "npm ci --omit=dev"],
    [88, "sudo systemctl restart acme-web"],
    [96, "journalctl -u acme-web -n 50 --no-pager"],
    [610, "export API_TOKEN=[redacted]"],
    [1200, "rm -rf .cache", RM],
    [2400, "systemctl status acme-web"],
  ],
  ses_8c8: [
    [5, "df -h"],
    [40, "du -sh /var/log/*"],
    [300, "sudo logrotate -f /etc/logrotate.conf"],
    [1800, "tail -n 200 /var/log/nginx/error.log"],
    [3600, "uptime"],
  ],
  ses_8b6: [
    [1, "BEGIN;"],
    [3, "ALTER TABLE orders ADD COLUMN shipped_at timestamptz;"],
    [8, "CREATE INDEX CONCURRENTLY orders_shipped_idx ON orders (shipped_at);"],
    [30, "TRUNCATE orders_scratch;"],
    [40, "DROP TABLE orders_backup_2024;", DROP],
    [44, "COMMIT;"],
  ],
  ses_8c1: [
    [4, "SHOW TABLES;"],
    [30, "SELECT plan, count(*) FROM subscriptions GROUP BY plan;"],
    [210, "SELECT email FROM users WHERE id = 8812; -- email shown as [redacted]"],
    [900, "SELECT avg(duration_ms) FROM api_calls WHERE day = CURDATE();"],
  ],
  ses_8d2: [
    [2, "kubectl get pods -n acme-api"],
    [25, "kubectl describe deployment acme-api -n acme-api"],
    [140, "kubectl logs deploy/acme-api --tail=100"],
    [700, "kubectl get events --sort-by=.lastTimestamp"],
  ],
  ses_8b2: [
    [3, "SELECT sum(total) FROM refunds WHERE created_at > now() - interval '7 days';"],
    [120, "SELECT * FROM payouts WHERE status = 'failed';"],
    [300, "SELECT customer_email FROM invoices LIMIT 5; -- emails shown as [redacted]"],
  ],
};
/** "Terminated by Dana Okafor" reads "Session terminated by Dana Okafor"; "Time limit reached" reads "Session ended: time limit reached". */
const finalText = (how: string) =>
  /^(Terminated|Ended) by/.test(how)
    ? `Session ${how[0]!.toLowerCase()}${how.slice(1)}`
    : `Session ended: ${how.toLowerCase()}`;
const SEED_RECS: Record<string, Line[]> = Object.fromEntries(
  Object.entries(ENDED).map(([id, lines]) => {
    const s = SESS.find((x) => x.id === id)!;
    return [id, [...lines, [s.ended! - s.started, finalText(s.how), undefined, true] as Line]];
  }),
);

interface Req {
  id: string;
  who: string;
  acct: string;
  reason: string;
  asked: number;
  status: "waiting" | "denied";
  by?: string;
}
const REQS: Req[] = [
  {
    id: "req_1",
    who: "Ravi Menon",
    acct: "deploy@web-1.internal.acme.example",
    reason: "Hotfix for the login redirect loop",
    asked: NOW - 4 * MIN,
    status: "waiting",
  },
  {
    id: "req_2",
    who: "Lea Fischer",
    acct: "readonly@billing-db",
    reason: "Check overdue invoices for month-end",
    asked: NOW - 11 * MIN,
    status: "waiting",
  },
];
interface Cfg {
  maxLen: string;
  approval: string;
  keep: string;
  blocked: string[];
}
/** Each setting by name, for the save bar. */
const SETTING_LABELS: Record<keyof Cfg, string> = {
  maxLen: "longest session",
  approval: "approval",
  keep: "recordings",
  blocked: "blocked commands",
};
const CFG: Cfg = {
  maxLen: "4 hours",
  approval: "Production only",
  keep: "1 year",
  blocked: ["rm -rf /", "DROP DATABASE", "TRUNCATE", "shutdown"],
};

interface World {
  res: Res[];
  accts: Acct[];
  sess: Sess[];
  recs: Record<string, Line[]>;
  reqs: Req[];
  cfg: Cfg;
  seq: number;
}
const useBroker = createStore<World>({
  res: RES,
  accts: ACCTS,
  sess: SESS,
  recs: SEED_RECS,
  reqs: REQS,
  cfg: CFG,
  seq: 10,
});
type SetWorld = (f: (w: World) => World) => void;

// ---- rules, written as plain functions of the shared data ----
const teamOf = (n: string) => members.find((m) => m.name === n)?.team;
const allowed = (a: Acct, who: string) => a.who.includes(who) || a.who.includes(`Group: ${teamOf(who)}`);
const needsApproval = (c: Cfg, r: Res) =>
  c.approval === "Always" || (c.approval === "Production only" && r.where.startsWith("Production"));
const maxSecs = (c: Cfg) => MAXLEN[c.maxLen] ?? 4 * HOUR;
const left = (w: World, s: Sess) => Math.max(0, s.started + maxSecs(w.cfg) - NOW);
const live = (w: World) => w.sess.filter((s) => s.ended === null);
const liveLines = (s: Sess): Line[] => (LIVE[s.id] ?? [CONNECTED]).filter((l) => l[0] <= NOW - s.started);
const idOf = (s: { acct: string; res: string }) => `${s.acct}@${s.res}`;
const cmdOf = (s: { acct: string; res: string }) => `smith connect ${s.res} --as ${s.acct}`;
const lastUsed = (w: World, a: Acct) => {
  const ss = w.sess.filter((s) => idOf(s) === a.id);
  return ss.some((s) => s.ended === null)
    ? "In use now"
    : ss.length
      ? ago(Math.max(...ss.map((s) => s.ended!)))
      : "Never";
};
/** A line is blocked when it contains a blocked command; otherwise it may carry its own flag. */
const flagOf = (l: Line, blocked: string[]): { text: string; hard: boolean } | null => {
  if (l[3]) return null;
  const b = blocked.find((x) => l[1].toLowerCase().includes(x.toLowerCase()));
  return b
    ? { text: `Blocked: never ran. It contains “${b}”, which is on the blocked list.`, hard: true }
    : l[2]
      ? { text: l[2], hard: false }
      : null;
};

/** Ends live sessions and records why. The broker rotates the account password after every session. */
function endSessions(w: World, pick: (s: Sess) => boolean, how: string): World {
  const hit = w.sess.filter((s) => s.ended === null && pick(s));
  if (!hit.length) return w;
  const ids = new Set(hit.map((s) => s.id));
  const recs = { ...w.recs };
  for (const s of hit) recs[s.id] = [...liveLines(s), [NOW - s.started, finalText(how), undefined, true]];
  return { ...w, recs, sess: w.sess.map((s) => (ids.has(s.id) ? { ...s, ended: NOW, how } : s)) };
}
const openSession = (w: World, who: string, acct: string, reason: string, by: string): World => {
  const a = w.accts.find((x) => x.id === acct);
  if (!a) return w;
  const s: Sess = {
    id: `ses_9${String(w.seq).padStart(2, "0")}`,
    who,
    acct: a.name,
    res: a.res,
    started: NOW,
    ended: null,
    how: "",
    reason,
    by,
  };
  return { ...w, seq: w.seq + 1, sess: [s, ...w.sess] };
};
const setWho = (w: World, id: string, who: string[]): World => {
  const accts = w.accts.map((a) => (a.id === id ? { ...a, who } : a));
  const a = accts.find((x) => x.id === id);
  return a ? endSessions({ ...w, accts }, (s) => idOf(s) === id && !allowed(a, s.who), "Access removed") : w;
};
const removeAcct = (w: World, id: string): World => {
  const n = endSessions(w, (s) => idOf(s) === id, "Account removed");
  return { ...n, accts: n.accts.filter((a) => a.id !== id), reqs: n.reqs.filter((r) => r.acct !== id) };
};
const removeRes = (w: World, name: string): World => {
  const n = endSessions(w, (s) => s.res === name, "Resource removed");
  return {
    ...n,
    res: n.res.filter((r) => r.name !== name),
    accts: n.accts.filter((a) => a.res !== name),
    reqs: n.reqs.filter((r) => !r.acct.endsWith(`@${name}`)),
  };
};
const terminate = (set: SetWorld, s: Sess, say: PageProps["say"]) => {
  set((w) => endSessions(w, (x) => x.id === s.id, `Terminated by ${ME}`));
  say(`Ended ${s.who}'s session on ${s.res}`);
};

async function copyText(text: string, what: string, say: PageProps["say"]) {
  try {
    await navigator.clipboard.writeText(text);
    say(`${what} copied`);
  } catch {
    say(`Could not copy the ${what.toLowerCase()}: the browser blocked clipboard access. Select it and copy by hand.`);
  }
}
function saveText(name: string, text: string, say: PageProps["say"]) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  say(`Downloaded ${name}`);
}

// ---- small shared pieces ----
const Health = ({ r }: { r: Res }) =>
  r.problem ? (
    <span className="br-health" data-ok="false">
      <Icon name="alert" />
      Cannot connect: {r.problem}
    </span>
  ) : (
    <span className="br-health" data-ok="true">
      Reachable
    </span>
  );

const NotFound = ({ what, id, back }: { what: string; id: string; back: [string, string] }) => (
  <section>
    <Crumbs trail={[[back[0], back[1]], [id]]} />
    <Empty icon="search">
      <b>
        No {what} called “{id}”.
      </b>{" "}
      It may have been removed.{" "}
      <a
        className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
        href={back[1]}
      >
        Back to {back[0].toLowerCase()}
      </a>
    </Empty>
  </section>
);

const Facts = ({ rows }: { rows: [string, React.ReactNode][] }) => (
  <dl className="br-facts">
    {rows.map(([k, v]) => (
      <div key={k}>
        <dt>{k}</dt>
        <dd>{v}</dd>
      </div>
    ))}
  </dl>
);

const CommandBox = ({ cmd, say }: { cmd: string; say: PageProps["say"] }) => (
  <div className="br-cmd">
    <code>{cmd}</code>
    <Button variant="outline" size="sm" type="button" onClick={() => void copyText(cmd, "Command", say)}>
      Copy command
    </Button>
  </div>
);

const Tx = ({ lines, blocked, q = "" }: { lines: Line[]; blocked: string[]; q?: string }) => {
  const shown = lines.filter((l) => l[1].toLowerCase().includes(q.trim().toLowerCase()));
  if (!shown.length)
    return (
      <p className="text-muted-foreground">{q.trim() ? `No line matches “${q}”.` : "Nothing has been run yet."}</p>
    );
  return (
    <ol className="br-tx">
      {shown.map((l) => {
        const f = flagOf(l, blocked);
        return (
          <li key={`${l[0]}-${l[1]}`} data-flag={!!f} data-blocked={f?.hard ?? false} data-end={!!l[3]}>
            <time className="mono text-muted-foreground">{dur(l[0])}</time>
            <code>{l[1]}</code>
            {f && (
              <p className="flag">
                <Icon name={f.hard ? "block" : "alert"} /> {f.text}
              </p>
            )}
          </li>
        );
      })}
    </ol>
  );
};

const WhoEditor = ({
  label,
  draft,
  setDraft,
}: {
  label: string;
  draft: string[];
  setDraft: (f: (d: string[]) => string[]) => void;
}) => (
  <fieldset className="br-fs">
    <legend className="strong">{label}</legend>
    {/* Grouped by kind, so a long list reads at a glance. The stored value keeps its "Group: " or "Agent: " prefix. */}
    <div className="br-kinds">
      {(
        [
          ["Users", ""],
          ["Groups", "Group: "],
          ["Agents", "Agent: "],
        ] as const
      ).map(([kind, prefix]) => (
        <div key={kind} role="group" aria-label={kind} className="br-kind">
          <p className="br-kind-h">{kind}</p>
          <div className="br-edit">
            {people
              .filter((p) => (prefix ? p.startsWith(prefix) : !/^(Group|Agent): /.test(p)))
              .map((p) => (
                <label key={p}>
                  <Checkbox
                    aria-label={p}
                    checked={draft.includes(p)}
                    onCheckedChange={(on) => setDraft((d) => (on === true ? [...d, p] : d.filter((x) => x !== p)))}
                  />
                  {prefix ? p.slice(prefix.length) : p}
                </label>
              ))}
          </div>
        </div>
      ))}
    </div>
    {draft.length === 0 && <p className="hint">With nobody selected, no one can open a session with this account.</p>}
  </fieldset>
);

// ---- Start a session: pick who, resource, an allowed account and a reason ----
function StartPanel({ onClose, say }: { onClose: () => void; say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const [who, setWho] = useState(ME);
  const [res, setRes] = useState(w.res[0]?.name ?? "");
  const [pick, setPick] = useState("");
  const [reason, setReason] = useState("");
  const [done, setDone] = useState<{ kind: "open"; id: string; cmd: string } | { kind: "ask" } | null>(null);
  const r = w.res.find((x) => x.name === res);
  const options = w.accts.filter((a) => a.res === res && allowed(a, who));
  const chosen = options.find((a) => a.id === pick) ?? options[0];
  const ask = r ? needsApproval(w.cfg, r) : false;
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!chosen || !r || r.problem) return;
    if (ask) {
      set((x) => ({
        ...x,
        seq: x.seq + 1,
        reqs: [
          ...x.reqs,
          { id: `req_${x.seq}`, who, acct: chosen.id, reason: reason.trim(), asked: NOW, status: "waiting" },
        ],
      }));
      setDone({ kind: "ask" });
      say(`Asked for approval to use ${chosen.id}`);
    } else {
      setDone({
        kind: "open",
        id: `ses_9${String(w.seq).padStart(2, "0")}`,
        cmd: cmdOf({ acct: chosen.name, res: chosen.res }),
      });
      set((x) => openSession(x, who, chosen.id, reason.trim(), "Not needed"));
      say(`Session opened on ${chosen.res}`);
    }
  };
  if (done) {
    return (
      <Modal onClose={onClose} label={done.kind === "open" ? `Session ${done.id} is open` : "Waiting for approval"}>
        {done.kind === "open" ? (
          <>
            <ModalHeader icon={<Check />} iconTone="success">
              <ModalTitle>Session {done.id} is open</ModalTitle>
              <ModalDescription>
                Run this in a terminal to connect. The password is never shown: the broker types it in for you.
              </ModalDescription>
            </ModalHeader>
            <ModalBody>
              <CommandBox cmd={done.cmd} say={say} />
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={onClose}>
                Close
              </Button>
              <Button asChild>
                <a href={sl(done.id)}>Open session</a>
              </Button>
            </ModalFooter>
          </>
        ) : (
          <>
            <ModalHeader>
              <ModalTitle>Waiting for approval</ModalTitle>
              <ModalDescription>
                Your request is in the “Approval requests” list on Sessions. A second user approves it, and then the
                session opens.
              </ModalDescription>
            </ModalHeader>
            <ModalFooter>
              <Button type="button" onClick={onClose}>
                See the request
              </Button>
            </ModalFooter>
          </>
        )}
      </Modal>
    );
  }
  return (
    <Modal wide onClose={onClose} label="Start a session">
      <form className="contents" onSubmit={submit} aria-label="Start a session">
        <ModalHeader>
          <ModalTitle>Start a session</ModalTitle>
          <ModalDescription>Every session is recorded. The account's password is typed in for you.</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-3">
          <div className="br-start !mt-0">
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Who
                <RequiredMark />
              </span>
              <Dropdown aria-required value={who} onChange={(e) => setWho(e)}>
                {whoOptions.map((p) => (
                  <Option key={p}>{p}</Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Resource
                <RequiredMark />
              </span>
              <Dropdown aria-required value={res} onChange={(e) => setRes(e)}>
                {w.res.map((x) => (
                  <Option key={x.name}>{x.name}</Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
              <span>
                Account
                <RequiredMark />
              </span>
              <Dropdown
                aria-required
                value={chosen?.id ?? ""}
                disabled={options.length === 0}
                onChange={(e) => setPick(e)}
              >
                {options.map((a) => (
                  <Option key={a.id} value={a.id}>
                    {a.name} ({LEVEL[a.level].toLowerCase()})
                  </Option>
                ))}
              </Dropdown>
            </Label>
            <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full br-reason">
              <span>
                Reason
                <RequiredMark />
              </span>
              <Input
                value={reason}
                required
                onChange={(e) => setReason(e.target.value)}
                placeholder="Why this session is needed"
                autoComplete="off"
              />
            </Label>
          </div>
          {!r && <p className="hint">Add a resource first, so there is something to connect to.</p>}
          {r && options.length === 0 && (
            <p className="hint">
              {who} has no account on {res}. Ask an admin to add {who} to one of its accounts under{" "}
              <a
                className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
                href={`${H}/accounts`}
              >
                Accounts
              </a>
              , or pick another resource.
            </p>
          )}
          {r?.problem && (
            <p className="hint !text-(--warning-text)">
              {res} cannot be reached right now ({r.problem}), so a session cannot open. Fix the connection first.
            </p>
          )}
          {chosen && !r?.problem && (
            <p className="hint">
              {ask
                ? `${res} needs approval (${w.cfg.approval.toLowerCase()}). This sends a request and nothing connects until a second user approves.`
                : "No approval is needed. The session opens at once and is recorded."}
            </p>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={!chosen || !r || !!r.problem}>
            {ask ? "Ask for approval" : "Start session"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

// ---- Resources ----
function Resources({ say }: PageProps) {
  const [w, set] = useBroker();
  const [kind, setKind] = useState<Kind | "All">("All");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [err, setErr] = useState("");
  const shown = w.res.filter((r) => kind === "All" || r.kind === kind);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const name = String(f.get("name")).trim().toLowerCase();
    if (w.res.some((r) => r.name === name)) {
      setErr(`There is already a resource called ${name}.`);
      return;
    }
    set((x) => ({
      ...x,
      res: [...x.res, { name, kind: String(f.get("kind")) as Kind, where: String(f.get("where")).trim() }],
    }));
    say(`Added ${name}`);
    close();
  };
  const close = () => {
    setAdding(false);
    setErr("");
  };
  return (
    <section>
      <Head title="Resources">
        <Button type="button" disabled={adding} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add resource
        </Button>
      </Head>
      {adding && (
        <Modal onClose={close} label="Add a resource">
          <form className="contents" onSubmit={add} aria-label="Add resource">
            <ModalHeader>
              <ModalTitle>Add a resource</ModalTitle>
              <ModalDescription>
                The broker connects from inside your network, so the resource needs no public address.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Name
                  <RequiredMark />
                </span>
                <Input
                  name="name"
                  required
                  autoFocus
                  placeholder="reports-db"
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={err ? true : undefined}
                  onChange={() => setErr("")}
                />
              </Label>
              {err && (
                <p className="hint !mt-0 !text-(--destructive-text)" role="alert">
                  {err}
                </p>
              )}
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Kind
                  <RequiredMark />
                </span>
                <Dropdown aria-required name="kind">
                  {kinds.map((k) => (
                    <Option key={k}>{k}</Option>
                  ))}
                </Dropdown>
              </Label>
              <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                <span>
                  Where it is
                  <RequiredMark />
                </span>
                <Input name="where" required placeholder="Production · eu-west-1" autoComplete="off" />
              </Label>
              <p className="hint !mt-0">
                Start the place with “Production” or “Staging” so approval rules apply. Add an account next, so someone
                can connect.
              </p>
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Add resource</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(kind)} aria-label="Kind">
          {(["All", ...kinds] as const).map((k) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setKind(k)}>
              {k}
              <span className="n">{k === "All" ? w.res.length : w.res.filter((r) => r.kind === k).length}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <Empty icon="db">
          <b>{kind === "All" ? "No resources yet." : `No ${kind} resources.`}</b> Add a database or server so the broker
          can open sessions to it.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table className="br-res">
            <TableHeader>
              <TableRow>
                <TableHead>Resource</TableHead>
                <TableHead>Kind</TableHead>
                <TableHead className="num">Accounts</TableHead>
                <TableHead className="num">Live now</TableHead>
                <TableHead>Health</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((r) => {
                const accts = w.accts.filter((a) => a.res === r.name).length;
                const n = live(w).filter((s) => s.res === r.name).length;
                return (
                  <TableRow key={r.name}>
                    <TableCell>
                      <span className="strong">{r.name}</span>
                      <span className="br-sub">{r.where}</span>
                    </TableCell>
                    <TableCell>{r.kind}</TableCell>
                    <TableCell className="num">{accts}</TableCell>
                    <TableCell className="num">
                      {n > 0 ? (
                        <span className="br-live">
                          <i />
                          {n}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">0</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <Health r={r} />
                      {r.fix && <p className="br-fix text-muted-foreground small">{r.fix}</p>}
                    </TableCell>
                    <TableCell className="num">
                      <RowActions
                        name={r.name}
                        actions={[{ label: "Remove", run: () => setRemoving(r.name), danger: true }]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (!removing) return;
          set((x) => removeRes(x, removing));
          say(`Removed ${removing}`);
        }}
        title={removing ? `Remove ${removing}?` : ""}
        confirmLabel="Remove"
      >
        {removing &&
          `Removing ${removing} deletes ${plural(
            w.accts.filter((a) => a.res === removing).length,
            "account",
          )} from the broker and ends ${plural(
            live(w).filter((s) => s.res === removing).length,
            "live session",
          )} at once. Past recordings are kept.`}
      </ConfirmDialog>
    </section>
  );
}

// ---- Accounts ----
function Accounts({ say }: PageProps) {
  const [w, set] = useBroker();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState<string | null>(null);
  const [who, setWhoDraft] = useState<string[]>([]);
  const [removing, setRemoving] = useState(false);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const res = String(f.get("res"));
    const name = String(f.get("name")).trim().toLowerCase();
    if (w.accts.some((a) => a.id === `${name}@${res}`)) {
      setErr(`${res} already has an account called ${name}.`);
      return;
    }
    set((x) => ({
      ...x,
      accts: [...x.accts, { id: `${name}@${res}`, name, res, level: String(f.get("level")) as Level, who: draft }],
    }));
    say(`Added ${name} on ${res}`);
    closeAdd();
  };
  const closeAdd = () => {
    setAdding(false);
    setDraft([]);
    setErr("");
  };
  const open = (a: Acct) => {
    setEditing(a.id);
    setWhoDraft(a.who);
    setRemoving(false);
  };
  const edited = w.accts.find((a) => a.id === editing);
  const dropped = edited ? live(w).filter((s) => idOf(s) === editing && !allowed({ ...edited, who }, s.who)) : [];
  return (
    <section>
      <Head title="Accounts">
        <Button type="button" disabled={adding || w.res.length === 0} onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add account
        </Button>
      </Head>
      {adding && (
        <Modal wide onClose={closeAdd} label="Add an account">
          <form className="contents" onSubmit={add} aria-label="Add account">
            <ModalHeader>
              <ModalTitle>Add an account</ModalTitle>
              <ModalDescription>
                The broker generates the password and changes it after every session. Nobody is ever shown it.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <div className="br-start !mt-0">
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    Resource
                    <RequiredMark />
                  </span>
                  <Dropdown aria-required name="res">
                    {w.res.map((r) => (
                      <Option key={r.name}>{r.name}</Option>
                    ))}
                  </Dropdown>
                </Label>
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    Name
                    <RequiredMark />
                  </span>
                  <Input
                    name="name"
                    required
                    autoFocus
                    placeholder="readonly"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={err ? true : undefined}
                    onChange={() => setErr("")}
                  />
                </Label>
                <Label className="field flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground [&_[data-slot=select-trigger]]:w-full">
                  <span>
                    What it can do
                    <RequiredMark />
                  </span>
                  <Dropdown aria-required name="level" defaultValue="read">
                    {(Object.keys(LEVEL) as Level[]).map((l) => (
                      <Option key={l} value={l}>
                        {LEVEL[l]}
                      </Option>
                    ))}
                  </Dropdown>
                </Label>
              </div>
              {err && (
                <p className="hint !mt-0 !text-(--destructive-text)" role="alert">
                  {err}
                </p>
              )}
              <WhoEditor label="Who may use it" draft={draft} setDraft={setDraft} />
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={closeAdd}>
                Cancel
              </Button>
              <Button type="submit">Add account</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      {edited && (
        <Modal wide onClose={() => setEditing(null)} label={`Change access for ${edited.id}`}>
          <form
            className="contents"
            aria-label={`Change access for ${edited.id}`}
            onSubmit={(e) => {
              e.preventDefault();
              set((x) => setWho(x, edited.id, who));
              say(
                dropped.length
                  ? `Saved. Ended ${plural(dropped.length, "session")} for users who lost access.`
                  : `Updated ${edited.id}`,
              );
              setEditing(null);
            }}
          >
            <ModalHeader>
              <ModalTitle>
                Change access to <span className="mono">{edited.name}</span> on {edited.res}
              </ModalTitle>
              <ModalDescription>
                {LEVEL[edited.level]}. Whoever loses access is disconnected when you save.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-3 pb-2">
              <WhoEditor label="Users, groups and agents" draft={who} setDraft={setWhoDraft} />
              {dropped.length > 0 && (
                <p className="hint !mt-0 !text-(--warning-text)" role="status">
                  Saving ends {plural(dropped.length, "live session")}: {dropped.map((s) => s.who).join(", ")}.
                </p>
              )}
            </ModalBody>
            <ModalFooter>
              <Button
                variant="ghost"
                className="mr-auto text-(--destructive-text)"
                type="button"
                onClick={() => setRemoving(true)}
              >
                Remove account
              </Button>
              <Button variant="outline" type="button" onClick={() => setEditing(null)}>
                Cancel
              </Button>
              <Button type="submit">Save</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <ConfirmDialog
        danger
        open={removing && !!edited}
        onClose={() => setRemoving(false)}
        onConfirm={() => {
          if (!edited) return;
          set((x) => removeAcct(x, edited.id));
          say(`Removed ${edited.id}`);
          setEditing(null);
        }}
        title={edited ? `Remove ${edited.id}?` : ""}
        confirmLabel="Remove account"
      >
        {edited &&
          `Ends ${plural(live(w).filter((s) => idOf(s) === edited.id).length, "live session")} and nobody can use ${edited.id} again. Recordings stay.`}
      </ConfirmDialog>
      {w.accts.length === 0 ? (
        <Empty icon="sessions">
          <b>No accounts.</b> Add an account to a resource so someone can connect to it.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Account</TableHead>
                <TableHead>Can do</TableHead>
                <TableHead>Who may use it</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {w.accts.map((a) => (
                <TableRow key={a.id}>
                  <TableCell>
                    <span className="strong mono">{a.name}</span>
                    <br />
                    <span className="text-muted-foreground small">on {a.res}</span>
                  </TableCell>
                  <TableCell>{LEVEL[a.level]}</TableCell>
                  <TableCell>
                    <ul className="br-who" aria-label={`Who may use ${a.id}`}>
                      {a.who.length ? a.who.map((p) => <li key={p}>{p}</li>) : <li>Nobody</li>}
                    </ul>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{lastUsed(w, a)}</TableCell>
                  <TableCell className="num">
                    <Button
                      variant="ghost"
                      size="sm"
                      type="button"
                      aria-haspopup="dialog"
                      aria-label={`Change access for ${a.id}`}
                      onClick={() => open(a)}
                    >
                      Change access
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <p className="hint br-note">
        <Icon name="lock" />
        <span>
          Passwords are generated by the broker, stored encrypted and changed after every session. They are typed into
          the connection for you and never appear on screen, in recordings or in logs.
        </span>
      </p>
    </section>
  );
}

// ---- Sessions ----
function SessionList({ say }: { say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const [view, setView] = useState<"live" | "ended" | "all">("all");
  const [striking, setStriking] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const now = live(w);
  const ended = w.sess.filter((s) => s.ended !== null).sort((a, b) => b.ended! - a.ended!);
  const list = view === "live" ? now : view === "ended" ? ended : [...now, ...ended];
  const stop = (s: Sess) => {
    setStriking(s.id);
    setTimeout(() => {
      terminate(set, s, say);
      setStriking(null);
    }, 480);
  };
  const approve = (r: Req) => {
    const a = w.accts.find((x) => x.id === r.acct);
    const res = w.res.find((x) => x.name === a?.res);
    if (!a || !res || res.problem || !allowed(a, r.who)) {
      set((x) => ({ ...x, reqs: x.reqs.filter((q) => q.id !== r.id) }));
      say(`Dropped the request: ${r.who} can no longer use ${r.acct}, or the resource cannot be reached.`);
      return;
    }
    const by = r.who === ME ? "Dana Okafor" : ME;
    set((x) => ({ ...openSession(x, r.who, r.acct, r.reason, by), reqs: x.reqs.filter((q) => q.id !== r.id) }));
    say(`Approved. ${r.who} can now connect to ${a.res}.`);
  };
  const deny = (r: Req) => {
    set((x) => ({ ...x, reqs: x.reqs.map((q) => (q.id === r.id ? { ...q, status: "denied", by: ME } : q)) }));
    say(`Declined ${r.who}'s request`);
  };
  return (
    <section>
      <Head title="Sessions">
        <Button type="button" aria-haspopup="dialog" onClick={() => setStarting(true)}>
          <Icon name="plus" />
          Start a session
        </Button>
      </Head>
      {starting && <StartPanel onClose={() => setStarting(false)} say={say} />}
      {w.reqs.length > 0 && (
        <div className="br-sec">
          <SectionHead>
            <h2>Approval requests</h2>
            <span className="n">{w.reqs.length}</span>
          </SectionHead>
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Who</TableHead>
                  <TableHead>Wants to use</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Asked</TableHead>
                  <TableHead>
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {w.reqs.map((r) => (
                  <TableRow key={r.id}>
                    <TableCell className="strong">{r.who}</TableCell>
                    <TableCell>
                      <span className="mono">{r.acct.split("@")[0]}</span>{" "}
                      <span className="text-muted-foreground">on {r.acct.split("@")[1]}</span>
                    </TableCell>
                    <TableCell>{r.reason}</TableCell>
                    <TableCell className="text-muted-foreground">{ago(r.asked)}</TableCell>
                    <TableCell className="num">
                      {r.status === "denied" ? (
                        <>
                          <span className="text-muted-foreground">Declined by {r.by}</span>{" "}
                          <Button
                            variant="ghost"
                            size="sm"
                            type="button"
                            aria-label={`Clear ${r.who}'s declined request`}
                            onClick={() => set((x) => ({ ...x, reqs: x.reqs.filter((q) => q.id !== r.id) }))}
                          >
                            Clear
                          </Button>
                        </>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            type="button"
                            title={
                              r.who === ME
                                ? "Your own request needs a second user. This stands in for Dana Okafor approving it."
                                : undefined
                            }
                            aria-label={`Approve ${r.who}'s request`}
                            onClick={() => approve(r)}
                          >
                            {r.who === ME ? "Approve as Dana Okafor" : "Approve"}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-(--destructive-text)"
                            type="button"
                            aria-label={`Decline ${r.who}'s request`}
                            onClick={() => deny(r)}
                          >
                            Decline
                          </Button>
                        </>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </div>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(view)} aria-label="Show">
          {(
            [
              ["all", "All", w.sess.length],
              ["live", "Live", now.length],
              ["ended", "Ended", ended.length],
            ] as const
          ).map(([k, l, n]) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setView(k)}>
              {l}
              <span className="n">{n}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {list.length === 0 ? (
        <Empty icon="clock">
          <b>{view === "live" ? "Nobody is connected." : "No sessions yet."}</b> Sessions appear here as soon as a user
          or agent opens a connection to a resource. Use “Start a session” to open one.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table className="br-sess">
            <TableHeader>
              <TableRow>
                <TableHead>Who</TableHead>
                <TableHead>Account on resource</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Duration</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((s) => (
                <TableRow key={s.id} className={striking === s.id ? "br-strike" : undefined}>
                  <TableCell>
                    <a className="strong" href={sl(s.id)}>
                      {s.who}
                    </a>
                  </TableCell>
                  <TableCell>
                    <span className="mono">{s.acct}</span> <span className="text-muted-foreground">on {s.res}</span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{ago(s.started)}</TableCell>
                  <TableCell className="br-dur">{dur((s.ended ?? NOW) - s.started)}</TableCell>
                  <TableCell>
                    {s.ended === null ? (
                      <span className="br-live">
                        <i />
                        Live<span className="text-muted-foreground small"> · ends in {dur(left(w, s))}</span>
                      </span>
                    ) : (
                      <span className="text-muted-foreground">{s.how}</span>
                    )}
                  </TableCell>
                  <TableCell className="num">
                    {s.ended === null ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-(--destructive-text)"
                        type="button"
                        disabled={striking !== null}
                        aria-label={`Terminate ${s.who} on ${s.res}`}
                        onClick={() => stop(s)}
                      >
                        Terminate
                      </Button>
                    ) : (
                      <Button asChild variant="ghost" size="sm">
                        <a href={cl(s.id)} aria-label={`Open recording of ${s.id}`}>
                          Recording
                        </a>
                      </Button>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

function SessionDetail({ id, say }: { id: string; say: PageProps["say"] }) {
  const [w, set] = useBroker();
  const s = w.sess.find((x) => x.id === id);
  if (!s) return <NotFound what="session" id={id} back={["Sessions", `${H}/sessions`]} />;
  const isLive = s.ended === null;
  const lines = isLive ? liveLines(s) : (w.recs[s.id] ?? []);
  const at = (t: number) => (
    <time dateTime={isoUtc(t)} title={timeTitle(t)}>
      {localDateTime(t)} <span className="text-muted-foreground">· {ago(t)}</span>
    </time>
  );
  return (
    <section>
      <Crumbs trail={[["Sessions", `${H}/sessions`], [s.id]]} />
      <Head title={`${s.who} on ${s.res}`}>
        {isLive ? (
          <Button variant="destructive" type="button" onClick={() => terminate(set, s, say)}>
            Terminate session
          </Button>
        ) : (
          w.recs[s.id] && (
            <Button asChild variant="outline">
              <a href={cl(s.id)}>Open recording</a>
            </Button>
          )
        )}
      </Head>
      <div className="br-detail">
        <div className="br-detail-side">
          <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-facts">
            <h2 id="br-d-facts">Details</h2>
            <Facts
              rows={[
                [
                  "Status",
                  isLive ? (
                    <span className="br-live">
                      <i />
                      Live
                    </span>
                  ) : (
                    s.how
                  ),
                ],
                ["Who", s.who],
                [
                  "Account",
                  <>
                    <span className="mono">{s.acct}</span>
                    <span className="br-sub">on {s.res}</span>
                  </>,
                ],
                ["Reason given", s.reason || "None given"],
                ["Approved by", s.by],
                ["Started", at(s.started)],
                [isLive ? "Open for" : "Lasted", dur((s.ended ?? NOW) - s.started)],
                ...(isLive
                  ? ([["Ends", `In ${dur(left(w, s))}, at the ${w.cfg.maxLen} limit`]] as [string, React.ReactNode][])
                  : ([["Ended", at(s.ended!)]] as [string, React.ReactNode][])),
              ]}
            />
          </Card>
          {isLive && (
            <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-connect">
              <h2 id="br-d-connect">Connect</h2>
              <p className="text-muted-foreground small">
                Run this in a terminal. The password is never shown: the broker types it in for you.
              </p>
              <CommandBox cmd={cmdOf(s)} say={say} />
            </Card>
          )}
        </div>
        <Card variant="panel" className="panel block" role="region" aria-labelledby="br-d-tx">
          <SectionHead>
            <h2 id="br-d-tx">{isLive ? "Transcript so far" : "Transcript"}</h2>
            <span className="n">{plural(lines.length, "line")}</span>
          </SectionHead>
          <Tx lines={lines} blocked={w.cfg.blocked} />
        </Card>
      </div>
    </section>
  );
}

function Sessions({ sub, say }: PageProps) {
  return sub ? <SessionDetail key={sub} id={dec(sub)} say={say} /> : <SessionList say={say} />;
}

// ---- Recordings ----
const useRecUi = createStore({ flagged: false, q: "" });

const transcriptText = (s: Sess, lines: Line[], blocked: string[]) =>
  [
    `Recording ${s.id}: ${s.who} as ${s.acct} on ${s.res}`,
    `Reason: ${s.reason || "none given"}`,
    `Ended: ${s.how}`,
    "",
    ...lines.flatMap((l) => {
      const f = flagOf(l, blocked);
      return [`${dur(l[0]).padEnd(8)}${l[1]}`, ...(f ? [`        ! ${f.text}`] : [])];
    }),
  ].join("\n");

function Recordings({ sub, say }: PageProps) {
  const [w] = useBroker();
  const [ui, setUi] = useRecUi();
  const setUiState = (p: Partial<typeof ui>) => setUi({ ...ui, ...p });
  const { blocked } = w.cfg;
  const all = w.sess.filter((s) => s.ended !== null && w.recs[s.id]).sort((a, b) => b.ended! - a.ended!);
  const flagged = (s: Sess) => (w.recs[s.id] ?? []).some((l) => flagOf(l, blocked));
  const list = all.filter((s) => !ui.flagged || flagged(s));
  const sel = sub ? all.find((s) => s.id === dec(sub)) : undefined;
  const lines = sel ? (w.recs[sel.id] ?? []) : [];
  const flags = lines.filter((l) => flagOf(l, blocked)).length;
  const shown = lines.filter((l) => l[1].toLowerCase().includes(ui.q.trim().toLowerCase())).length;
  return (
    <section>
      <Head title="Recordings" />
      {all.length === 0 ? (
        <Empty icon="s_window">
          <b>No recordings yet.</b> They appear here after the first session ends.
        </Empty>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
            <ToggleGroup type="single" value={ui.flagged ? "flagged" : "all"} aria-label="Show">
              <ToggleGroupItem size="sm" value="all" onClick={() => setUiState({ flagged: false })}>
                All<span className="n">{all.length}</span>
              </ToggleGroupItem>
              <ToggleGroupItem size="sm" value="flagged" onClick={() => setUiState({ flagged: true })}>
                Flagged<span className="n">{all.filter(flagged).length}</span>
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
          <div className="br-split">
            {list.length === 0 ? (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="search">
                  <b>No flagged recording.</b> Choose “All” to see every recording.
                </Empty>
              </Card>
            ) : (
              <ul
                className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs br-list"
                aria-label="Recordings"
              >
                {list.map((s) => (
                  <li key={s.id}>
                    <a
                      className="row grid items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                      href={cl(s.id)}
                      aria-current={sel?.id === s.id ? "true" : undefined}
                    >
                      <div>
                        <span className="br-rec-top">
                          <b>{s.who}</b>
                          <span className="text-muted-foreground small">{ago(s.ended)}</span>
                        </span>
                        <p>
                          <span className="mono small">
                            {s.acct}@{s.res}
                          </span>
                        </p>
                        <p className="text-muted-foreground small">
                          {dur(s.ended! - s.started)} · {plural((w.recs[s.id] ?? []).length - 1, "command")}
                          {flagged(s) && (
                            <>
                              {" "}
                              ·{" "}
                              <span className="br-flagged">
                                <Icon name="alert" />
                                Flagged
                              </span>
                            </>
                          )}
                        </p>
                      </div>
                    </a>
                  </li>
                ))}
              </ul>
            )}
            {sel ? (
              <Card variant="panel" className="panel block" aria-label="Transcript">
                <div className="br-rec-head">
                  <div>
                    <h2>
                      {sel.who} on {sel.res}
                    </h2>
                    <p className="text-muted-foreground small">
                      <span className="mono">
                        {sel.acct}@{sel.res}
                      </span>{" "}
                      · {ago(sel.started)} · {dur(sel.ended! - sel.started)} ·{" "}
                      <span className={flags ? "br-flagged" : undefined}>{plural(flags, "flagged line")}</span>
                    </p>
                  </div>
                  <Button asChild variant="outline" size="sm">
                    <a href={sl(sel.id)}>View session</a>
                  </Button>
                </div>
                <div className="br-txhead">
                  <InputGroup className="h-8 w-full sm:w-64">
                    <InputGroupAddon>
                      <Icon name="search" />
                    </InputGroupAddon>
                    <InputGroupInput
                      type="search"
                      aria-label="Search this transcript"
                      value={ui.q}
                      onChange={(e) => setUiState({ q: e.target.value })}
                      placeholder="DROP, invoices…"
                    />
                  </InputGroup>
                  <span className="text-muted-foreground small" aria-live="polite">
                    {shown} of {plural(lines.length, "line")}
                  </span>
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    className="ml-auto"
                    onClick={() => saveText(`${sel.id}-${sel.res}.txt`, transcriptText(sel, lines, blocked), say)}
                  >
                    Download transcript
                  </Button>
                </div>
                <Tx lines={lines} blocked={blocked} q={ui.q} />
                <p className="hint br-note br-redact">
                  <Icon name="lock" />
                  <span>Sensitive values are replaced with [redacted] before the recording is stored.</span>
                </p>
              </Card>
            ) : sub ? (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="search">
                  <b>No recording called “{dec(sub)}”.</b> It may still be live, or the id is wrong.{" "}
                  <a
                    className="ml-auto cursor-pointer rounded-sm py-0.5 text-[13px] font-semibold text-[var(--brand-text)] underline decoration-1 underline-offset-[3px] hover:decoration-2"
                    href={`${H}/recordings`}
                  >
                    Back to recordings
                  </a>
                </Empty>
              </Card>
            ) : (
              <Card variant="panel" className="panel block br-pane">
                <Empty icon="s_window">
                  <b>Pick a recording.</b> Its commands appear here, with risky lines marked.
                </Empty>
              </Card>
            )}
          </div>
        </>
      )}
    </section>
  );
}

// ---- Settings ----

// Settings are real: they decide who needs approval, when live sessions are cut off, and which transcript lines are blocked.
function BrokerSettings({ say }: PageProps) {
  const [w, set] = useBroker();
  const saved = w.cfg;
  const [s, setS] = useState(saved);
  const [cmd, setCmd] = useState("");
  const cut = live(w).filter((x) => x.started + (MAXLEN[s.maxLen] ?? 4 * HOUR) <= NOW);
  const pick = (k: "maxLen" | "approval" | "keep", label: string, options: string[]) => (
    <Dropdown aria-label={label} value={s[k]} onChange={(e) => setS((x) => ({ ...x, [k]: e }))}>
      {options.map((o) => (
        <Option key={o}>{o}</Option>
      ))}
    </Dropdown>
  );
  const addCmd = () => {
    const c = cmd.trim();
    if (c && !s.blocked.includes(c)) setS((x) => ({ ...x, blocked: [...x.blocked, c] }));
    setCmd("");
  };
  const save = async () => {
    set((x) => {
      const n = { ...x, cfg: s };
      return endSessions(n, (y) => y.started + maxSecs(s) <= NOW, "Time limit reached");
    });
    say(
      cut.length
        ? `Settings saved. Ended ${plural(cut.length, "session")} past the new limit.`
        : "Access Broker settings saved",
    );
  };
  return (
    <form className="settings" onSubmit={(e) => e.preventDefault()}>
      <Head title="Settings" />
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-limits">
        <h2 id="br-limits">Session limits</h2>
        <SettingRow
          title="Longest session"
          about="A session ends on its own after this long, even if it is busy. Users can open a new one."
        >
          {pick("maxLen", "Longest session", ["1 hour", "4 hours", "8 hours"])}
        </SettingRow>
        {cut.length > 0 && (
          <p className="hint !text-(--warning-text)" role="status">
            Saving this ends {plural(cut.length, "live session")} that already ran longer:{" "}
            {cut.map((x) => `${x.who} on ${x.res}`).join(", ")}.
          </p>
        )}
        <SettingRow
          title="A session needs approval"
          about="A second user must approve before the connection opens. Agents wait until someone does."
        >
          {pick("approval", "A session needs approval", ["Never", "Production only", "Always"])}
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-rec">
        <h2 id="br-rec">Recording</h2>
        <SettingRow
          title="Record every session"
          about="Always on. A session nobody can look back on cannot be audited, so this cannot be turned off."
        >
          <span className="set-fixed">
            <Switch label="Record every session (always on)" checked disabled onChange={() => {}} />
          </span>
        </SettingRow>
        <SettingRow
          title="Keep recordings for"
          about="After this, a recording is deleted for good. Deleting early is not possible."
        >
          {pick("keep", "Keep recordings for", ["30 days", "90 days", "1 year", "7 years"])}
        </SettingRow>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="br-block">
        <h2 id="br-block">Blocked commands</h2>
        <p className="text-muted-foreground small">
          A command that contains one of these is stopped before it runs, for everyone including admins. Transcript
          lines that match are marked “Blocked: never ran”.
        </p>
        <ul className="br-block" aria-label="Blocked commands">
          {s.blocked.map((b) => (
            <li key={b}>
              <code>{b}</code>
              <Button
                variant="ghost"
                size="sm"
                type="button"
                aria-label={`Stop blocking ${b}`}
                onClick={() => setS((x) => ({ ...x, blocked: x.blocked.filter((y) => y !== b) }))}
              >
                <Icon name="x" />
              </Button>
            </li>
          ))}
          {s.blocked.length === 0 && (
            <li className="text-muted-foreground">Nothing is blocked. Every command is allowed and recorded.</li>
          )}
        </ul>
        <div className="br-addrow flex flex-wrap items-center gap-2">
          <Input
            aria-label="Command to block"
            placeholder="DROP TABLE"
            value={cmd}
            onChange={(e) => setCmd(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addCmd();
              }
            }}
            autoComplete="off"
          />
          <Button variant="outline" type="button" onClick={addCmd} disabled={!cmd.trim()}>
            Block command
          </Button>
        </div>
      </Card>
      <SettingsBar changed={changedIn(SETTING_LABELS, s, saved)} onSave={save} onDiscard={() => setS(saved)} />
    </form>
  );
}

export const pages: Pages = {
  "broker/resources": Resources,
  "broker/accounts": Accounts,
  "broker/sessions": (props) => (isLive() ? <LiveSessions {...props} /> : <Sessions {...props} />),
  "broker/recordings": Recordings,
  "broker/settings": BrokerSettings,
};
