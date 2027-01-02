// Sample accounts, resources, sessions and requests of the access broker.
import { DAY, HOUR, MIN, NOW, agents, ago, createStore, members } from "../../kit";

export const kinds = ["Postgres", "MySQL", "SSH server", "Kubernetes"] as const;
export type Kind = (typeof kinds)[number];
export const ME = "Tomer Levy";
export const dur = (s: number) =>
  s < MIN
    ? `${Math.max(0, s)}s`
    : s < HOUR
      ? `${Math.floor(s / MIN)}m ${s % MIN}s`
      : `${Math.floor(s / HOUR)}h ${Math.floor((s % HOUR) / MIN)}m`;
export const people = [
  ...members.map((m) => m.name),
  "Group: Platform",
  "Group: Billing",
  ...agents.map((a) => `Agent: ${a.name}`),
];
export const whoOptions = [...members.map((m) => m.name), ...agents.map((a) => `Agent: ${a.name}`)];
export const MAXLEN: Record<string, number> = { "1 hour": HOUR, "4 hours": 4 * HOUR, "8 hours": 8 * HOUR };

export const H = "#/app/broker";
export const dec = (s: string) => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};
export const sl = (id: string) => `${H}/sessions/${encodeURIComponent(id)}`;
export const cl = (id: string) => `${H}/recordings/${encodeURIComponent(id)}`;

export type Level = "read" | "write" | "admin";
export const LEVEL: Record<Level, string> = { read: "Read only", write: "Read and write", admin: "Administrator" };

export interface Acct {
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

export interface Res {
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

export interface Sess {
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

export type Line = [at: number, text: string, flag?: string, end?: boolean];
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
export const finalText = (how: string) =>
  /^(Terminated|Ended) by/.test(how)
    ? `Session ${how[0]!.toLowerCase()}${how.slice(1)}`
    : `Session ended: ${how.toLowerCase()}`;
const SEED_RECS: Record<string, Line[]> = Object.fromEntries(
  Object.entries(ENDED).map(([id, lines]) => {
    const s = SESS.find((x) => x.id === id)!;
    return [id, [...lines, [s.ended! - s.started, finalText(s.how), undefined, true] as Line]];
  }),
);

export interface Req {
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
export const SETTING_LABELS: Record<keyof Cfg, string> = {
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

export interface World {
  res: Res[];
  accts: Acct[];
  sess: Sess[];
  recs: Record<string, Line[]>;
  reqs: Req[];
  cfg: Cfg;
  seq: number;
}
export const useBroker = createStore<World>({
  res: RES,
  accts: ACCTS,
  sess: SESS,
  recs: SEED_RECS,
  reqs: REQS,
  cfg: CFG,
  seq: 10,
});
export type SetWorld = (f: (w: World) => World) => void;

// ---- rules, written as plain functions of the shared data ----
const teamOf = (n: string) => members.find((m) => m.name === n)?.team;
export const allowed = (a: Acct, who: string) => a.who.includes(who) || a.who.includes(`Group: ${teamOf(who)}`);
export const needsApproval = (c: Cfg, r: Res) =>
  c.approval === "Always" || (c.approval === "Production only" && r.where.startsWith("Production"));
export const maxSecs = (c: Cfg) => MAXLEN[c.maxLen] ?? 4 * HOUR;
export const left = (w: World, s: Sess) => Math.max(0, s.started + maxSecs(w.cfg) - NOW);
export const live = (w: World) => w.sess.filter((s) => s.ended === null);
export const liveLines = (s: Sess): Line[] => (LIVE[s.id] ?? [CONNECTED]).filter((l) => l[0] <= NOW - s.started);
export const idOf = (s: { acct: string; res: string }) => `${s.acct}@${s.res}`;
export const cmdOf = (s: { acct: string; res: string }) => `smith connect ${s.res} --as ${s.acct}`;
export const lastUsed = (w: World, a: Acct) => {
  const ss = w.sess.filter((s) => idOf(s) === a.id);
  return ss.some((s) => s.ended === null)
    ? "In use now"
    : ss.length
      ? ago(Math.max(...ss.map((s) => s.ended!)))
      : "Never";
};
