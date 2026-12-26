// What a held request says, in words. The system's own question is written in Rust (`src-tauri/src/presence/what.rs`).
import type { components } from "@locksmith/sdk";

export type Approval = components["schemas"]["AgentApproval"];
type Action = NonNullable<Approval["preview"]["action"]>;
type Push = Extract<Action, { kind: "git_push" }>;
type Update = Push["updates"][number];

/** "POST api.stripe.com/v1/refunds", "Push to github.com/acme/app". */
export function title({ preview: p }: Pick<Approval, "preview">): string {
  switch (p.action?.kind) {
    case "git_push":
      return `Push to ${p.host}${p.path}`;
    case "database":
      return `Connect to ${p.action.database} on ${p.host}`;
    case "ssh":
      return `Log in to ${p.host} as ${p.action.user}`;
    case "cloud_credentials":
      return `${p.action.provider === "gcp" ? "Google Cloud" : p.action.provider.toUpperCase()} credentials for ${p.action.role}`;
    default:
      return `${p.method} ${p.host}${p.path}`;
  }
}

const CHANGE: Record<Update["change"], string> = {
  delete: "Deletes",
  force: "May drop commits from",
  update: "Adds commits to",
  create: "Creates",
};

export const removes = (u: Update) => u.change === "delete" || u.change === "force";

/** "Deletes branch old (1a2b3c4)". */
export function updateLine(u: Update): string {
  const name = u.ref.replace(/^refs\/heads\//, "branch ").replace(/^refs\/tags\//, "tag ");
  const commits = [u.old, u.new].flatMap((c) => (c ? [c.slice(0, 7)] : []));
  return `${CHANGE[u.change]} ${name}${commits.length ? ` (${commits.join(" to ")})` : ""}`;
}

/** The changes of a push that are not listed. Those that remove something are listed first. */
export function moreLine({ updates, more = 0 }: Push): string | undefined {
  if (!more) return undefined;
  const last = updates.at(-1);
  return last && removes(last)
    ? `And ${more} more, which may also delete or drop commits`
    : `And ${more} more that only add`;
}

/** What the command `approve` takes. */
export type Pass = { scope: "call" } | { scope: "rule"; minutes: number };

const LASTS: [minutes: number, label: string][] = [
  [15, "For 15 minutes"],
  [60, "For 1 hour"],
  [240, "For 4 hours"],
  [480, "For 8 hours"],
  [1440, "For 24 hours"],
];

/** How this request can be approved, the narrowest first. One that needs several approvals: once, or an hour at most. */
export const passes = (a: Approval): { label: string; pass: Pass }[] => [
  ...(a.can_approve_once ? [{ label: "Once", pass: { scope: "call" } as const }] : []),
  ...(a.can_approve_for_a_while && !(a.approvals_needed > 1 && a.can_approve_once)
    ? LASTS.filter(([minutes]) => !(a.approvals_needed > 1) || minutes <= 60).map(([minutes, label]) => ({
        label,
        pass: { scope: "rule", minutes } as const,
      }))
    : []),
];

const ONCE: Record<Approval["kind"], string> = {
  http: "This exact call, within an hour.",
  git_push: "The same branches, tags and commits, within an hour.",
  database: "",
  ssh: "",
  cloud_credentials: "The same role, permissions and lifetime, within an hour.",
};
const AGAIN: Record<Approval["kind"], string> = {
  http: "Calls to this method, host and path. The query, headers and body may differ, and you won't see them.",
  git_push: "",
  database: "Connections to this database as this user. You won't see the queries the agent runs.",
  ssh: "Logins to this server as this user. You won't see the commands the agent runs, and an open session stays open.",
  cloud_credentials: "The same credentials, each time the agent asks. You won't see what it does with them.",
};

/** What an approval lets through. */
export const covers = (a: Approval, pass: Pass): string => (pass.scope === "call" ? ONCE : AGAIN)[a.kind];
