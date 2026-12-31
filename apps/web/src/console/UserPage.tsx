// The user page (`#/members/user/<user id>`, the user's public id; a pending invite, or an older link, names the
// email instead): one user of the workspace, opened from a row of User Management. Their
// details, the projects they can open with their role on each, their groups, and their agents with the agents' recent
// sessions. Connected, the groups and projects come from `GET /v1/orgs/current/members/{user_id}`, which answers with
// the reach the API enforces for that user. Groups are listed on every plan; changing them is the Team plan's.
import { formatMoment, localDateTime, zoneLabel } from "./time";
import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Search } from "lucide-react";
import { AgentLogo, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { CopyableId } from "@locksmith-hq/ui/copyable-id";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { blockedUntil } from "./AgentBlock";
import { AgentName } from "./agentName";
import type { Agent, Member, ProjectRole, Session, UserProject } from "./data";
import * as seed from "./data";
import { Crumbs, Head, ago } from "./kit";
import { emailOfUser, isLive, remote, userIdOf } from "./live";
import { roleName, useMemberRoles } from "./memberRoles";
import { can } from "./permissions";
import { paid } from "./paid";
import { offersUpgrade, planFor, useLocked } from "./plans";
import { selfHosted } from "./runtimeSettings";
import { personOf } from "./Sessions";

/**
 * The link to a user's page, by the user's public id when the console knows it. Pending invites have one too, by
 * email: the page then says they have not joined.
 */
export const userHref = (email: string) => `#/members/user/${encodeURIComponent(userIdOf(email) ?? email)}`;

/** The email a user page's route names: a user public id (`usr_...`) is looked up, anything else is an email. */
export const userRouteEmail = (part: string): string => {
  const v = decodeURIComponent(part);
  return v.startsWith("usr_") ? (emailOfUser(v) ?? v) : v;
};

export interface UserPageProps {
  email: string;
  /** Sample data: each project's members and their roles. */
  pm: Record<string, Record<string, ProjectRole>>;
  agents: Agent[];
  sessions: Session[];
  /** The signed-in user is an owner or admin of this workspace. */
  canManage?: boolean;
  /** The signed-in user's email: nobody gives themselves a sign-in pass. */
  viewerEmail?: string;
}

/** What the API says about the user: undefined while it is asked, null when it refused (another user, as a member). */
type Detail = { groups: string[]; projects: UserProject[] } | null | undefined;

const date = (ts: number) => localDateTime(ts, { zone: true });

/** A card of the page: a title, one line under it, and its content. */
/** When a pass given now ends, as the console shows it. */
const until = (iso: string) =>
  `${formatMoment(iso, { weekday: "short", hour: "numeric", minute: "2-digit" })} ${zoneLabel(iso)}`;

/**
 * For a member who cannot reach their email: an owner or admin lets them into this workspace without the emailed
 * code for 24 hours. The API audits it and tells the owners.
 */
function SignInPass({ name, userId }: { name: string; userId?: string }) {
  const [open, setOpen] = useState(false);
  const [ends, setEnds] = useState<string>();
  const [problem, setProblem] = useState<string>();
  const give = async () => {
    setProblem(undefined);
    try {
      const r =
        isLive() && userId
          ? await remote.giveSignInPass(userId)
          : { expires_at: new Date(Date.now() + 24 * 3600_000).toISOString() };
      setEnds(r.expires_at);
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e));
      throw e;
    }
  };
  return (
    <div className="mt-4 border-t pt-4" role="group" aria-label="Sign-in pass">
      <h3 className="m-0 text-sm font-semibold">Sign-in pass</h3>
      {ends ? (
        <p className="mt-1 mb-0 text-sm text-muted-foreground" role="status">
          {name} can sign in without a code until {until(ends)}.
        </p>
      ) : (
        <>
          <p className="mt-1 mb-3 text-sm text-muted-foreground">
            If they cannot get the code we email, let them sign in to this workspace without it for 24 hours.
          </p>
          <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
            Give a sign-in pass
          </Button>
        </>
      )}
      {problem && !open && (
        <Alert variant="destructive" className="mt-3">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      )}
      <ConfirmDialog
        open={open}
        onClose={() => setOpen(false)}
        onConfirm={give}
        title={`Let ${name} sign in without a code?`}
        confirmLabel="Give pass"
      >
        For the next 24 hours they get into this workspace without the code we email. Their password or sign-in account
        is still needed. The owners are told, and it is in Activity.
        {problem && (
          <Alert variant="destructive" className="mt-3">
            <AlertDescription>{problem}</AlertDescription>
          </Alert>
        )}
      </ConfirmDialog>
    </div>
  );
}

/**
 * Self-hosted: for a member who forgot their password, an owner or admin makes a one-time link to choose a new one and
 * passes it on. The API audits it; a newer link ends the older one.
 */
function PasswordReset({ name, userId }: { name: string; userId?: string }) {
  const [open, setOpen] = useState(false);
  const [link, setLink] = useState<{ url: string; ends: string }>();
  const [problem, setProblem] = useState<string>();
  const make = async () => {
    setProblem(undefined);
    try {
      const r =
        isLive() && userId
          ? await remote.makePasswordResetLink(userId)
          : {
              token: "sample-link-made-by-the-sample-data-000000000",
              expires_at: new Date(Date.now() + 24 * 3600_000).toISOString(),
            };
      setLink({ url: `${location.origin}${location.pathname}#/reset/${r.token}`, ends: r.expires_at });
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e));
      throw e;
    }
  };
  return (
    <div className="mt-4 border-t pt-4" role="group" aria-label="Password reset">
      <h3 className="m-0 text-sm font-semibold">Password reset</h3>
      {link ? (
        <>
          <p className="mt-1 mb-2 text-sm text-muted-foreground" role="status">
            Send this link to {name}. It works once, until {until(link.ends)}, and is shown only now.
          </p>
          <div className="flex min-w-0 items-center gap-2">
            <code className="min-w-0 flex-1 truncate text-xs" aria-label="Reset link">
              {link.url}
            </code>
            <CopyButton value={link.url} label="reset link" />
          </div>
        </>
      ) : (
        <>
          <p className="mt-1 mb-3 text-sm text-muted-foreground">
            If they forgot their password, make a link for them to choose a new one.
          </p>
          <Button variant="outline" size="sm" onClick={() => setOpen(true)}>
            Make a reset link
          </Button>
        </>
      )}
      {problem && !open && (
        <Alert variant="destructive" className="mt-3">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      )}
      <ConfirmDialog
        open={open}
        onClose={() => setOpen(false)}
        onConfirm={make}
        title={`Make a password reset link for ${name}?`}
        confirmLabel="Make link"
      >
        Whoever opens the link can set {name}&apos;s password, so send it only to them. It works once, for 24 hours, and
        ends any older link. It is in Activity.
        {problem && (
          <Alert variant="destructive" className="mt-3">
            <AlertDescription>{problem}</AlertDescription>
          </Alert>
        )}
      </ConfirmDialog>
    </div>
  );
}

function Panel({ title, sub, label, children }: { title?: string; sub?: string; label?: string; children: ReactNode }) {
  return (
    <Card variant="panel" className="min-w-0 p-5" role="region" aria-label={label ?? title}>
      {title && <h2 className="m-0 text-base font-semibold">{title}</h2>}
      {sub && <p className="m-0 mt-1 mb-4 text-[13px] text-muted-foreground">{sub}</p>}
      {children}
    </Card>
  );
}

/** A short list reads at a glance: the search box shows once a list is long enough to need one. */
const SEARCH_FROM = 7;

function SearchBox({
  label,
  placeholder,
  value,
  set,
}: {
  label: string;
  placeholder: string;
  value: string;
  set: (q: string) => void;
}) {
  return (
    <InputGroup className="mb-3">
      <InputGroupAddon>
        <Search />
      </InputGroupAddon>
      <InputGroupInput
        type="search"
        aria-label={label}
        placeholder={placeholder}
        value={value}
        onChange={(e) => set(e.target.value)}
      />
    </InputGroup>
  );
}

/** Sample data: the projects a user opens, from the sample project members (owners and admins open every project). */
function sampleProjects(u: Member, pm: UserPageProps["pm"]): UserProject[] {
  const everywhere = u.role === "Owner" || u.role === "Admin";
  return seed.projects
    .map((p) => ({ name: p.id, role: everywhere ? "Admin" : (pm[p.id]?.[u.email] ?? null), granted: false }))
    .map((p) => ({
      ...p,
      granted: seed.personGrants.some((g) => g.project === p.name && g.who === u.email),
    }))
    .filter((p) => p.role || p.granted);
}

function Projects({ projects }: { projects: UserProject[] | null }) {
  const [q, setQ] = useState("");
  if (!projects)
    return (
      <EmptyState kind="no-access" size="compact" title="Not available">
        Only workspace owners and admins see another user's projects.
      </EmptyState>
    );
  const shown = projects.filter((p) => p.name.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <>
      {projects.length >= SEARCH_FROM && (
        <SearchBox label="Search projects" placeholder="Search by project name" value={q} set={setQ} />
      )}
      {projects.length === 0 ? (
        <EmptyState kind="first-use" size="compact" title="No projects">
          This user cannot open any project yet. Add them on a project's Members page, or give them keys on Grants.
        </EmptyState>
      ) : shown.length === 0 ? (
        <EmptyState kind="no-results" size="compact" title="No project matches">
          Clear the search to see every project.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table aria-label="Projects">
            <TableHeader>
              <TableRow>
                <TableHead>Project</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Granted keys</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((p) => (
                <TableRow key={p.name}>
                  <TableCell>
                    <a className="ls-link" href={`#/secrets/${encodeURIComponent(p.name)}`}>
                      {p.name}
                    </a>
                  </TableCell>
                  <TableCell>{p.role ?? <span className="text-muted-foreground">None</span>}</TableCell>
                  <TableCell>
                    {p.granted ? (
                      <a className="ls-link" href="#/access/grants/~users">
                        Yes
                      </a>
                    ) : (
                      <span className="text-muted-foreground">No</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}

function Groups({ groups }: { groups: string[] }) {
  const [q, setQ] = useState("");
  const locked = useLocked("groups");
  const shown = groups.filter((g) => g.toLowerCase().includes(q.trim().toLowerCase()));
  return (
    <>
      {groups.length >= SEARCH_FROM && (
        <SearchBox label="Search groups" placeholder="Search groups" value={q} set={setQ} />
      )}
      {groups.length === 0 ? (
        <EmptyState kind="first-use" size="compact" title="This user is in no group">
          {locked ? (
            <>
              Groups are part of the {planFor("groups")} plan.{" "}
              {offersUpgrade() && <a href="#/upgrade">See the plans</a>}
            </>
          ) : (
            <>
              Add them to a group on the <a href="#/members/groups">Groups</a> tab.
            </>
          )}
        </EmptyState>
      ) : shown.length === 0 ? (
        <EmptyState kind="no-results" size="compact" title="No group matches">
          Clear the search to see every group.
        </EmptyState>
      ) : (
        // Group names as tags on one line, so a single group does not read as an empty text box.
        <ul className="m-0 flex list-none flex-wrap gap-2 p-0" aria-label="Groups">
          {shown.map((g) => (
            <li key={g} className="rounded-md border border-border bg-muted/40 px-2.5 py-1 text-sm font-medium">
              {g}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function Agents({ agents, sessions }: { agents: Agent[]; sessions: Session[] }) {
  if (agents.length === 0)
    return (
      <EmptyState kind="first-use" size="compact" title="No agents">
        Agents this user connects with their own sign-in are listed here.
      </EmptyState>
    );
  return (
    <ul className="m-0 grid list-none gap-2 p-0" aria-label="Agents">
      {agents.map((a) => {
        const mine = sessions.filter((s) => s.agent === a.name).sort((x, y) => y.started - x.started);
        const live = mine.some((s) => s.state === "active");
        const last = mine[0];
        return (
          <li key={a.name} className="rounded-[10px] border border-border px-3 py-2">
            <div className="flex items-center gap-3">
              <AgentLogo
                logo={a.profile?.logo ?? agentLogoFor(a.profile?.product, a.name) ?? null}
                type="person"
                size={28}
              />
              <div className="min-w-0 flex-1">
                <a
                  href={`#/access/agents/${encodeURIComponent(a.name)}`}
                  className="flex min-w-0 items-center gap-2 font-semibold text-foreground no-underline hover:underline"
                >
                  <AgentName name={a.name} agent={a} />
                  {live && <LiveDot label="Live" className="shrink-0" />}
                </a>
                <span className="text-[13px] text-muted-foreground">
                  {last ? (
                    <>
                      Last session <a href={`#/access/sessions/${encodeURIComponent(last.id)}`}>{ago(last.started)}</a>
                    </>
                  ) : (
                    "No session in the last day"
                  )}
                </span>
              </div>
              {a.profile?.block || a.block ? (
                <Badge variant="destructive" className="shrink-0">
                  Blocked
                </Badge>
              ) : null}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

export function UserPage({ email, pm, agents, sessions, canManage, viewerEmail }: UserPageProps) {
  const u = seed.members.find((m) => m.email === email);
  const live = isLive();
  const userId = u?.id;
  const [detail, setDetail] = useState<Detail>(live && userId ? undefined : null);
  const added = useMemberRoles(can("members.roles"));
  useEffect(() => {
    if (!live || !userId) return;
    let on = true;
    remote.member(userId).then(
      (d) => on && setDetail(d),
      () => on && setDetail(null),
    );
    return () => {
      on = false;
    };
  }, [live, userId]);
  const trail: [string, string?][] = [["User Management", "#/members"], [u?.name ?? "User"]];

  if (!u)
    return (
      <section>
        <Crumbs trail={trail} />
        <EmptyState kind="no-results" title="This user isn't here">
          They may have left the workspace, or the link is wrong. <a href="#/members">See users</a>
        </EmptyState>
      </section>
    );

  const groups = detail?.groups ?? u.groups ?? (u.team ? [u.team] : []);
  // Connected, the projects are the API's answer (null when it refused); on sample data they come from the sample.
  const projects = live ? (detail === undefined ? undefined : (detail?.projects ?? null)) : sampleProjects(u, pm);
  const theirs = agents.filter((a) => a.profile?.type === "person" && personOf(a) === u.email);
  const owner = seed.viewer()?.email === u.email && u.role === "Owner";
  const status = u.invited ? (
    <Badge variant="secondary">Invited</Badge>
  ) : u.agentsBlock ? (
    <Badge variant="destructive">Agents blocked {blockedUntil(u.agentsBlock)}</Badge>
  ) : (
    <Badge variant="secondary" className="text-(--success-text)">
      Active
    </Badge>
  );
  const facts: { label: string; value: ReactNode }[] = [];
  if (u.id) facts.push({ label: "User ID", value: <CopyableId value={u.id} label="user id" /> });
  facts.push(
    {
      label: "Email",
      value: (
        <span className="inline-flex min-w-0 items-center gap-1.5">
          <span className="wrap-anywhere">{u.email}</span>
          <CopyButton value={u.email} label="email" />
        </span>
      ),
    },
    { label: "Workspace role", value: owner ? "Owner" : roleName(u.role, added.held.get(u.email)) },
    { label: "Status", value: status },
  );
  if (u.joined) facts.push({ label: "Joined", value: date(u.joined) });
  else if (!u.invited && u.seen !== undefined) facts.push({ label: "Last active", value: ago(u.seen) });
  if (seed.account.login.name && u.email === seed.viewer()?.email && live)
    facts.push({ label: "Sign-in method", value: seed.account.login.name });

  return (
    <section>
      <Crumbs trail={trail} />
      <Head title={u.name} icon={<PictureAvatar name={u.name} src={u.avatar} />} />
      <div className="grid items-start gap-5 min-[960px]:grid-cols-[minmax(280px,360px)_minmax(0,1fr)]">
        <Panel label="Details">
          <h2 className="sr-only">Details</h2>
          <Facts items={facts} />
          {paid.UserManager && !u.invited && (
            <paid.UserManager key={u.email} email={u.email} name={u.name} userId={u.id} />
          )}
          {canManage && !u.invited && u.email !== viewerEmail && <SignInPass name={u.name} userId={u.id} />}
          {canManage &&
            selfHosted() &&
            !u.invited &&
            u.email !== viewerEmail &&
            (u.role !== "Owner" || seed.members.find((m) => m.email === viewerEmail)?.role === "Owner") && (
              <PasswordReset name={u.name} userId={u.id} />
            )}
        </Panel>
        <div className="grid min-w-0 gap-5">
          <Panel title="Projects" sub="The projects this user can open, and their role on each">
            {u.invited ? (
              <EmptyState kind="first-use" size="compact" title="Not joined yet">
                Their projects show here after they accept the invite.
              </EmptyState>
            ) : projects === undefined ? (
              <p className="m-0 py-3 text-muted-foreground" role="status">
                Loading projects…
              </p>
            ) : (
              <Projects projects={projects} />
            )}
          </Panel>
          <Panel title="Groups" sub="The groups this user is in">
            <Groups groups={groups} />
          </Panel>
          <Panel title="Agents" sub="Agents this user connected, and their last session">
            <Agents agents={theirs} sessions={sessions} />
          </Panel>
        </div>
      </div>
    </section>
  );
}
