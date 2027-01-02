// User management: the users, their roles and the open invites.
import { whenShown } from "./lazy";
import type { Acl } from "./state";
import * as seed from "./data";
import { useCallback, useContext, useEffect, useState } from "react";
import { GateBadge, Locked, PlanContext, offersUpgrade, planOf as limitsOf, useLocked } from "./plans";
import { paid, type HeldRole, type RoleChoice } from "./paid";
import { userHref } from "./UserPage";
import { changeRole, roleName, useMemberRoles } from "./memberRoles";
import { failure, isLive, remote, write } from "./live";
import type { InviteAccess } from "./InviteUsers";
import { Head, Icon, ago, warn } from "./kit";
import { Button } from "@locksmith-hq/ui/button";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { selfHosted } from "./runtimeSettings";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Dropdown, Option } from "../Dropdown";
import { Badge } from "@locksmith-hq/ui/badge";
import { blockedUntil, endOf, type BlockEnd, useAgentBlock } from "./AgentBlock";
import { toast } from "sonner";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { KebabButton } from "@locksmith-hq/ui/kebab-button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { RoleCompare } from "@locksmith-hq/ui/role-compare";
import { Spinner } from "@locksmith-hq/ui/spinner";

const InviteUsers = whenShown(() => import("./InviteUsers").then((m) => m.InviteUsers), null);

export function Members({
  acl,
  tab,
  onCount,
  onAgentsHeld,
}: {
  acl: Acl;
  tab?: string;
  onCount?: (n: number) => void;
  /** A user's agents were blocked (`held`) or unblocked. */
  onAgentsHeld?: (email: string, held: boolean) => void;
}) {
  const at = tab === "groups" || tab === "roles" ? tab : "users";
  const roles = seed.roles;
  const [users, setUsers] = useState(() => seed.members.map((m, i) => ({ ...m, i, invited: m.invited ?? false })));
  useEffect(() => onCount?.(users.length), [users.length, onCount]);
  const [inviting, setInviting] = useState(false);
  // A new invite's link, held only while its panel is open. On sample data there is none.
  const [link, setLink] = useState<{
    email: string;
    url: string;
    emailed: boolean;
  } | null>(null);
  const noGroups = useLocked("groups");
  const Groups = paid.pages["members/groups"];
  const RolesPage = paid.pages["members/roles"];
  // Every plan lists each user's groups (the API reads them on Free too, often none). Giving groups and project roles
  // at invite is the Team plan's, and needs a build that applies them: only then does Invite users offer them.
  const groupsOf = (u: (typeof users)[number]) => u.groups ?? (u.team ? [u.team] : []);
  // A click anywhere on a row opens the user's page, except on its controls (the role menu, the row's actions) and
  // on anything a control opened in a portal, which is outside the row.
  const openRow = (e: React.MouseEvent<HTMLTableRowElement>, email: string) => {
    const t = e.target as HTMLElement;
    if (!e.currentTarget.contains(t) || t.closest("a, button, input, select, [role=combobox], [role=menu]")) return;
    location.hash = userHref(email);
  };
  const plan = useContext(PlanContext);
  const cap = limitsOf(plan).users; // null on a per-seat plan: seats are bought on the billing page
  const full = cap !== null && users.length >= cap;
  const elevated = (role: string) => roles.find((r) => r.name === role)?.can.includes("sm.all");
  // Roles a paid build adds. Whoever holds one keeps it on any plan; giving one takes the plan's feature.
  const added = useMemberRoles(at === "users" && acl.can("members.roles"));
  const noCustomRoles = useLocked("customRoles");
  const opensAll = (u: (typeof users)[number]) => {
    const held = u.role === "Member" ? added.held.get(u.email) : undefined;
    return !!held?.everyProject && !held.ended;
  };
  // Without project roles (the open product, Free), every user works on every project, whoever looks.
  const projectsOf = (u: (typeof users)[number]) =>
    noGroups || elevated(u.role) || opensAll(u)
      ? "All projects"
      : (u.projects ?? seed.projects.filter((p) => acl.pm[p.id]?.[u.email]).map((p) => p.id)).join(", ") || "None yet";
  // What the viewer may do here, as the API enforces it: only an owner makes or manages another owner, a member with a
  // role of their own acts only on members, and nobody changes their own role from this table.
  const owner = acl.can("owners.manage");
  const grantsRoles = acl.can("members.roles");
  const grantable = roles.filter((r) => (r.name === "Owner" ? owner : r.name === "Member" || grantsRoles));
  const within = (u: (typeof users)[number]) =>
    u.i !== 0 && (owner || (acl.isAdmin ? u.role !== "Owner" : u.role === "Member"));
  const may = (u: (typeof users)[number]) => ({
    role: grantsRoles && within(u),
    block: !u.invited && acl.can("agents.stop") && within(u),
    // An invite that gives more than the member role was made with more than inviting takes.
    invite: !!u.invited && acl.can("members.invite") && within(u) && (grantsRoles || !u.groups?.length),
    remove: !u.invited && acl.can("members.remove") && within(u),
  });
  // The added roles a user's menu offers: all of them, or only the one they hold when the plan gives no more.
  const rolesFor = (u: (typeof users)[number]): (RoleChoice | HeldRole)[] => {
    const held = added.held.get(u.email);
    const offered = noCustomRoles || u.invited ? [] : added.roles.filter((r) => r.id !== held?.id);
    return held ? [held, ...offered] : offered;
  };
  const giveRole = (u: (typeof users)[number], to: Parameters<typeof changeRole>[2]) =>
    changeRole(u.email, { role: u.role, held: added.held.get(u.email) }, to, (role, held) => {
      setUsers((us) => us.map((x) => (x.email === u.email ? { ...x, role } : x)));
      added.set(u.email, held);
    });
  const [comparing, setComparing] = useState<string | null>(null);
  const compared = users.find((u) => u.email === comparing);
  const joined = users.length; // users and open invites, as the list shows them
  const givesAccess = !noGroups && grantsRoles && (!seed.live.on || !!paid.inviteGroups);
  const [inviteGroups, setInviteGroups] = useState<{ id: string; name: string }[]>([]);
  const openInvite = () => {
    setLink(null);
    setInviting(true);
    // The groups an invite can give: the paid build's, or the sample's (named by their name).
    if (!givesAccess) return setInviteGroups([]);
    if (!seed.live.on) return setInviteGroups(seed.groups.map((g) => ({ id: g.name, name: g.name })));
    paid.inviteGroups?.().then(setInviteGroups, () => setInviteGroups([]));
  };
  const known = new Map(
    users.map((u) => [u.email.toLowerCase(), u.invited ? ("invited" as const) : ("user" as const)]),
  );
  const findUsers = useCallback(async (text: string) => {
    if (seed.live.on) return remote.findInviteCandidates(text);
    const t = text.toLowerCase();
    return seed.inviteCandidates.filter((c) => c.email.includes(t) || (c.name ?? "").toLowerCase().includes(t));
  }, []);
  const sendInvite = (email: string, a: InviteAccess) =>
    new Promise<{ url?: string; emailed?: boolean }>((resolve, reject) =>
      write(
        (r) => r.invite(email, a.role, givesAccess ? { groups: a.groups, projects: a.projects } : undefined),
        (made) =>
          resolve(
            // Sample data makes no link, and says it emails one.
            made
              ? {
                  url: `${location.origin}${location.pathname}#/invite/${made.token}`,
                  emailed: made.emailed,
                }
              : { emailed: true },
          ),
        (message) => reject(new Error(message)),
      ),
    );
  const invited = (made: { email: string; access: InviteAccess }[]) => {
    if (!made.length) return;
    setUsers((us) => [
      ...us,
      ...made.map(({ email, access }) => {
        const names = access.groups.map((id) => inviteGroups.find((g) => g.id === id)?.name ?? id);
        return {
          name: email.split("@")[0]!,
          email,
          role: access.role,
          team: names.join(", "),
          groups: names,
          i: -1,
          invited: true,
        };
      }),
    ]);
  };
  return (
    <section>
      <Head title="User Management">
        {at === "users" && acl.can("members.invite") && (
          <Button
            type="button"
            onClick={openInvite}
            disabled={inviting || full}
            title={full ? `The ${plan} plan has ${cap} users` : undefined}
          >
            <Icon name="plus" />
            Invite users
          </Button>
        )}
      </Head>
      <PageTabs
        className="mb-5"
        label="User Management"
        current={at}
        items={[
          {
            id: "users",
            href: "#/members",
            label: (
              <>
                Users <span className="n">{joined}</span>
              </>
            ),
          },
          {
            id: "groups",
            href: "#/members/groups",
            // On real data the groups are the paid page's to read; the sample count would be wrong there.
            label: (
              <>
                Groups {!seed.live.on && <span className="n">{seed.groups.length}</span>}
                <GateBadge feature="groups" />
              </>
            ),
          },
          {
            id: "roles",
            href: "#/members/roles",
            label: (
              <>
                Roles
                {!RolesPage && <GateBadge feature="groups" />}
              </>
            ),
          },
        ]}
      />

      {at === "users" && full && (
        <Alert>
          <AlertDescription>
            This workspace has {users.length} of the {cap} users in the {plan} plan. Nobody is removed
            {offersUpgrade() ? (
              <>
                ; to invite more,{" "}
                <a className="ls-link" href="#/upgrade">
                  see the plans
                </a>
                .
              </>
            ) : (
              "."
            )}
          </AlertDescription>
        </Alert>
      )}
      {at === "users" && (
        <>
          {link && (
            <Card variant="panel" className="panel once" role="status">
              <h2>{link.emailed ? `Invite emailed to ${link.email}` : `Send this link to ${link.email}`}</h2>
              <p>
                {link.emailed
                  ? "Locksmith emailed them this link. You can also send it yourself: it is shown once here and works for 7 days."
                  : "It is shown once and works for 7 days. Locksmith does not email it: whoever opens it and signs in with that address joins the workspace."}
              </p>
              <code className="block break-all" data-sentry-block>
                {link.url}
              </code>
              <Button variant="outline" size="sm" type="button" style={{ marginTop: 12 }} onClick={() => setLink(null)}>
                Close
              </Button>
            </Card>
          )}
          {inviting && (
            <InviteUsers
              roles={grantable.map((r) => r.name)}
              known={known}
              projects={seed.projects.map((p) => p.id)}
              groups={inviteGroups}
              projectRoles={givesAccess}
              room={cap === null ? null : Math.max(0, cap - users.length)}
              emailNote={
                seed.live.on
                  ? selfHosted()
                    ? "Each user gets a link that works once, for 7 days. Locksmith emails it when this install sends email; you can also copy it."
                    : "Each user gets a link that works once, for 7 days. Copy each link after sending: Locksmith does not email it yet."
                  : "Each user gets an email with a link that works once, for 7 days."
              }
              search={findUsers}
              send={sendInvite}
              onDone={invited}
              onClose={() => setInviting(false)}
            />
          )}
          {compared && (
            <ChangeRole
              u={compared}
              roles={grantable.map((r) => ({
                ...r,
                people: users.filter((x) => x.role === r.name && !x.invited).length,
              }))}
              onSave={(role) => giveRole(compared, { builtIn: role })}
              onClose={() => setComparing(null)}
            />
          )}
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>User</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Groups</TableHead>
                  <TableHead>Projects</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.map((u) => (
                  <TableRow
                    key={u.email}
                    className="cursor-pointer hover:bg-muted/50"
                    onClick={(e) => openRow(e, u.email)}
                  >
                    <TableCell>
                      <span className="flex items-center gap-3">
                        <PictureAvatar name={u.name} src={u.avatar} />
                        <span className="min-w-0">
                          <a className="strong text-foreground no-underline hover:underline" href={userHref(u.email)}>
                            {u.name}
                          </a>
                          <br />
                          <span className="text-[13px] text-muted-foreground">{u.email}</span>
                        </span>
                      </span>
                    </TableCell>
                    <TableCell>
                      {/* No endpoint changes a pending invite's role: connected, it is shown, not offered. */}
                      {!may(u).role || (u.invited && isLive()) ? (
                        roleName(u.role, added.held.get(u.email))
                      ) : (
                        <Dropdown
                          aria-label={`Role of ${u.name}`}
                          // One width for every row, so the role column reads as a column whichever role is picked.
                          className={added.roles.length || added.held.size ? "w-48" : "w-28"}
                          value={(u.role === "Member" && added.held.get(u.email)?.id) || u.role}
                          onChange={(e) => {
                            const custom = rolesFor(u).find((r) => r.id === e);
                            giveRole(u, custom ? { added: custom } : { builtIn: e }).catch((e: unknown) =>
                              warn(failure(e)),
                            );
                          }}
                        >
                          {grantable.map((r) => (
                            <Option key={r.name}>{r.name}</Option>
                          ))}
                          {rolesFor(u).map((r) => (
                            <Option key={r.id} value={r.id}>
                              {r.name}
                              {"ended" in r && r.ended ? " (ended)" : ""}
                            </Option>
                          ))}
                        </Dropdown>
                      )}
                    </TableCell>
                    <TableCell>
                      {groupsOf(u).length ? (
                        groupsOf(u).join(", ")
                      ) : (
                        <span className="text-muted-foreground">None</span>
                      )}
                    </TableCell>
                    <TableCell className={elevated(u.role) || opensAll(u) ? "text-muted-foreground" : undefined}>
                      {u.invited ? <span className="text-muted-foreground">After they accept</span> : projectsOf(u)}
                    </TableCell>
                    <TableCell>
                      {u.invited ? (
                        <Badge variant="secondary" data-by="agent">
                          Invited
                        </Badge>
                      ) : u.agentsBlock ? (
                        <Badge
                          variant="destructive"
                          title="Every agent they connected is refused, and they cannot connect a new one"
                        >
                          Agents blocked {blockedUntil(u.agentsBlock)}
                        </Badge>
                      ) : (
                        <span className="text-muted-foreground">
                          {u.joined
                            ? `Joined ${ago(u.joined)}`
                            : u.seen !== undefined
                              ? `Active ${ago(u.seen)}`
                              : u.invited
                                ? "Invited"
                                : ""}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="num nowrap">
                      {Object.values(may(u)).some(Boolean) && (
                        <MemberActions
                          u={u}
                          may={may(u)}
                          // The comparison knows the built-in roles only.
                          onRole={
                            may(u).role && !u.invited && !added.held.get(u.email)
                              ? () => setComparing(u.email)
                              : undefined
                          }
                          preview={
                            u.i > 0
                              ? () => {
                                  acl.preview(u.i);
                                  location.hash = "#/secrets";
                                }
                              : undefined
                          }
                          onUnblock={() =>
                            write(
                              (r) => r.unblockMemberAgents(u.email),
                              () => {
                                setUsers((us) => us.map((x) => (x === u ? { ...x, agentsBlock: null } : x)));
                                onAgentsHeld?.(u.email, false);
                                toast.success(`Unblocked ${u.name}'s agents`);
                              },
                              warn,
                            )
                          }
                          onBlock={(d) =>
                            write(
                              (r) => r.blockMemberAgents(u.email, d),
                              (answer) => {
                                const b = {
                                  until: answer ? answer.until : endOf(d),
                                };
                                setUsers((us) => us.map((x) => (x === u ? { ...x, agentsBlock: b } : x)));
                                onAgentsHeld?.(u.email, true);
                                toast.success(
                                  `Blocked ${u.name}'s agents ${blockedUntil(b)}. Locksmith refuses them within 10 seconds.`,
                                );
                              },
                              warn,
                            )
                          }
                          onNewLink={
                            u.invited
                              ? () =>
                                  write(
                                    // The link is kept only as a hash, so it cannot be shown again: the invite is
                                    // made again with the same role, and the old link stops working.
                                    // Only invites the viewer may make again are offered (mayManage). If the
                                    // new invite still fails, the old one is gone: the row goes and the
                                    // message says so.
                                    async (r) => {
                                      await r.cancelInvite(u.email);
                                      try {
                                        return await r.invite(u.email, u.role);
                                      } catch (e) {
                                        setUsers((us) => us.filter((x) => x !== u));
                                        const why = e instanceof Error ? e.message : String(e);
                                        throw new Error(
                                          `The old invite for ${u.email} was cancelled, but a new one could not be made: ${why} Invite them again.`,
                                        );
                                      }
                                    },
                                    (made) => {
                                      if (!made) {
                                        toast.info("Sample data makes no invite link.");
                                        return;
                                      }
                                      setLink({
                                        email: u.email,
                                        url: `${location.origin}${location.pathname}#/invite/${made.token}`,
                                        emailed: made.emailed,
                                      });
                                      toast.success(`New invite link for ${u.email}`, {
                                        description: "The old link no longer works.",
                                      });
                                    },
                                    warn,
                                  )
                              : undefined
                          }
                          onRemove={() =>
                            write(
                              (r) => (u.invited ? r.cancelInvite(u.email) : r.removeMember(u.email)),
                              () => {
                                setUsers((us) => us.filter((x) => x !== u));
                                toast.success(u.invited ? `Cancelled the invite for ${u.email}` : `Removed ${u.name}`);
                              },
                              warn,
                            )
                          }
                        />
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </>
      )}

      {at === "roles" && RolesPage ? (
        <RolesPage users={users} />
      ) : (
        at !== "users" && (noGroups || !Groups ? <Locked feature="groups" /> : <Groups at={at} users={users} />)
      )}
    </section>
  );
}

/**
 * Everything that can be done to one user, behind the row's vertical kebab: preview the console as them, block or
 * unblock their agents, and remove them (or cancel their invite) after a confirmation.
 */
function MemberActions({
  u,
  may,
  onRole,
  preview,
  onBlock,
  onUnblock,
  onNewLink,
  onRemove,
}: {
  u: seed.Member;
  /** What the viewer may do to this user or invite. */
  may: { block: boolean; invite: boolean; remove: boolean };
  /** Compare the roles and pick another. */
  onRole?: () => void;
  preview?: () => void;
  onBlock: (d: BlockEnd) => void;
  onUnblock: () => void;
  /** An open invite: make a new link (the old one stops working). */
  onNewLink?: () => void;
  onRemove: () => void;
}) {
  const block = useAgentBlock({
    name: u.name,
    onBlock,
    icon: <PictureAvatar name={u.name} src={u.avatar} />,
    person: true,
  });
  const [removing, setRemoving] = useState(false);
  return (
    <>
      <DropdownMenu modal={false}>
        <DropdownMenuTrigger asChild>
          <KebabButton type="button" label={`Actions for ${u.name}`} />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-56">
          {preview && <DropdownMenuItem onSelect={preview}>Preview as {u.name.split(" ")[0]}</DropdownMenuItem>}
          {onRole && <DropdownMenuItem onSelect={onRole}>Change role</DropdownMenuItem>}
          {may.block &&
            (u.agentsBlock ? (
              <DropdownMenuItem onSelect={onUnblock}>Unblock agents</DropdownMenuItem>
            ) : (
              <DropdownMenuSub>
                <DropdownMenuSubTrigger>Block agents</DropdownMenuSubTrigger>
                <DropdownMenuSubContent className="min-w-56">{block.items}</DropdownMenuSubContent>
              </DropdownMenuSub>
            ))}
          {may.invite && onNewLink && <DropdownMenuItem onSelect={onNewLink}>New invite link</DropdownMenuItem>}
          {(may.invite || may.remove) && (
            <>
              {(preview || onRole || may.block || onNewLink) && <DropdownMenuSeparator />}
              <DropdownMenuItem variant="destructive" onSelect={() => setRemoving(true)}>
                {u.invited ? "Cancel invite" : "Remove from workspace"}
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {block.dialogs}
      <ConfirmDialog
        danger
        open={removing}
        onClose={() => setRemoving(false)}
        onConfirm={onRemove}
        title={u.invited ? `Cancel the invite for ${u.email}?` : `Remove ${u.name} from this workspace?`}
        confirmLabel={u.invited ? "Cancel invite" : "Remove"}
      >
        {u.invited
          ? "Their invite link stops working. You can invite them again later."
          : "They lose access to every project here at once. The agents they connected are deleted, with their sessions and access. You can invite them again later, and they connect their agents again."}
      </ConfirmDialog>
    </>
  );
}

/** The built-in roles side by side, with what the user gains or loses before it is saved. */
function ChangeRole({
  u,
  roles: offered,
  onSave,
  onClose,
}: {
  u: seed.Member;
  roles: (seed.Role & { people: number })[];
  onSave: (role: string) => Promise<unknown>;
  onClose: () => void;
}) {
  const [role, setRole] = useState(u.role);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  // The least allowed first.
  const cols = [...offered].reverse();
  const save = () => {
    setBusy(true);
    setProblem("");
    onSave(role).then(onClose, (e: unknown) => {
      setBusy(false);
      setProblem(failure(e));
    });
  };
  return (
    <Modal onClose={onClose} wide>
      <ModalHeader icon={<PictureAvatar name={u.name} src={u.avatar} />} iconTone="plain">
        <ModalTitle>Change {u.name}&apos;s role</ModalTitle>
      </ModalHeader>
      <ModalBody className="grid gap-4">
        <RoleCompare
          roles={cols}
          can={[
            ...seed.permissions.map(([, key, what]) => ({
              what,
              roles: cols.map((r) => r.can.includes(key)),
            })),
            {
              what: "Manage owners and delete the workspace",
              roles: cols.map((r) => r.name === "Owner"),
            },
          ]}
          current={u.role}
          value={role}
          onValueChange={setRole}
        />
        {problem && (
          <p role="alert" className="m-0 text-[13px] text-(--destructive-text)">
            {problem}
          </p>
        )}
      </ModalBody>
      <ModalFooter>
        <Button variant="ghost" type="button" disabled={busy} onClick={onClose}>
          Cancel
        </Button>
        <Button type="button" disabled={busy || role === u.role} onClick={save}>
          {busy && <Spinner />}
          Change role
        </Button>
      </ModalFooter>
    </Modal>
  );
}
