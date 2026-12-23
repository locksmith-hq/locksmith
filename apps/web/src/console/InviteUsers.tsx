// Invite users: a dialog that invites many addresses at once (owner 2026-12-13; design locksmith-roadmap
// docs/design/invites.md IV-3, IV-7). Search users by name or email, type or paste up to 50 addresses, then give everyone the same access or set it
// per user: a workspace role and, where the plan and build have project roles (Team), roles on single projects and
// groups. Each invite is sent on its own, so one refused address never stops the others, and the result lists every
// address with its outcome and, when the server did not email it, its link to copy (shown this once).
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Label } from "@locksmith-hq/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import {
  Combobox,
  ComboboxChip,
  ComboboxChips,
  ComboboxChipsInput,
  ComboboxContent,
  ComboboxEmpty,
  ComboboxItem,
  ComboboxList,
  ComboboxValue,
  useComboboxAnchor,
} from "@locksmith-hq/ui/combobox";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ChevronDown, ChevronRight, Plus, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import type { ProjectRole } from "./data";
import { GateBadge } from "./plans";

/** The most addresses one send takes (IV-7). */
const MAX_INVITES = 50;

const PROJECT_ROLES: ProjectRole[] = ["Admin", "Developer", "Viewer"];

/** What one invite gives: a workspace role and, with project roles, projects (by name) and groups (by id). */
export interface InviteAccess {
  role: string;
  projects: { project: string; role: ProjectRole }[];
  groups: string[];
}

/** A user the search found: someone the inviter shares another workspace with, or a lapsed invite's address. */
export interface InviteCandidate {
  email: string;
  name?: string | null;
}

/** One address's outcome after Send. */
export interface InviteResult {
  email: string;
  ok: boolean;
  /** Why it was refused. */
  error?: string;
  /** The link to pass on; unset on sample data, which makes none. */
  url?: string;
  /** The server emailed the link. */
  emailed?: boolean;
}

/** A pasted line may carry a display name ("Dana Levi <dana@acme.com>"): only the address counts. */
export function addressOf(raw: string) {
  const inside = /<([^>]+)>/.exec(raw)?.[1] ?? raw;
  return inside
    .trim()
    .replace(/^mailto:/i, "")
    .replace(/[;,]+$/, "")
    .toLowerCase();
}

// The same loose shape the API accepts (one @, a dot in the domain, no spaces); the API has the last word.
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * Why `email` cannot be invited here, or undefined. `known` holds the workspace's users and open invites by address.
 */
export function refusal(email: string, known: Map<string, "user" | "invited">) {
  if (!EMAIL.test(email)) return `${email} is not an email address`;
  const k = known.get(email);
  if (k === "user") return `${email} is already a user of this workspace`;
  if (k === "invited") return `${email} already has an open invite`;
  return undefined;
}

/**
 * The addresses in pasted or typed text, each once and in order: separated by commas, semicolons, new lines or spaces,
 * with any display name dropped. Each carries why it cannot be invited, if it cannot.
 */
export function parseAddresses(text: string, known: Map<string, "user" | "invited">) {
  const seen = new Set<string>();
  const out: { email: string; error?: string }[] = [];
  for (const part of text.split(/[\n,;]+/)) {
    const tokens = part.includes("<") ? [part] : part.split(/\s+/);
    for (const t of tokens) {
      const email = addressOf(t);
      if (!email || seen.has(email)) continue;
      seen.add(email);
      out.push({ email, error: refusal(email, known) });
    }
  }
  return out;
}

export function InviteUsers({
  roles,
  known,
  projects,
  groups,
  projectRoles,
  room,
  emailNote,
  search,
  send,
  onDone,
  onClose,
}: {
  /** The workspace roles the viewer may give. */
  roles: string[];
  known: Map<string, "user" | "invited">;
  /** The workspace's projects by name. */
  projects: string[];
  /** The groups an invite can put a user in; empty when there are none or the build has none. */
  groups: { id: string; name: string }[];
  /** Whether this build and plan give project roles and groups at invite. */
  projectRoles: boolean;
  /** How many more users the plan has room for; null for no limit. */
  room: number | null;
  /** What happens to the link: emailed by the server, or passed on by the inviter. */
  emailNote: string;
  /** Finds users to invite whose name or email contains the text (empty: the first few). */
  search: (text: string) => Promise<InviteCandidate[]>;
  /** Sends one invite. Answers its link, or throws with a message to show. */
  send: (email: string, access: InviteAccess) => Promise<{ url?: string; emailed?: boolean }>;
  /** Called after Send with every address that was invited, so the page can list them. */
  onDone: (made: { email: string; access: InviteAccess }[]) => void;
  onClose: () => void;
}) {
  const fallbackRole = roles.includes("Member") ? "Member" : roles[roles.length - 1]!;
  const blank = (): InviteAccess => ({ role: fallbackRole, projects: [], groups: [] });
  // Every address added so far, in order, including ones that cannot be invited (listed with the reason).
  const [entries, setEntries] = useState<string[]>([]);
  const parsed = parseAddresses(entries.join("\n"), known);
  const [query, setQuery] = useState("");
  const [found, setFound] = useState<InviteCandidate[]>([]);
  const anchor = useComboboxAnchor();
  // The list opens inside the dialog: a modal dialog takes pointer events from anything outside it.
  const [layer, setLayer] = useState<HTMLDivElement | null>(null);
  const [listOpen, setListOpen] = useState(false);
  const emails = parsed.filter((p) => !p.error).map((p) => p.email);
  const bad = parsed.filter((p) => p.error);
  const [mode, setMode] = useState<"same" | "each">("same");
  const [shared, setShared] = useState<InviteAccess>(blank);
  const [each, setEach] = useState<Record<string, InviteAccess>>({});
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [results, setResults] = useState<InviteResult[] | null>(null);

  const accessOf = (email: string) => (mode === "same" ? shared : (each[email] ?? shared));
  const over = emails.length > MAX_INVITES;
  const noRoom = room !== null && emails.length > room;
  const setOne = (email: string, a: InviteAccess) => setEach((m) => ({ ...m, [email]: a }));

  const drop = (email: string) => setEntries((es) => es.filter((e) => e !== email));
  // Typed or pasted text becomes addresses: a list splits on commas, semicolons, spaces and new lines.
  const add = (raw: string) => {
    const more = parseAddresses(raw, known).map((p) => p.email);
    if (more.length) setEntries((es) => [...es, ...more.filter((e) => !es.includes(e))]);
    setQuery("");
  };
  // Search as the user types; a slower answer to older text is dropped.
  useEffect(() => {
    let stale = false;
    const t = setTimeout(() => {
      search(query.trim()).then(
        (r) => !stale && setFound(r),
        () => !stale && setFound([]),
      );
    }, 150);
    return () => {
      stale = true;
      clearTimeout(t);
    };
  }, [query, search]);
  const names = new Map(found.map((c) => [c.email.toLowerCase(), c.name ?? undefined]));
  const typed = addressOf(query);
  const options = [
    ...(EMAIL.test(typed) && !entries.includes(typed) && !names.has(typed) ? [typed] : []),
    ...found.map((c) => c.email.toLowerCase()).filter((e) => !entries.includes(e) && !known.has(e)),
  ];

  const submit = async () => {
    const made: { email: string; access: InviteAccess }[] = [];
    const out: InviteResult[] = [];
    for (const [i, email] of emails.entries()) {
      setBusy(i + 1);
      // Owners and admins open every project: the hidden project roles and groups are not sent.
      const chosen = accessOf(email);
      const access = everywhereRole(chosen.role) ? { ...chosen, projects: [], groups: [] } : chosen;
      try {
        const r = await send(email, access);
        out.push({ email, ok: true, ...r });
        made.push({ email, access });
      } catch (e) {
        out.push({ email, ok: false, error: e instanceof Error ? e.message : String(e) });
      }
    }
    setBusy(null);
    setResults(out);
    onDone(made);
  };

  const links = results?.filter((r) => r.ok && r.url && !r.emailed) ?? [];
  const sent = results?.filter((r) => r.ok).length ?? 0;
  const withLinks = results?.some((r) => r.url) ?? false;

  return (
    <Dialog open onOpenChange={(o) => !o && busy === null && onClose()}>
      <DialogContent size="wide" aria-describedby="invite-users-about">
        <div ref={setLayer} className="contents" />
        <DialogHeader>
          <DialogTitle>{results ? "Invites sent" : "Invite users"}</DialogTitle>
          <DialogDescription id="invite-users-about">
            {results
              ? `${sent} of ${results.length} ${results.length === 1 ? "invite" : "invites"} sent. ${links.length ? "Copy each link now: it is shown only once and works for 7 days." : ""}`
              : `Invite up to ${MAX_INVITES} users at once. ${emailNote}`}
          </DialogDescription>
        </DialogHeader>

        {results ? (
          <div className="max-h-[60vh] overflow-y-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Email</TableHead>
                  <TableHead>Status</TableHead>
                  {withLinks && <TableHead className="w-0">Link</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {results.map((r) => (
                  <TableRow key={r.email}>
                    <TableCell className="break-all">{r.email}</TableCell>
                    <TableCell>
                      {r.ok ? (
                        <Badge variant="secondary">{r.emailed ? "Emailed" : "Invited"}</Badge>
                      ) : (
                        <span className="text-destructive text-[13px]">{r.error}</span>
                      )}
                    </TableCell>
                    {withLinks && (
                      <TableCell>
                        {r.url && (
                          // Blocked in Session Replay, and never in a title: the link holds its token.
                          <span className="flex items-center gap-1" data-sentry-block>
                            <code className="block max-w-56 truncate text-[12px]">{r.url}</code>
                            <CopyButton value={r.url} label={`invite link for ${r.email}`} />
                          </span>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        ) : (
          // Room for the 5px focus ring of the fields at its edges, which a scrolling box would clip.
          <div className="-m-1.5 grid max-h-[65vh] gap-5 overflow-y-auto p-1.5">
            <Field>
              <FieldLabel required htmlFor="invite-emails">
                Users
              </FieldLabel>
              <Combobox
                multiple
                items={options}
                filter={null}
                autoHighlight
                value={emails}
                // Picking a user or removing a chip; addresses that cannot be invited stay listed below.
                onValueChange={(next: string[]) => setEntries([...next, ...bad.map((b) => b.email)])}
                inputValue={query}
                onInputValueChange={setQuery}
                // Nothing typed and nobody to suggest: no empty list under the field.
                open={listOpen && (options.length > 0 || query.trim() !== "")}
                onOpenChange={setListOpen}
              >
                <ComboboxChips ref={anchor} aria-invalid={bad.length > 0 || undefined}>
                  <ComboboxValue>
                    {(values: string[]) => (
                      <>
                        {values.map((e) => (
                          <ComboboxChip key={e} aria-label={e}>
                            {e}
                          </ComboboxChip>
                        ))}
                        <ComboboxChipsInput
                          id="invite-emails"
                          aria-required
                          autoFocus
                          placeholder={values.length ? "" : "Search by name or email, or paste addresses"}
                          aria-describedby="invite-emails-help"
                          onKeyDown={(e) => {
                            // A separator, or Enter with nothing to pick, adds what was typed.
                            const sep = e.key === "," || e.key === ";";
                            if ((sep || (e.key === "Enter" && !options.length)) && query.trim()) {
                              e.preventDefault();
                              add(query);
                            }
                          }}
                          onPaste={(e) => {
                            const pasted = e.clipboardData.getData("text");
                            // A list, or one whole address, becomes chips at once.
                            if (/[\s,;]/.test(pasted.trim()) || EMAIL.test(addressOf(query + pasted))) {
                              e.preventDefault();
                              add(query + pasted);
                            }
                          }}
                          onBlur={() => {
                            if (EMAIL.test(addressOf(query))) add(query);
                          }}
                        />
                      </>
                    )}
                  </ComboboxValue>
                </ComboboxChips>
                <ComboboxContent anchor={anchor} container={layer}>
                  <ComboboxEmpty>No users found. Type a full email address.</ComboboxEmpty>
                  <ComboboxList>
                    {(email: string) => (
                      <ComboboxItem key={email} value={email}>
                        <span className="grid min-w-0">
                          <span className="truncate">{names.get(email) ?? email}</span>
                          {names.get(email) && (
                            <span className="truncate text-[12px] text-muted-foreground">{email}</span>
                          )}
                        </span>
                      </ComboboxItem>
                    )}
                  </ComboboxList>
                </ComboboxContent>
              </Combobox>
              <FieldDescription id="invite-emails-help">
                Search users you already work with, type an email address, or paste a list.
              </FieldDescription>
            </Field>
            {bad.length > 0 && (
              <Alert variant="destructive">
                <AlertDescription>
                  <ul className="m-0 grid gap-1 p-0 list-none">
                    {bad.map((b) => (
                      <li key={b.email} className="flex items-center justify-between gap-3">
                        <span>{b.error}</span>
                        <Button type="button" variant="ghost" size="sm" onClick={() => drop(b.email)}>
                          Remove
                        </Button>
                      </li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            )}
            {over && (
              <Alert variant="destructive">
                <AlertDescription>
                  One send takes up to {MAX_INVITES} addresses. Remove {emails.length - MAX_INVITES}.
                </AlertDescription>
              </Alert>
            )}
            {!over && noRoom && (
              <Alert variant="destructive">
                <AlertDescription>
                  The plan has room for {room} more {room === 1 ? "user" : "users"}, and open invites count. Remove{" "}
                  {emails.length - room!} {emails.length - room! === 1 ? "address" : "addresses"}.
                </AlertDescription>
              </Alert>
            )}

            <Field>
              <div className="flex items-center justify-between gap-3">
                <FieldLabel id="invite-access">Access</FieldLabel>
                <ToggleGroup
                  type="single"
                  size="sm"
                  value={mode}
                  aria-labelledby="invite-access"
                  onValueChange={(v) => {
                    if (!v) return;
                    // Each user starts from the shared choice, so switching never loses what was picked.
                    if (v === "each") setEach(Object.fromEntries(emails.map((e) => [e, each[e] ?? shared])));
                    setMode(v as typeof mode);
                  }}
                >
                  <ToggleGroupItem value="same">Same for everyone</ToggleGroupItem>
                  <ToggleGroupItem value="each">Per user</ToggleGroupItem>
                </ToggleGroup>
              </div>
              {!projectRoles && (
                <FieldDescription>
                  Every user can open every project in this workspace. Project roles and groups at invite{" "}
                  <GateBadge feature="groups" />
                </FieldDescription>
              )}
            </Field>

            {mode === "same" ? (
              <AccessEditor
                value={shared}
                onChange={setShared}
                roles={roles}
                projects={projects}
                groups={groups}
                projectRoles={projectRoles}
              />
            ) : emails.length === 0 ? (
              <p className="m-0 text-[13px] text-muted-foreground">Add addresses to set each user's access.</p>
            ) : (
              <ul className="m-0 grid list-none gap-0 divide-y rounded-md border p-0" aria-label="Access per user">
                {emails.map((email) => {
                  const a = accessOf(email);
                  const expanded = open === email;
                  const everywhere = everywhereRole(a.role);
                  return (
                    <li key={email} className="grid gap-3 px-3 py-2.5">
                      <div className="grid grid-cols-[minmax(0,1fr)_9rem] items-center gap-3 sm:grid-cols-[minmax(0,1fr)_9rem_12rem]">
                        <span className="truncate text-[13px]" title={email}>
                          {email}
                        </span>
                        <Dropdown
                          className="w-full"
                          value={a.role}
                          onChange={(role) => setOne(email, { ...a, role })}
                          aria-label={`Role for ${email}`}
                        >
                          {roles.map((r) => (
                            <Option key={r}>{r}</Option>
                          ))}
                        </Dropdown>
                        {projectRoles &&
                          (everywhere ? (
                            <span className="text-[13px] text-muted-foreground">Every project</span>
                          ) : (
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="justify-start"
                              aria-expanded={expanded}
                              aria-label={`Projects and groups for ${email}`}
                              onClick={() => setOpen(expanded ? null : email)}
                            >
                              {expanded ? <ChevronDown /> : <ChevronRight />}
                              {summary(a, groups)}
                            </Button>
                          ))}
                      </div>
                      {expanded && !everywhere && (
                        <AccessEditor
                          value={a}
                          onChange={(next) => setOne(email, next)}
                          roles={roles}
                          projects={projects}
                          groups={groups}
                          projectRoles={projectRoles}
                          hideRole
                        />
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}

        <DialogFooter className="gap-2 sm:justify-end">
          {results ? (
            <Button type="button" onClick={onClose}>
              Done
            </Button>
          ) : (
            <>
              <Button type="button" variant="ghost" onClick={onClose} disabled={busy !== null}>
                Cancel
              </Button>
              <Button
                type="button"
                onClick={submit}
                disabled={busy !== null || emails.length === 0 || bad.length > 0 || over || noRoom}
              >
                {busy !== null
                  ? `Sending ${busy} of ${emails.length}`
                  : emails.length > 1
                    ? `Send ${emails.length} invites`
                    : "Send invite"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** Owners and admins are admins of every project already: project roles and groups would change nothing for them. */
const everywhereRole = (role: string) => role === "Owner" || role === "Admin";

/** "2 projects, 1 group", or "No projects". */
function summary(a: InviteAccess, groups: { id: string; name: string }[]) {
  const parts: string[] = [];
  if (a.projects.length) parts.push(`${a.projects.length} ${a.projects.length === 1 ? "project" : "projects"}`);
  const g = a.groups.filter((id) => groups.some((x) => x.id === id)).length;
  if (g) parts.push(`${g} ${g === 1 ? "group" : "groups"}`);
  return parts.length ? parts.join(", ") : "No projects";
}

/** A workspace role, then (with project roles) a role per project and the groups to join. */
function AccessEditor({
  value,
  onChange,
  roles,
  projects,
  groups,
  projectRoles,
  hideRole,
}: {
  value: InviteAccess;
  onChange: (a: InviteAccess) => void;
  roles: string[];
  projects: string[];
  groups: { id: string; name: string }[];
  projectRoles: boolean;
  hideRole?: boolean;
}) {
  const free = projects.filter((p) => !value.projects.some((x) => x.project === p));
  const everywhere = everywhereRole(value.role);
  return (
    <div className="grid gap-5">
      {!hideRole && (
        <Field>
          <FieldLabel>Workspace role</FieldLabel>
          <Dropdown value={value.role} onChange={(role) => onChange({ ...value, role })} aria-label="Workspace role">
            {roles.map((r) => (
              <Option key={r}>{r}</Option>
            ))}
          </Dropdown>
        </Field>
      )}
      {projectRoles && everywhere && (
        <p className="m-0 text-[13px] text-muted-foreground">
          {value.role}s can open every project with the Admin role, so no project roles or groups are needed.
        </p>
      )}
      {projectRoles && !everywhere && (
        <>
          <Field>
            <FieldLabel>Projects</FieldLabel>
            {value.projects.length === 0 && (
              <FieldDescription>
                None yet. A member opens only the projects given here or to their groups.
              </FieldDescription>
            )}
            <div className="grid gap-2">
              {value.projects.map((p, i) => (
                <div key={p.project} className="grid grid-cols-[minmax(0,1fr)_10rem_auto] items-center gap-2">
                  <Dropdown
                    className="w-full"
                    value={p.project}
                    aria-label="Project"
                    onChange={(project) =>
                      onChange({
                        ...value,
                        projects: value.projects.map((x, j) => (j === i ? { ...x, project } : x)),
                      })
                    }
                  >
                    {[p.project, ...free].map((name) => (
                      <Option key={name}>{name}</Option>
                    ))}
                  </Dropdown>
                  <Dropdown
                    className="w-full"
                    value={p.role}
                    aria-label={`Role on ${p.project}`}
                    onChange={(role) =>
                      onChange({
                        ...value,
                        projects: value.projects.map((x, j) => (j === i ? { ...x, role: role as ProjectRole } : x)),
                      })
                    }
                  >
                    {PROJECT_ROLES.map((r) => (
                      <Option key={r}>{r}</Option>
                    ))}
                  </Dropdown>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Remove ${p.project}`}
                    onClick={() => onChange({ ...value, projects: value.projects.filter((_, j) => j !== i) })}
                  >
                    <X />
                  </Button>
                </div>
              ))}
            </div>
            {free.length > 0 && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="w-fit"
                onClick={() =>
                  onChange({ ...value, projects: [...value.projects, { project: free[0]!, role: "Developer" }] })
                }
              >
                <Plus />
                Add project
              </Button>
            )}
          </Field>
          {groups.length > 0 && (
            <Field>
              <FieldLabel>Groups</FieldLabel>
              <div className="flex flex-wrap gap-x-5 gap-y-2">
                {groups.map((g) => (
                  <Label key={g.id} className="flex items-center gap-2 text-[13px] font-normal">
                    <Checkbox
                      checked={value.groups.includes(g.id)}
                      onCheckedChange={(on) =>
                        onChange({
                          ...value,
                          groups: on ? [...value.groups, g.id] : value.groups.filter((x) => x !== g.id),
                        })
                      }
                    />
                    {g.name}
                  </Label>
                ))}
              </div>
              <FieldDescription>They also open the projects their groups were given.</FieldDescription>
            </Field>
          )}
        </>
      )}
    </div>
  );
}
