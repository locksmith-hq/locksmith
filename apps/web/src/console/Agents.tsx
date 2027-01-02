// The agents of the workspace.
import { whenShown } from "./lazy";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import * as seed from "./data";
import type { Agent } from "./data";
import { Head, Icon, When, agentLogoOf, ago, warn } from "./kit";
import type { Db } from "./state";
import { useState } from "react";
import { agentIdOf, send, write } from "./live";
import {
  AgentGrants,
  AgentKey,
  AgentLimits,
  AgentMcpAccessSection,
  AgentProfileFacts,
  AgentSessions,
  FACTS,
} from "./AgentDetail";
import { AGENT_TYPE, AgentName, agentTitle } from "./agentName";
import { can } from "./permissions";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { AgentBlockButton, BlockedNotice, blockOf, blockedUntil } from "./AgentBlock";
import { personOf } from "./Sessions";
import { Button } from "@locksmith-hq/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Search } from "lucide-react";
import { Card } from "@locksmith-hq/ui/card";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Badge } from "@locksmith-hq/ui/badge";
import { plural } from "./time";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

const NewAgent = whenShown(() => import("./NewAgent").then((m) => m.NewAgent));

/** "via locksmith plugin" for an agent whose client named itself with a note, else null. */
const viaOf = (name: string) => {
  const v = agentLabel(name).via;
  return v ? `via ${v}` : null;
};

/** An agent's second line: its client and version, and the plugin it came through (the user's email is in its name). */
/** A user's agent signs in from its MCP client; any other is a service with an access key or a workload identity. */
const isUserAgent = (a: Agent) => a.profile?.type === "person" || (!a.profile && a.icon === "s_claude");

/** An agent's logo for the title of a window about it. */
const agentIcon = (a: Agent) => (
  <AgentLogo logo={agentLogoOf(a)} name={a.name} type={a.profile?.type ?? "agent_identity"} />
);

const lineOf = (a: Agent) =>
  [a.machine, viaOf(a.name), a.profile ? null : a.description].filter(Boolean).join(" · ") || a.description;

export function Agents({ db }: { db: Db }) {
  // `#/access/agents/<name>` (from the Grants page) opens that agent's side panel.
  const [open, setOpen] = useState<string | null>(() => {
    try {
      return decodeURIComponent(location.hash.split("/")[3] ?? "") || null;
    } catch {
      return null;
    }
  });
  const [adding, setAdding] = useState(false);
  const [once, setOnce] = useState<string | null>(null);
  // The real access key (enrollment secret), held only while its panel is open. On sample data there is none.
  const [enroll, setEnroll] = useState<string | null>(null);
  // The agent whose authentication revoke (a user's agent) or key reset (a service) waits for its confirmation.
  const [signingOut, setSigningOut] = useState<string | null>(null);
  // The agent whose removal waits for its confirmation: removing one cannot be undone.
  const [removing, setRemoving] = useState<string | null>(null);
  const remove = () => {
    const it = db.agents.find((x) => x.name === removing);
    if (!it) return;
    write(
      (r) => r.deleteAgent(it.name),
      () => {
        setOpen(null);
        db.setAgents((as) => as.filter((x) => x !== it));
        db.say(`Removed ${it.name}`);
      },
      warn,
    );
  };
  const leaving = db.agents.find((x) => x.name === signingOut);
  // Both replace the agent's enrollment secret, which is also a user's agent's refresh token: a user's agent then has
  // to sign in again, so its live sessions end too and no new key is shown; a service gets its new key once.
  const signOut = async () => {
    // A service's new key is shown once and its old one stops working, so the code that shows it has to be here first.
    try {
      if (leaving && !isUserAgent(leaving)) await AgentKey.fetch();
    } catch {
      const m =
        "The console could not load the page that shows the new key, so nothing was changed. Reload and try again.";
      warn(m);
      throw new Error(m);
    }
    await new Promise<void>((done, fail) =>
      write(
        (r) => r.rotateEnrollment(signingOut ?? ""),
        (secret) => {
          const name = signingOut ?? "";
          const it = db.agents.find((x) => x.name === name);
          setOpen(null);
          if (it && isUserAgent(it)) {
            const ids = db.sessions.filter((s) => s.agent === name && seed.isOpen(s)).map((s) => s.id);
            if (ids.length) db.revoke(ids);
            db.say(
              `Revoked the authentication of ${agentTitle(name, it)}. Its user signs in again from the client to use it.`,
            );
          } else {
            setEnroll(secret ?? null);
            setOnce(name);
          }
          done();
        },
        (m) => {
          warn(m);
          fail(new Error(m));
        },
      ),
    );
  };
  const grantsOf = (name: string) => db.secrets.filter((s) => s.grants.some((g) => g.agent === name));
  // Only owners and admins enroll an agent, give it a new key or remove it; the API refuses anyone else at the end.
  const enrolls = can("agents.manage");
  // The one a member connected from their own client is theirs to block, sign out and remove.
  const own = (a: Agent) => a.profile?.person !== undefined && a.profile.person?.email === seed.viewer()?.email;
  const signedIn = (a: Agent) => a.lastSeen !== null || db.sessions.some((s) => s.agent === a.name);
  // A service that never signed in has no key in use yet: the button makes its first one.
  const firstKey = (a: Agent | undefined) => a !== undefined && !isUserAgent(a) && !signedIn(a);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});
  const isLiveAgent = (name: string) => db.sessions.some((s) => s.agent === name && s.state === "active");
  const statusOf = (a: Agent) => (blockOf(a) ? "Blocked" : isLiveAgent(a.name) ? "Live" : "Idle");
  const options = (f: (a: Agent) => string) => [...new Set(db.agents.map(f))].sort();
  const shown = db.agents.filter((a) => {
    const pick = (k: string, v: string) => !filters[k]?.length || filters[k]!.includes(v);
    if (!pick("person", personOf(a))) return false;
    if (!pick("type", a.profile?.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity)) return false;
    if (!pick("client", a.profile?.product || "Unknown")) return false;
    if (!pick("status", statusOf(a))) return false;
    if (!q) return true;
    return [a.name, a.description, a.machine, a.profile?.person?.email ?? "", a.profile?.product ?? ""]
      .join(" ")
      .toLowerCase()
      .includes(q.toLowerCase());
  });
  // The agent whose side panel is open.
  const chosen = db.agents.find((x) => x.name === open);
  const a = chosen;
  // A user's own tool connects by signing in; New agent is for code that runs without a user.
  const connectTool = (
    <Button asChild variant="outline">
      <a href="#/mcp">Connect an AI tool</a>
    </Button>
  );
  return (
    <section>
      {/* With no agent the empty state carries the one next step, and there is nothing to filter. */}
      <Head
        title="Agents"
        tools={
          db.agents.length === 0 ? null : (
            <FilterBar
              defaultValue={filters}
              onChange={setFilters}
              filters={[
                { key: "person", label: "User", options: options(personOf) },
                {
                  key: "type",
                  label: "Agent",
                  options: [AGENT_TYPE.person, AGENT_TYPE.agent_identity],
                },
                {
                  key: "client",
                  label: "Client",
                  options: options((a) => a.profile?.product || "Unknown"),
                },
                {
                  key: "status",
                  label: "Status",
                  options: ["Live", "Blocked", "Idle"],
                },
              ]}
            >
              <InputGroup className="h-8 w-64">
                <InputGroupAddon>
                  <Search />
                </InputGroupAddon>
                <InputGroupInput
                  aria-label="Search agents"
                  placeholder="Agent, user or client"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </InputGroup>
            </FilterBar>
          )
        }
      >
        {db.agents.length ? (
          <>
            {connectTool}
            {enrolls && (
              <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
                <Icon name="plus" />
                New agent
              </Button>
            )}
          </>
        ) : null}
      </Head>
      {/* A form in steps, so it opens in a centred modal rather than pushing the list down. */}
      {adding && <NewAgent db={db} onClose={() => setAdding(false)} />}
      {once && (
        <Card variant="panel" className="panel once block" role="status">
          <h2>Connect {once} now</h2>
          <AgentKey name={once} secret={enroll} />
          <Button
            variant="outline"
            size="sm"
            type="button"
            style={{ marginTop: 12 }}
            onClick={() => {
              setOnce(null);
              setEnroll(null);
            }}
          >
            I have copied it
          </Button>
        </Card>
      )}
      {db.agents.length === 0 ? (
        adding || once ? null : (
          <EmptyState
            title="No agents yet"
            action={
              <>
                {connectTool}
                {enrolls && (
                  <Button type="button" onClick={() => setAdding(true)}>
                    <Icon name="plus" />
                    New agent
                  </Button>
                )}
              </>
            }
          >
            {enrolls
              ? "Connect the AI tool you work in, or create an agent for code that runs without a user."
              : "Connect the AI tool you work in. For code that runs without a user, ask an owner or admin to create an agent."}
          </EmptyState>
        )
      ) : shown.length === 0 ? (
        <EmptyState kind="no-results" size="compact" title="No agent matches">
          Clear the filters or the search to see every agent.
        </EmptyState>
      ) : (
        <ul className="m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {shown.map((a) => {
            const gs = grantsOf(a.name);
            const b = blockOf(a);
            return (
              <li key={a.name} className="[&+&]:border-t [&+&]:border-border">
                <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3.5 py-2.5 pr-4 pl-2 min-[761px]:grid-cols-[minmax(0,1fr)_auto_140px_76px]">
                  <Button
                    variant="ghost"
                    type="button"
                    className="flex h-auto min-w-0 items-center justify-start gap-3 rounded-[10px] px-2 py-1 text-left text-[length:inherit] leading-[inherit] font-[inherit] font-normal hover:bg-accent"
                    aria-haspopup="dialog"
                    onClick={() => setOpen(a.name)}
                  >
                    <AgentLogo logo={agentLogoOf(a)} name={a.name} type={a.profile?.type ?? "agent_identity"} />
                    <span className="grid min-w-0 gap-0.5">
                      <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <AgentName
                          name={a.name}
                          agent={a}
                          className="text-[14px] leading-5 font-semibold text-foreground"
                        />
                        {isLiveAgent(a.name) && <LiveDot label="Has a live session" className="shrink-0" />}
                        {a.profile && (
                          <Badge variant="secondary" className="shrink-0">
                            {a.profile.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity}
                          </Badge>
                        )}
                        {b && (
                          <Badge variant="destructive" className="shrink-0" title={`Blocked ${blockedUntil(b)}`}>
                            Blocked
                          </Badge>
                        )}
                      </span>
                      <span className="block truncate text-[13px] leading-[18px] text-muted-foreground">
                        {lineOf(a)}
                      </span>
                    </span>
                  </Button>
                  {/* On a phone the count and the last sighting stack at the row's end; wider, each has its column. */}
                  <span className="grid justify-items-end gap-0.5 text-muted-foreground small min-[761px]:contents">
                    <span>{plural(gs.length, "secret")}</span>
                    <span className="text-right nowrap">
                      {a.lastSeen !== null
                        ? `Last seen ${ago(a.lastSeen)}`
                        : signedIn(a) || !(can("agents.view") || own(a)) // another agent's sign-ins are not theirs to see
                          ? "No calls yet"
                          : "Not signed in yet"}
                    </span>
                  </span>
                  <span className="hidden min-[761px]:block" />
                </div>
              </li>
            );
          })}
        </ul>
      )}
      <Sheet open={chosen !== undefined} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent
          className="gap-0 outline-none data-[side=right]:w-full data-[side=right]:sm:max-w-[560px]"
          // The panel is for reading: focus goes to the panel itself, not into its first search field.
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            (e.currentTarget as HTMLElement | null)?.focus();
          }}
        >
          {chosen && a !== undefined && (
            <>
              <SheetHeader icon={agentIcon(a)} iconTone="plain" className="border-b border-border">
                <SheetTitle className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <AgentName name={a.name} agent={a} />
                  {isLiveAgent(a.name) && <LiveDot label="Has a live session" className="shrink-0" />}
                  {a.profile && (
                    <Badge variant="secondary">
                      {a.profile.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity}
                    </Badge>
                  )}
                  {blockOf(a) && <Badge variant="destructive">Blocked</Badge>}
                </SheetTitle>
                <SheetDescription className="truncate">{lineOf(a)}</SheetDescription>
              </SheetHeader>
              <SheetBody className="px-0 pb-0">
                {(() => {
                  const b = blockOf(a);
                  return b ? (
                    <div className="px-4 pt-4">
                      <BlockedNotice block={b} onUnblock={() => db.unblock(a.name)} />
                    </div>
                  ) : null;
                })()}
                <dl className={`${FACTS} p-4`}>
                  {/* What its code signs in with, beside its access key. A user's agent signs in from its client. */}
                  {!isUserAgent(a) && agentIdOf(a.name) && (
                    <>
                      <dt>Agent ID</dt>
                      <dd className="mono">{agentIdOf(a.name)}</dd>
                    </>
                  )}
                  {a.profile ? (
                    <AgentProfileFacts p={a.profile} part="about" />
                  ) : (
                    <>
                      <dt>Enrolled</dt>
                      <dd>
                        <When at={a.enrolled} />
                        {a.machine ? ` on ${a.machine}` : ""}
                      </dd>
                    </>
                  )}
                </dl>
                <AgentGrants db={db} agent={a.name} />
                <AgentLimits
                  agent={agentTitle(a.name, a)}
                  logo={agentIcon(a)}
                  limits={a.limits}
                  onSave={async (limits) => {
                    const now = await send((r) => r.setAgentLimits(a.name, limits));
                    const next = now === undefined ? limits : now;
                    db.setAgents((as) => as.map((x) => (x.name === a.name ? { ...x, limits: next } : x)));
                    db.say(
                      next
                        ? `Limits saved for ${agentTitle(a.name, a)}`
                        : `Limits removed from ${agentTitle(a.name, a)}`,
                    );
                  }}
                />
                <AgentSessions db={db} agent={a.name} />
                <AgentMcpAccessSection agent={a.name} />
                {a.profile && (
                  <section aria-labelledby="agent-seen" className="grid gap-3 border-t border-border p-4 text-[13px]">
                    <h3 id="agent-seen" className="m-0 text-[14px] font-semibold">
                      Connection
                    </h3>
                    <dl className={FACTS}>
                      <AgentProfileFacts p={a.profile} part="activity" />
                    </dl>
                  </section>
                )}
              </SheetBody>
              <SheetFooter className="mt-auto flex-row flex-wrap items-center gap-2 border-t border-border">
                {(can("agents.stop") || own(a)) && (
                  <AgentBlockButton
                    name={agentTitle(a.name, a)}
                    block={blockOf(a)}
                    icon={agentIcon(a)}
                    onBlock={(d) => db.block(a.name, d)}
                  />
                )}
                {(enrolls || own(a)) && (
                  <>
                    <Button variant="outline" size="sm" type="button" onClick={() => setSigningOut(a.name)}>
                      <Icon name="rotate" />
                      {isUserAgent(a)
                        ? "Revoke authentication"
                        : firstKey(a)
                          ? "Create access key"
                          : "Reset access key"}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="ml-auto text-(--destructive-text)"
                      type="button"
                      onClick={() => setRemoving(a.name)}
                    >
                      Remove agent
                    </Button>
                  </>
                )}
              </SheetFooter>
            </>
          )}
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        danger
        open={signingOut !== null}
        onClose={() => setSigningOut(null)}
        onConfirm={signOut}
        title={
          leaving && isUserAgent(leaving)
            ? `Revoke the authentication of ${agentTitle(leaving.name, leaving)}?`
            : firstKey(leaving)
              ? `Create an access key for ${agentTitle(leaving?.name ?? "", leaving)}?`
              : `Reset the access key of ${leaving ? agentTitle(leaving.name, leaving) : ""}?`
        }
        confirmLabel={
          leaving && isUserAgent(leaving)
            ? "Revoke authentication"
            : firstKey(leaving)
              ? "Create access key"
              : "Reset access key"
        }
      >
        {leaving && isUserAgent(leaving)
          ? "Within 10 seconds its live sessions end and its sign-in stops working. To use Locksmith again, its user signs in from the client once more. Its grants are kept."
          : firstKey(leaving)
            ? "The key is shown once, to set up on the agent's machine. A key made for it before stops working."
            : "The old key stops working right away. A new key is shown once, to set up on the agent's machine. Its grants are kept."}
      </ConfirmDialog>
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={remove}
        title={`Remove ${removing ?? ""}?`}
        confirmLabel="Remove agent"
      >
        This deletes the agent and revokes all its grants. What it did stays in Activity.
      </ConfirmDialog>
    </section>
  );
}
