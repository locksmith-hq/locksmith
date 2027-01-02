// Which page an address opens.
import { whenShown } from "./lazy";
import type { ConsoleShell } from "./useConsoleShell";
import { selfHosted } from "./runtimeSettings";
import { Locked, lacks, offersUpgrade } from "./plans";
import { paid } from "./paid";
import { pageFor } from "./pages";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { Project } from "./Project";
import { AllSecrets } from "./AllSecrets";
import { Agents } from "./Agents";
import { Activity, ActivityLog, WorkspaceActivity } from "./Activity";
import { decodePart } from "./page-key";
import { Sessions } from "./Sessions";
import { NotFound, ProjectTab, Soon } from "./ProjectTab";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import { ProjectSettings } from "./ProjectSettings";
import { Projects } from "./Projects";
import * as seed from "./data";
import { Integrations } from "./SampleIntegrations";
import { Sharing } from "./Sharing";
import { Head, NOW, ScopeNote, warn } from "./kit";
import { UserPage, userRouteEmail } from "./UserPage";
import { Members } from "./Members";
import { Account } from "./Account";
import { SignInTo, Welcome, WorkspaceLimit } from "./WorkspaceMenu";
import { write } from "./live";
import type { Db } from "./state";
import { useScope } from "./scope";
import { McpAttention } from "./mcp-attention";
import { Dashboard } from "./Dashboard";
import { can } from "./permissions";

const GroupPage = whenShown(() => import("./GroupPage").then((m) => m.GroupPage));
const ProjectOverview = whenShown(() => import("./ProjectOverview").then((m) => m.ProjectOverview));
const ServiceAccounts = whenShown(() => import("./ServiceAccounts").then((m) => m.ServiceAccounts));
const Environments = whenShown(() => import("./Environments").then((m) => m.Environments));
const Settings = whenShown(() => import("./Settings").then((m) => m.Settings));
const WorkspaceApiKeys = whenShown(() => import("./ApiKeys").then((m) => m.WorkspaceApiKeys));
const ExportRequest = whenShown(() => import("./ExportRequest").then((m) => m.ExportRequest));
const WorkspaceLink = whenShown(() => import("./WorkspaceLink").then((m) => m.WorkspaceLink));
const Diagnostics = whenShown(() => import("./Diagnostics").then((m) => m.Diagnostics));
const AgentPlatforms = whenShown(() => import("./AgentPlatforms").then((m) => m.AgentPlatforms));
const GatewaySettings = whenShown(() => import("./GatewaySettings").then((m) => m.GatewaySettings));
const Upgrade = whenShown(() => import("./Upgrade").then((m) => m.Upgrade));
const SessionPage = whenShown(() => import("./SessionPage").then((m) => m.SessionPage));
const Approvals = whenShown(() => import("./Approvals").then((m) => m.Approvals));
const AccessRequests = whenShown(() => import("./AccessRequests").then((m) => m.AccessRequests));
const LiveIntegrations = whenShown(() => import("./pages/integrations").then((m) => m.LiveIntegrations));
const Grants = whenShown(() => import("./Grants").then((m) => m.Grants));

/** The page that the address names, or why it can't be shown. */
export function OpenPage({ shell }: { shell: ConsoleShell }) {
  const {
    gate,
    nav,
    here,
    planOf,
    at,
    route,
    tabs,
    page,
    db,
    acl,
    proj,
    tab,
    say,
    where,
    visible,
    HubPage,
    agents,
    block,
    unblock,
    Billing,
    seesBilling,
    setPlanOf,
    ws,
    pageOf,
    live,
    SettingPage,
    holds,
    changeHolds,
    settingsFocus,
    setSettingsFocus,
    viewer,
    setMemberCount,
    holdMemberSessions,
    appearance,
    setAppearance,
    product,
    setAt,
    wsLimit,
  } = shell;
  return gate &&
    // A product this build does not have yet says so (Soon): no plan would bring its pages. A
    // self-hosted install gets them with a licence.
    (selfHosted() || !nav.planned.some((p) => p.id === here?.product?.id)) &&
    ((lacks(planOf[at]!, gate) && !paid.ownLock?.includes(gate)) ||
      !pageFor(`${route[0] === "app" ? route[1] : route[0]}/${route[2]}`)) ? (
    <section>
      {/* A page with no tabs draws its own title, so its locked notice needs one here. */}
      {here && tabs.length === 0 && (
        <PageHeader title={here.page.id === "overview" && here.product ? here.product.name : here.page.label} />
      )}
      <Locked feature={gate} />
    </section>
  ) : page === "secrets" ? (
    route[1] ? (
      <Project
        db={db}
        acl={acl}
        id={route[1]}
        tab={proj ? tab : undefined}
        env={route[3]}
        adding={route[4] === "add" ? route[5] : undefined}
      />
    ) : (
      <AllSecrets db={db} acl={acl} />
    )
  ) : page === "access" ? (
    tab === "agents" ? (
      <Agents key={route[2] ?? ""} db={db} />
    ) : tab === "platforms" ? (
      <AgentPlatforms say={say} />
    ) : tab === "approvals" ? (
      <Approvals key={route[2] ?? ""} say={say} focus={route[2]} />
    ) : tab === "activity" ? (
      <Activity session={route[2] === "session" ? route[3] : undefined} blocked={route[2] === "blocked"} />
    ) : tab === "sessions" ? (
      route[2] ? (
        <SessionPage key={route[2]} id={decodePart(route[2])} db={db} />
      ) : (
        <Sessions db={db} />
      )
    ) : tab === "grants" ? (
      <Grants key={route[2] ?? ""} db={db} />
    ) : tab === "settings" ? (
      <GatewaySettings
        db={db}
        owner={acl.can("policies.manage")}
        admin={acl.can("agents.manage")}
        canPause={acl.can("holds.manage")}
      />
    ) : (
      // A page's own address follows its tab: MCP servers opens a server and one of its tabs there.
      <Soon id="access" tab={tab} sub={route.slice(2).join("/") || undefined} say={say} />
    )
  ) : page === "approvals" ? (
    <AccessRequests
      key={where}
      say={say}
      focus={route[1] === "ask" ? undefined : route[1]}
      ask={route[1] !== "ask" ? undefined : route[2] === "server" ? { server: route[3] } : { secret: route[2] }}
      projects={visible}
      secrets={db.secrets.filter((s) => acl.roleIn(s.project))}
    />
  ) : HubPage ? (
    <HubPage sub={route[1]} say={say} agents={{ list: agents, block, unblock }} />
  ) : // Who can see the bill upgrades on the billing module's own plans page, with its prices.
  page === "upgrade" && offersUpgrade() && !(Billing && seesBilling) ? (
    <Upgrade
      plan={planOf[at]!}
      setPlan={(p) => {
        setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
        say(`${ws.name} is now on ${p}`);
      }}
      say={say}
    />
  ) : (page === "billing" || (page === "upgrade" && offersUpgrade())) && Billing ? (
    <Billing
      ws={at}
      name={ws.name}
      plan={planOf[at]!}
      setPlan={(p) => {
        setPlanOf((x) => x.map((v, i) => (i === at ? p : v)));
        say(`${ws.name} is now on ${p}`);
      }}
    />
  ) : page === "projects" && route[1] && route[1] !== "new" ? (
    !pageOf ? (
      <EmptyState
        kind="no-access"
        title={`There is no project named ${route[1]}, or you do not manage it`}
        action={
          <Button asChild variant="outline">
            <a href="#/projects">Back to projects</a>
          </Button>
        }
      />
    ) : route[2] === "settings" ? (
      <ProjectSettings p={pageOf} db={db} />
    ) : route[2] === "integrations" ? (
      <ProjectTab key={pageOf.id} db={db} project={pageOf.id} tab="syncs" />
    ) : route[2] ? (
      <NotFound />
    ) : (
      <ProjectOverview
        key={pageOf.id}
        p={pageOf}
        secrets={db.secrets}
        sessions={live.filter((s) => s.project === pageOf.id).length}
      />
    )
  ) : page === "projects" ? (
    <Projects db={db} acl={acl} all startNaming={route[1] === "new"} />
  ) : page === "environments" ? (
    <Environments env={route[1]} tab={route[2]} secrets={db.secrets} setSecrets={db.setSecrets} />
  ) : page === "service-accounts" && acl.can("service_accounts.manage") ? (
    <ServiceAccounts id={route[1]} secrets={db.secrets} say={say} />
  ) : SettingPage ? (
    <SettingPage tab={route[2]} />
  ) : page === "settings" ? (
    <Settings
      key={ws.name}
      // The tab the nav opened, so the content matches the highlighted tab.
      tab={here?.page.id === "settings" ? here.section.id : "general"}
      ws={ws}
      say={say}
      canEdit={acl.can("workspace.settings")}
      canManage={acl.can("sign_in.rules")}
      canLoosen={acl.can("sign_in.loosen")}
      canHold={acl.can("holds.manage")}
      canDelete={acl.can("workspace.delete")}
      holds={holds}
      setHolds={changeHolds}
      focus={settingsFocus}
      onFocused={() => setSettingsFocus(undefined)}
    />
  ) : page === "integrations" ? (
    seed.live.on ? (
      <LiveIntegrations />
    ) : (
      <Integrations say={say} />
    )
  ) : page === "sharing" ? (
    <Sharing secrets={db.secrets.filter((s) => acl.roleIn(s.project) === "Admin")} />
  ) : page === "sm" && route[1] === "activity" ? (
    <section>
      <Head title="Activity" />
      <ActivityLog area="secrets" scope={visible.map((p) => p.id)} />
    </section>
  ) : page === "sm" ? (
    <Soon id="secrets" tab={route[1]} space="secrets-lobby" sub={route[2]} say={say} />
  ) : page === "activity" && acl.can("audit.view") ? (
    <WorkspaceActivity />
  ) : page === "api-keys" && acl.can("api_keys.manage") ? (
    <WorkspaceApiKeys say={say} />
  ) : page === "diagnostics" && acl.can("diagnostics.export") && selfHosted() ? (
    <Diagnostics say={say} />
  ) : page === "export" && route[1] && route[2] ? (
    <ExportRequest org={route[1]} id={route[2]} workspace={ws.name} />
  ) : page === "workspace" && route[1] && route[2] ? (
    <WorkspaceLink org={route[1]} page={route.slice(2)} />
  ) : page === "members" && route[1] === "user" ? (
    <UserPage
      key={route[2] ?? ""}
      email={userRouteEmail(route[2] ?? "")}
      pm={acl.pm}
      agents={db.agents}
      sessions={db.sessions}
      canManage={acl.can("sign_in.recover")}
      viewerEmail={viewer.email}
    />
  ) : page === "members" && route[1] === "groups" && route[2] ? (
    <GroupPage key={route[2]} id={decodePart(route[2])} />
  ) : page === "members" ? (
    <Members acl={acl} tab={route[1]} onCount={setMemberCount} onAgentsHeld={holdMemberSessions} />
  ) : page === "account" ? (
    <Account appearance={appearance} setAppearance={setAppearance} say={say} />
  ) : page === "app" ? (
    <Soon id={route[1]} tab={product ? tab : undefined} sub={route[3]} say={say} />
  ) : page === "switch" ? (
    <SignInTo
      at={Number(route[1])}
      from={ws.name}
      signIn={(i) => {
        setAt(i);
        location.hash = "#/home";
      }}
    />
  ) : page === "welcome" ? (
    wsLimit !== null ? (
      <section>
        <Head title="Create a workspace" />
        <WorkspaceLimit cap={wsLimit} />
      </section>
    ) : (
      <Welcome
        create={(w) =>
          write(
            (r) => r.createOrg(w.name),
            () => {
              seed.workspaces.push(w);
              if (seed.account.workspaces) seed.account.workspaces.created += 1;
              setPlanOf((x) => [...x, "Free"]);
              setAt(seed.workspaces.length - 1);
            },
            warn,
          )
        }
      />
    )
  ) : route[0] && !["home", "activity", "upgrade"].includes(route[0]) ? (
    // Activity (admins only) and Upgrade (only where upgrades are offered) exist; a viewer who cannot
    // open them lands on Home, as before, rather than being told the page does not exist.
    <NotFound />
  ) : (
    <Hub db={db} name={ws.name} />
  );
}

function Hub({ db, name }: { db: Db; name: string }) {
  const { project } = useScope();
  const mine = <T extends { project: string }>(xs: T[]) => (project ? xs.filter((x) => x.project === project) : xs);
  return (
    <section className="hub">
      <Head title={`${name} home`} />
      <ScopeNote what="sessions and secrets" />
      <McpAttention />
      <Dashboard
        sessions={mine(db.sessions)}
        secrets={mine(db.secrets)}
        agents={db.agents}
        // Whoever reads this page is active now, whatever the API last recorded.
        members={seed.members.map((m) => (m.email === seed.viewer()?.email ? { ...m, seen: NOW } : m))}
        paused={db.paused}
        now={NOW}
        // A member sees their own sessions only, so the counts of blocked calls are about their agents too.
        ownAgents={
          can("agents.view")
            ? undefined
            : db.agents.filter((a) => a.profile?.person?.email === seed.viewer()?.email).map((a) => a.name)
        }
      />
    </section>
  );
}
