// Reading the workspace when the console opens.
import type { Client } from "@locksmith/control-plane-client";
import { browserTimeZone, cap, chosen, setCurrentOrg, setOrgs, type OrgChoice } from "./orgs";
import { connectSetup, type SetupProgress } from "../setup-sync";
import type { SignInRulesView } from "./types";
import { setLivePlan } from "../plans";
import { setLiveFlags } from "../flags";
import * as seed from "../data";
import {
  toAgent,
  toAgentScope,
  toAnnouncements,
  toNotice,
  toPersonGrant,
  toProject,
  toSecret,
  toSession,
} from "./views";
import { toEvent } from "./events";
import { bindingRows, ids, put, secs, setApi, setIdentities, setOlder } from "./ids";
import { accessLine, learnGrant, learnManaged, ownRole, setNewestSeq, setOwnAccess } from "./learn";
import { setPermissions } from "../permissions";
import { toShare } from "./shares";
import { requestsFrom } from "../pages/gateway-live";
import { followNotices } from "./notices";
import { startLive, stopLive } from "../live-updates";
import { paid } from "../paid";

function groupBy<T>(rows: T[], key: (row: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const row of rows) {
    const list = out.get(key(row));
    if (list) list.push(row);
    else out.set(key(row), [row]);
  }
  return out;
}

/** `orgId` is "current" for a signed-in person: the control plane takes the organization from the token. */
export async function load(
  client: Client,
  orgId: string,
  viewer?: { name: string; email: string },
  own?: { orgs: OrgChoice[]; chosen: OrgChoice },
): Promise<void> {
  const api = client;
  // Not needed to open the console: an API that lacks it, or cannot answer, gives `otherwise`, and the page opens.
  const extra = <T, F>(from: () => Promise<T>, otherwise: F): Promise<T | F> =>
    Promise.resolve()
      .then(from)
      .catch(() => otherwise);
  // What the viewer may do here. An API that cannot answer leaves it to their built-in role.
  const role = own?.chosen.role ?? "owner";
  const mayDo = extra(() => api.myPermissions(), null).then((p) => p && new Set(p.permissions));
  // Everything is asked for together and none waits for another; the client sends only a few at once. The one that
  // waits is the invites, for the viewer's permissions.
  const [
    [org, projects, agents, audit, tools, clients, members, workloads, defaultEnvs, sessions, paused, icon, reach],
    // One list each for the whole workspace, never a read per project, agent or environment.
    [allEnvs, grants, allSecrets],
    [permissions, allInvites, me],
    [profiles, gatewayBindings, plan, flags, policyList, setup, notices, announcements, hubConnections],
    [accessGrants, scopeGrants, rules, holds, shares],
  ] = await Promise.all([
    Promise.all([
      api.getOrg(orgId),
      api.listProjects(),
      api.listAgents(),
      api.listAuditEvents({ limit: 100 }),
      api.listMcpTools(),
      api.listMcpClients(),
      api.listMembers(),
      api.listWorkloadIdentities(),
      api.listDefaultEnvironments(),
      api.listAgentSessions(),
      api.getAgentPause(),
      api.getOrgIcon(),
      api.projectRoles(),
    ]),
    Promise.all([api.listAllEnvironments(), api.listAllGrants(), api.listAllSecrets()]),
    Promise.all([
      mayDo,
      // Invites need a signed-in owner or admin: the API refuses the list to a member, and with the dev org header.
      // Asking anyway would stop a member's console from opening at all.
      mayDo.then((may) =>
        viewer && (may?.has("members.view") ?? (role === "owner" || role === "admin")) ? api.listInvites() : [],
      ),
      // The viewer's own profile: how they signed in, and the name and picture they chose. An API without it shows the
      // token's name, and no provider.
      viewer ? extra(() => api.getMe(), null) : null,
    ]),
    Promise.all([
      // Without them agents show without the details.
      extra(() => api.listAgentProfiles(), { items: [], network: false }),
      extra(() => api.listGatewayBindings(), []),
      // Without the plan: Free with no limits, and the API still enforces whatever the plan says.
      extra(() => api.entitlements(), null),
      // Without the release toggles: every flag on its code default.
      extra(() => api.flags(), null),
      // Without the policies: the defaults, which the API enforces.
      extra(() => api.listPolicies(), null),
      // Without the setup progress: this browser's copy.
      extra(() => api.send<SetupProgress>("GET", "/v1/me/setup"), null),
      // Without the inbox: an empty bell, and the next poll tries again.
      extra(() => api.listNotifications(), null),
      extra(() => api.listAnnouncements(), null),
      // Apps authorized on the hub MCP (Authorize page).
      extra(() => api.listHubConnections(), []),
    ]),
    Promise.all([
      extra(() => api.listAccessGrants(), []),
      extra(() => api.listAgentScopeGrants(), []),
      extra(() => api.send<SignInRulesView>("GET", "/v1/orgs/current/sign-in-rules"), null),
      // Without the holds (an older API): no hold notice.
      extra(() => api.listHolds(), []),
      extra(() => api.listShares(), []),
    ]),
  ]);
  const profileOf = new Map(profiles.items.map((p) => [p.agent_id, p]));
  setLivePlan(plan);
  setLiveFlags(flags);
  if (policyList)
    seed.policies.items = policyList.map((p) => ({
      policy: p.policy,
      enabled: p.enabled,
    }));
  connectSetup((patch) => api.send("PATCH", "/v1/me/setup", patch), org.id, setup);
  const envsOf = groupBy(allEnvs, (e) => e.project_id);
  const secretsOf = groupBy(allSecrets, (s) => s.environment_id);
  const envs = projects.map((p) => envsOf.get(p.id) ?? []);
  const agentName = new Map(agents.map((a) => [a.id, a.name]));
  // Each secret's grants, found by its id instead of scanning every grant for every secret.
  const grantsBySecret = groupBy(grants, (g) => g.secret_id);
  const secrets = projects.flatMap((p, i) =>
    envs[i]!.flatMap((e) =>
      (secretsOf.get(e.id) ?? []).map((s) => toSecret(p, e, s, grantsBySecret.get(s.id) ?? [], agentName)),
    ),
  );

  seed.live.on = true;
  setCurrentOrg(org.id, org.seal_ref);
  projects.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
  });
  for (const a of agents) ids.agent.set(a.name, a.id);
  setIdentities(workloads);
  for (const w of workloads) ids.machine.set(w.name, w.id);
  for (const g of grants) learnGrant(g, agentName.get(g.agent_id));
  put(seed.defaults.envs, defaultEnvs);
  put(
    seed.projects,
    projects.map((p, i) => toProject(p, envs[i]!)),
  );
  put(seed.secrets, secrets);
  put(
    seed.agents,
    agents.map((a) => toAgent(a, profileOf.get(a.id))),
  );
  put(seed.events, audit.items.map(toEvent));
  setOlder(audit.next ?? null);
  setNewestSeq(Math.max(0, ...audit.items.map((e) => e.seq)));
  // Every organization the person is in, so the switcher can offer them; with the dev org header, just this one.
  if (own) {
    setOrgs(own.orgs, own.orgs.indexOf(own.chosen));
    put(
      seed.workspaces,
      own.orgs.map((o) => ({
        name: o.name,
        sub: cap(o.role),
      })),
    );
  } else put(seed.workspaces, [{ name: org.name, sub: org.region }]);
  // The workspace on screen carries what the control plane keeps for it beyond its name.
  const shown = seed.workspaces[own ? chosen : 0];
  if (shown) Object.assign(shown, { icon: icon ?? undefined, region: org.region });
  // The viewer first: the console reads the first member as "me". The API names nobody, so a member is shown
  // by email, and the viewer by the name in their token. With the dev org header nobody is the viewer.
  const mine = (m: { email?: string | null }) => Boolean(viewer?.email) && m.email === viewer?.email;
  const now = Date.now();
  setPermissions(permissions);
  setOwnAccess(permissions && accessLine(permissions, reach, projects));
  const invites = allInvites.filter((i) => !i.accepted_at && !i.revoked_at && Date.parse(i.expires_at) > now);
  for (const m of members) {
    if (m.email) ids.member.set(m.email, m.user_id);
    for (const g of m.groups ?? []) ids.group.set(g.name, g.id);
  }
  put(seed.personGrants, accessGrants.map(toPersonGrant));
  put(seed.agentScopeGrants, scopeGrants.map(toAgentScope));
  for (const i of invites) ids.invite.set(i.email, i.id);
  const pending = invites.map((i) => ({
    name: i.email.split("@")[0]!,
    email: i.email,
    role: cap(i.role),
    team: "",
    invited: true,
  }));
  seed.account.login = me?.login ?? { kind: "", name: "" };
  seed.account.issuer = me?.issuer;
  seed.account.signInMethods = me?.sign_in_methods ?? [];
  seed.account.displayName = me?.display_name ?? undefined;
  // The API knows a user's name only once it is saved: until then other users see this one by email. Save the name
  // from the sign-in (the one given at sign-up) the first time, once; it can be changed under User settings.
  const signedInName = viewer?.name?.trim();
  if (me && !me.display_name && signedInName && signedInName !== viewer?.email && signedInName.length <= 100)
    void Promise.resolve()
      .then(() => api.setDisplayName(signedInName))
      .catch(() => undefined);
  // Emails cannot read the browser, so save its time zone for them whenever it differs from the saved one (a
  // laptop that travelled, or the first sign-in). Emails show times in it; without one they show GMT.
  const zone = browserTimeZone();
  if (me && zone && me.time_zone !== zone)
    void Promise.resolve()
      .then(() => api.setTimeZone(zone))
      .catch(() => undefined);
  seed.account.askEverySignIn = me?.ask_every_sign_in ?? false;
  seed.account.workspaces = me ? { created: me.workspaces_created, max: me.max_created_workspaces } : undefined;
  // Who the viewer is, for every page that asks "is this me?" (see `viewer` in ./data.ts).
  seed.account.userId = me?.user_id ?? undefined;
  seed.account.email = me?.email ?? viewer?.email ?? undefined;
  if (rules)
    Object.assign(seed.signInRules, {
      allow_password: rules.allow_password,
      allow_google: rules.allow_google,
      allow_github: rules.allow_github,
      require_email_code: rules.require_email_code,
      canSend: rules.can_send,
    });
  const people = [...members]
    .sort((x, y) => Number(mine(y)) - Number(mine(x)))
    .map((m) => ({
      name: m.display_name || (mine(m) && viewer?.name) || m.email || "Unknown",
      avatar: m.avatar ?? undefined,
      email: m.email ?? "",
      id: m.user_id,
      role: cap(m.role),
      team: (m.groups ?? []).map((g) => g.name).join(", "),
      groups: (m.groups ?? []).map((g) => g.name),
      projects: m.project_names ?? undefined,
      // The API reports when a member joined, not when they were last active: leave it unset rather than invent one.
      joined: secs(m.created_at),
      agentsBlock: m.agents_blocked ? { until: m.agents_blocked_until ?? null } : null,
    }));
  // An organization with no membership rows yet (created before memberships existed) still needs a viewer.
  put(
    seed.members,
    people.length
      ? [...people, ...pending]
      : [
          {
            name: me?.display_name || viewer?.name || "You",
            email: viewer?.email ?? "",
            role: "Owner",
            team: "",
            avatar: me?.avatar ?? undefined,
          },
          ...pending,
        ],
  );
  // After the secrets: a session names the secret it uses.
  put(seed.sessions, sessions.map(toSession));
  seed.agentPause.on = paused;
  seed.holds.items = holds;
  put(seed.shares, shares.map(toShare));
  put(seed.connections, []);
  put(seed.groups, []);
  for (const k of Object.keys(seed.projectMembers)) delete seed.projectMembers[k];
  // The viewer's own project roles, as the API enforces them. The open build makes every member a project admin;
  // with groups and project roles (Team) a member opens only the projects they were added to.
  learnManaged(projects, reach);
  if (viewer?.email) {
    for (const p of projects) {
      const role = ownRole(p, reach, viewer.email);
      if (role) seed.projectMembers[p.name] = { [viewer.email]: role };
    }
  }

  // The stores copy ./data when their modules are first evaluated, so they are imported only now.
  const [platform, gateway, bindingStore] = await Promise.all([
    import("../pages/platform-store"),
    import("../pages/gateway-data"),
    import("../pages/bindings-data"),
  ]);
  bindingStore.useBindings.set(bindingRows(gatewayBindings));
  // The API reports each tool's switch; what kind of tool it is comes from the console's own catalog. The local
  // layer runs in the desktop app and is not in the API, so its catalog rows stay.
  platform.useTools.set((catalog) => [
    ...tools.map((t) => {
      const id = `${t.layer}.${t.tool}`;
      const known = catalog.find((c) => c.id === id);
      return {
        ...known,
        id,
        layer: t.layer,
        name: t.tool,
        about: t.description,
        kind: known?.kind ?? "act",
        on: t.enabled,
      };
    }),
    ...catalog.filter((c) => c.layer === "local"),
  ]);
  const connectionById = new Map(hubConnections.map((h) => [h.id, h]));
  const connectionOf = (principal: string) =>
    principal.startsWith("connection|") ? connectionById.get(principal.slice("connection|".length)) : undefined;
  const placeNames = new Map(
    projects.flatMap((p, i) =>
      envs[i]!.map((e) => [e.id, { label: `${p.name} (${e.name})`, production: e.production }] as const),
    ),
  );
  const accessOf = (h: (typeof hubConnections)[number]) => ({
    connection: h.id,
    levels: h.levels,
    places: h.places.map((pl) => ({
      project: pl.project_id,
      environment: pl.environment_id,
      label: placeNames.get(pl.environment_id)?.label ?? "An environment you cannot open",
      production: placeNames.get(pl.environment_id)?.production ?? false,
    })),
    mine: !!viewer?.email && h.user_email === viewer.email,
  });
  platform.useClients.set(
    clients
      .filter((c) => !c.revoked_at)
      .map((c) => ({
        id: c.id,
        app: platform.APPS.find((a) => a === c.client_name) ?? "Other",
        // The client's own name when it is not one the console has a logo for.
        ...(c.client_name.trim() && !(platform.APPS as readonly string[]).includes(c.client_name)
          ? { name: c.client_name.trim() }
          : {}),
        host: "",
        layer: c.layer,
        // On the agent layer the principal is the agent's id: show the agent's name. An app authorized on the
        // Authorize page is `connection|<id>`: show the person it acts for.
        as:
          c.layer === "agent"
            ? (agentName.get(c.principal) ?? c.principal)
            : (connectionOf(c.principal)?.user_email ?? c.principal),
        ...(connectionOf(c.principal) ? { access: accessOf(connectionOf(c.principal)!) } : {}),
        last: secs(c.last_seen_at),
      })),
  );
  // The gateway's request log is the ledger's relay events; Bindings counts each binding's use
  // from it. shortcut: the log holds the events loaded with the page (the newest 100), not the whole ledger.
  const secretName = new Map(seed.secrets.map((x) => [x.id, x.name]));
  const reqs = requestsFrom(
    audit.items,
    (a) => agentName.get(a) ?? a,
    (x) => secretName.get(x) ?? "A removed secret",
  );
  gateway.useReqs.set(reqs);
  platform.useNotices.set((notices ?? { items: [] }).items.map(toNotice));
  platform.useAnnouncements.set(announcements ? toAnnouncements(announcements) : []);
  platform.useAnnouncementsSeen.set(announcements?.seen_at ? secs(announcements.seen_at) : null);
  platform.useChannels.set([]);
  setApi(client);
  followNotices();
  if (me?.live_updates === "stream") startLive((signal) => client.openLiveStream(signal));
  else if (me?.live_updates === "ticket" && paid.openLive) startLive(paid.openLive);
  else stopLive();
}
