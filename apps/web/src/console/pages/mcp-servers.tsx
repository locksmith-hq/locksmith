// Smith MCP > MCP servers: the remote MCP servers agents use through the gateway. The gateway signs in to each with one secret, so
// no agent ever holds the credential. A person reviews each tool's risk, and access rules say which agents may call
// which tools: each server's default access covers reviewed tools, and exceptions allow, ask approval or deny beyond it.
// Addresses: #/access/mcp-servers, and #/access/mcp-servers/<id>/<tab> for one server.
import { ServerList, TABS, type Tab } from "./mcp-servers/ServerList";
import { BASE, Problem, call, managesServers, setsRules, subjectId, subjectName } from "./mcp-servers/api";
import { useCallback, useEffect, useState } from "react";
import type { McpRule, McpServer, McpServerTool } from "@locksmith/control-plane-client";
import { changedSinceReview, isSkill } from "./mcp-servers-data";
import { Issues, STATUS, StatusPill } from "./mcp-servers/status";
import { Crumbs, Empty, Head, UnderTabs, type PageProps, type Pages } from "../kit";
import { Loader } from "@locksmith-hq/ui/loader";
import { ServerLogo } from "./mcp-logo";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { ToolsTab } from "./mcp-servers/ToolsTab";
import { RulesTab } from "./mcp-servers/RulesTab";
import { AccountsTab } from "./McpAccounts";
import { ToolChangesCard } from "./McpToolChanges";
import { SettingsTab } from "./mcp-servers/ServerSettings";
import { ConnectionTest } from "@locksmith-hq/ui/connection-test";
import { paid } from "../paid";
import { Locked, useLocked } from "../plans";

function ServerPage({ id, tab, say }: { id: string; tab: Tab; say: (note: string) => void }) {
  const admin = managesServers();
  const [server, setServer] = useState<McpServer | null>(null);
  const [tools, setTools] = useState<McpServerTool[]>([]);
  const [rules, setRules] = useState<McpRule[]>([]);
  const [failed, setFailed] = useState("");
  const [part, setPart] = useState("");
  const load = useCallback(() => {
    call((r) => r.getMcpServer(id)).then(setServer, (e: Error) => setFailed(e.message));
    // A tab whose read is refused says why; the others still work.
    call((r) => r.listMcpServerTools(id)).then(setTools, (e: Error) => setPart(e.message));
    call((r) => r.listMcpRules(id)).then(setRules, (e: Error) => setPart(e.message));
  }, [id]);
  useEffect(load, [load]);
  const tabs = TABS.filter(([k]) =>
    k === "settings" || k === "controls" ? admin : k === "accounts" ? server?.auth === "oauth" : true,
  );
  const at: Tab = tabs.some(([k]) => k === tab) ? tab : "tools";
  // One list from the API: a server's skills are the entries named `skill.<name>`.
  const plainTools = tools.filter((t) => !isSkill(t));
  const skills = tools.filter(isSkill);
  const unreviewed = (k: "tools" | "skills") =>
    (k === "tools" ? plainTools : skills).filter((t) => t.risk === "unreviewed" || changedSinceReview(t)).length;
  const [checking, setChecking] = useState(false);
  const checkNow = () => {
    if (!server) return;
    setChecking(true);
    call((r) => r.checkMcpServerConnection(server.id))
      .then(
        (s) => {
          setServer(s);
          say(s.status === "active" ? `${s.display_name} answered` : `${s.display_name}: ${STATUS[s.status][0]}`);
          call((r) => r.listMcpServerTools(s.id)).then(setTools, () => undefined);
        },
        (e: Error) => say(e.message),
      )
      .finally(() => setChecking(false));
  };

  if (failed)
    return (
      <section>
        <Crumbs trail={[["MCP servers", BASE], ["Not found"]]} />
        <Problem message={failed} />
      </section>
    );
  if (!server)
    return (
      <section>
        <Crumbs trail={[["MCP servers", BASE], [""]]} />
        <Loader />
      </section>
    );
  return (
    <section>
      <Crumbs trail={[["MCP servers", BASE], [server.display_name]]} />
      <Head
        title={server.display_name}
        icon={<ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={28} />}
      >
        <StatusPill server={server} />
        {!setsRules() && (
          <Button asChild variant="outline" size="sm">
            <a href={`#/approvals/ask/server/${server.id}`}>Ask for access</a>
          </Button>
        )}
        {setsRules() && (
          <Button type="button" variant="outline" size="sm" disabled={checking} onClick={checkNow}>
            {checking && <Spinner />}
            {checking ? "Checking…" : "Check now"}
          </Button>
        )}
      </Head>
      <Issues server={server} admin={admin} checking={checking} onCheck={checkNow} />
      {server.auth === "oauth" && server.my_sign_in === "no_access" && at !== "accounts" && (
        <Alert className="mb-4">
          <AlertDescription>
            No access rule lets your agents use {server.display_name}. Ask for access to it first.
          </AlertDescription>
        </Alert>
      )}
      {server.auth === "oauth" &&
        server.my_sign_in !== "connected" &&
        server.my_sign_in !== "no_access" &&
        at !== "accounts" && (
          <Alert className="mb-4">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              <span>
                {server.my_sign_in === "needs_sign_in"
                  ? `Your sign-in to ${server.display_name} ended, so your agents can't use it.`
                  : `Your agents use ${server.display_name} with your account. Sign in to it first.`}
              </span>
              <Button asChild variant="outline" size="sm">
                <a href={`${BASE}/${server.id}/accounts`}>
                  {server.my_sign_in === "needs_sign_in" ? "Sign in again" : "Sign in"}
                </a>
              </Button>
            </AlertDescription>
          </Alert>
        )}
      <PageTabs
        label={server.display_name}
        current={at}
        className="mb-5"
        items={tabs.map(([k, label]) => ({
          id: k,
          href: `${BASE}/${server.id}/${k}`,
          label: (
            <>
              {label}
              {(k === "tools" || k === "skills") && unreviewed(k) > 0 && <span className="n">{unreviewed(k)}</span>}
              {k === "rules" && <span className="n">{rules.length}</span>}
            </>
          ),
        }))}
      />
      {server.require_secret_grant && (
        <Alert className="mb-4">
          <AlertDescription>Moved from a binding: an agent also needs a grant on its secret.</AlertDescription>
        </Alert>
      )}
      <Problem message={part} />
      {/* The server's name is the page title: each tab's header is level 2 and drops a title that repeats its tab. */}
      <UnderTabs.Provider value={[server.display_name, ...tabs.map(([, label]) => label)]}>
        {at === "tools" && <ToolsTab server={server} tools={plainTools} setTools={setTools} say={say} />}
        {at === "skills" && <ToolsTab server={server} tools={skills} setTools={setTools} say={say} kind="skill" />}
        {at === "rules" && (
          <RulesTab server={server} setServer={setServer} tools={tools} rules={rules} setRules={setRules} say={say} />
        )}
        {at === "accounts" && (
          <AccountsTab
            server={server}
            call={call}
            say={say}
            onChange={(my_sign_in) => setServer({ ...server, my_sign_in })}
          />
        )}
        {at === "controls" && (
          <>
            <Head title="Controls" />
            <ToolChangesCard
              server={server}
              subjectId={subjectId}
              subjectName={subjectName}
              say={say}
              save={(when_tool_changes) =>
                call((r) => r.updateMcpServer(server.id, { when_tool_changes })).then(setServer)
              }
            />
          </>
        )}
        {at === "settings" && (
          <SettingsTab
            server={server}
            setServer={setServer}
            say={say}
            test={
              <ConnectionTest
                className="mb-6"
                target={server.display_name}
                steps={[
                  {
                    name: "Address and sign-in",
                    run: async () => {
                      const s = await call((r) => r.checkMcpServerConnection(server.id));
                      setServer(s);
                      // A paused server is checked too, and stays "paused" whatever the answer: its problem says if it failed.
                      if (s.check_problem || !["active", "paused"].includes(s.status))
                        throw new Error(s.check_problem ?? STATUS[s.status][0]);
                      return "answered";
                    },
                  },
                  {
                    name: "Tools",
                    run: async () => {
                      const listed = await call((r) => r.listMcpServerTools(server.id));
                      setTools(listed);
                      return `${listed.length} listed`;
                    },
                  },
                ]}
              />
            }
          />
        )}
      </UnderTabs.Provider>
    </section>
  );
}

/** Page: the list, or one server's tab (`sub` is `<id>/<tab>`). */
export function McpServers({ sub, say }: PageProps) {
  const [id, tab] = (sub ?? "").split("/");
  // "check" was a tab of its own: an old link to it opens Access.
  const at = tab === "check" ? "rules" : (tab ?? "tools");
  if (id) return <ServerPage key={id} id={decodeURIComponent(id)} tab={at as Tab} say={say} />;
  return <ServerList say={say} />;
}

/**
 * Page: requests for a new server or for access. The inbox comes from a build that has it
 * (`paid.pages["mcp/requests"]`), and the menu lists this page only then; an address typed by hand says it is not here.
 */
export function McpRequests(props: PageProps) {
  const Inbox = paid.pages["mcp/requests"];
  // A build with the inbox on a plan without requests: say which plan has them, rather than forms the API refuses.
  const locked = useLocked("mcpRequests");
  if (Inbox && locked)
    return (
      <section>
        <Head title="Requests" />
        <Locked feature="mcpRequests" />
      </section>
    );
  if (Inbox) return <Inbox {...props} />;
  return (
    <section>
      <Head title="Requests" />
      <Empty icon="token">
        Requests are not part of this build. Ask an owner or admin to connect a server or change its access rules.
      </Empty>
    </section>
  );
}

export const pages: Pages = { "access/mcp-servers": McpServers, "access/mcp-requests": McpRequests };
