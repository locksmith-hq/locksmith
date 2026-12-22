// MCP access across servers. The server pages answer "who may use this server"; these answer the questions that cut
// across servers: which agents reach which tools (the access map), what one agent gets everywhere (in its panel),
// a project's servers and rules (the project's MCP tab), what the viewer has (My access), and what agents called
// and what became of each call (tool-call activity, from the audit ledger).
// Addresses: #/access/mcp-access, #/access/mcp-mine, #/access/mcp-activity[/<agent>], #/secrets/<project>/mcp.
import { pickedDate, timeTitle } from "../time";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { AgentMcpAccess, AuditEvent, McpAccessMap, McpRule } from "@locksmith/control-plane-client";
import { useEffect, useState } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { apiIdOf, apiNameOf, isLive } from "../live";
import { Empty, Head, agents, ago, plural, projects, type PageProps, type Pages } from "../kit";
import { paid } from "../paid";
import { useLocked } from "../plans";
import { callReason, callResult, cellText, cellTone, filterCalls, toCalls, type ToolCall } from "./mcp-access-data";
import { can } from "../permissions";
import { Problem, call, subjectName } from "./mcp-servers";
import { decisionLabel, expired, ruleLabel, subjectInText } from "./mcp-servers-data";
import { ServerLogo } from "./mcp-logo";

const SERVERS = "#/access/mcp-servers";
/** The dropdowns' "every agent" choice (a dropdown option cannot have an empty value). */
const ALL = "*";
const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);
const agentName = (id: string) => apiNameOf("agent", id) ?? id;
const agentHref = (name: string) => `#/access/agents/${encodeURIComponent(name)}`;
const serverHref = (id: string, tab = "") => `${SERVERS}/${encodeURIComponent(id)}${tab ? `/${tab}` : ""}`;
/** The API's id for a project the console names (on sample data, the name itself). */
const projectId = (name: string) => apiIdOf("project", name) ?? name;

/** Loads once per key: the answer, a failure's message, or neither while it loads. */
function useLoad<T>(key: string, load: () => Promise<T>): { data: T | null; failed: string } {
  const [state, setState] = useState<{ key: string; data: T | null; failed: string }>({
    key: "",
    data: null,
    failed: "",
  });
  useEffect(() => {
    let live = true;
    load().then(
      (data) => live && setState({ key, data, failed: "" }),
      (e: Error) => live && setState({ key, data: null, failed: e.message }),
    );
    return () => {
      live = false;
    };
    // The key says when to load again; `load` is a new closure on every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return state.key === key ? state : { data: null, failed: "" };
}

// ---------------------------------------------------------------------------------------------------------------
// The grid: agents down, servers across, each cell how many tools the agent gets there.

function CellBadge({ c }: { c: McpAccessMap["cells"][number] | undefined }) {
  if (!c) return <span className="text-muted-foreground">—</span>;
  const tone = cellTone(c);
  if (tone === "none") return <span className="text-muted-foreground">No access</span>;
  return <Badge variant={tone === "allow" ? "default" : "secondary"}>{cellText(c)}</Badge>;
}

/** Agents by servers. Each agent links to its panel, each server to its page. */
function AccessGrid({ map, label }: { map: McpAccessMap; label: string }) {
  const cell = (agent: string, server: string) => map.cells.find((c) => c.agent_id === agent && c.server_id === server);
  if (map.servers.length === 0)
    return <Empty icon="token">No MCP servers yet. Owners and admins connect them under Smith MCP.</Empty>;
  if (map.agents.length === 0) return <Empty icon="s_claude">No agents here yet.</Empty>;
  return (
    <div className="table-wrap">
      <Table aria-label={label}>
        <TableHeader>
          <TableRow>
            {/* Agents in a column of their own width and servers in even columns, with the rest of the row left
                empty, so a workspace with one server reads as a short grid rather than two halves. */}
            <TableHead className="w-64">Agent</TableHead>
            {map.servers.map((s) => (
              <TableHead key={s.server_id} className="w-44">
                <a href={serverHref(s.server_id)} className="inline-flex items-center gap-1.5 align-middle">
                  <ServerLogo catalogKey={s.catalog_key} icon={s.icon} name={s.display_name} />
                  {s.display_name}
                </a>
                {!s.serving && <span className="ml-1 text-muted-foreground">(off)</span>}
              </TableHead>
            ))}
            <TableHead aria-hidden="true" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {map.agents.map((a) => {
            const name = a.name || agentName(a.agent_id);
            return (
              <TableRow key={a.agent_id}>
                <TableCell>
                  <a href={agentHref(name)} className="font-medium">
                    {name}
                  </a>
                </TableCell>
                {map.servers.map((s) => (
                  <TableCell key={s.server_id}>
                    <CellBadge c={cell(a.agent_id, s.server_id)} />
                  </TableCell>
                ))}
                <TableCell aria-hidden="true" />
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}

function Truncated({ map }: { map: McpAccessMap }) {
  return map.truncated ? (
    <Alert className="mt-3">
      <AlertDescription>
        The map shows the first {plural(map.agents.length, "agent")} by name. Pick a project to see fewer at a time.
      </AlertDescription>
    </Alert>
  ) : null;
}

/** Rules on any server, one line each: the server, what the rule does, for whom, and until when. */
function RuleList({ rules, servers, label }: { rules: McpRule[]; servers: McpAccessMap["servers"]; label: string }) {
  const serverOf = (id: string) => servers.find((s) => s.server_id === id);
  return (
    <div className="table-wrap">
      <Table aria-label={label}>
        <TableHeader>
          <TableRow>
            <TableHead>Server</TableHead>
            <TableHead>Rule</TableHead>
            <TableHead>For</TableHead>
            <TableHead>Until</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rules.map((r) => (
            <TableRow key={r.id}>
              <TableCell>
                <a href={serverHref(r.server_id, "rules")} className="flex w-fit items-center gap-1.5">
                  {serverOf(r.server_id) && (
                    <ServerLogo
                      catalogKey={serverOf(r.server_id)?.catalog_key}
                      icon={serverOf(r.server_id)?.icon}
                      name={serverOf(r.server_id)?.display_name ?? ""}
                    />
                  )}
                  {serverOf(r.server_id)?.display_name ?? "A server"}
                </a>
              </TableCell>
              <TableCell>{ruleLabel(r)}</TableCell>
              <TableCell>{subjectInText(r, subjectName)}</TableCell>
              <TableCell className="small text-muted-foreground">
                {r.expires_at ? (expired(r) ? "Expired" : pickedDate(r.expires_at)) : "No end"}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Pages

/** Page: every agent on every server (owners and admins), or one project's agents. */
export function AccessMapPage(_: PageProps) {
  const admin = can("agents.view");
  const [project, setProject] = useState("");
  // Only owners and admins read the whole map: a member's page never asks for it.
  const { data: map, failed } = useLoad(admin ? `map:${project}` : "", () =>
    admin
      ? call((r) => r.getMcpAccessMap(project ? { projectId: projectId(project) } : undefined))
      : Promise.resolve(null),
  );
  if (!admin)
    return (
      <section>
        <Head title="Access map" />
        <Empty icon="token">
          Owners and admins see the whole map. Your own agents are under <a href="#/access/mcp-mine">My access</a>, and
          a project's under its MCP tab.
        </Empty>
      </section>
    );
  return (
    <section>
      <Head title="Access map" />
      {/* A filter, so it sits in the toolbar row like the other tabs' filters, with its label beside it. */}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <label htmlFor="map-project" className="text-[13px] text-muted-foreground">
          Agents of
        </label>
        <Dropdown
          id="map-project"
          className="h-8 w-52"
          value={project || ALL}
          onChange={(v) => setProject(v === ALL ? "" : v)}
        >
          <Option value={ALL}>All projects</Option>
          {projects.map((p) => (
            <Option key={p.id} value={p.id}>
              {p.id}
            </Option>
          ))}
        </Dropdown>
      </div>
      <Problem message={failed} />
      {!map && !failed ? <Loader /> : map && <AccessGrid map={map} label="Agents by MCP servers" />}
      {map && <Truncated map={map} />}
    </section>
  );
}

/** Page: the viewer's own agents on every server, and the rules that name them. */
export function McpMine(_: PageProps) {
  const locked = useLocked("mcpRequests");
  const { data, failed } = useLoad("mine", () =>
    Promise.all([call((r) => r.getMcpAccessMap({ mine: true })), call((r) => r.listMcpRulesNaming({ mine: true }))]),
  );
  // The inbox's forms, where the build has them and the plan has requests.
  const ask = paid.pages["mcp/requests"] && !locked;
  const [map, rules] = data ?? [null, null];
  return (
    <section>
      <Head title="My access">
        {ask && (
          <Button asChild variant="outline">
            <a href="#/access/mcp-requests">Ask for access</a>
          </Button>
        )}
      </Head>
      <Problem message={failed} />
      {!data && !failed && <Loader />}
      {map && (
        <>
          <h2 className="mb-2 text-[15px] font-semibold">Your agents</h2>
          <AccessGrid map={map} label="Your agents by MCP servers" />
        </>
      )}
      {map && <Truncated map={map} />}
      {rules && map && (
        <>
          <h2 className="mt-6 mb-2 text-[15px] font-semibold">Rules that name you</h2>
          {rules.length === 0 ? (
            <p className="text-muted-foreground small">
              No rule names you, your groups or your agents. Rules for every agent or every user's agents still apply;
              the map above shows the result.
            </p>
          ) : (
            <RuleList rules={rules} servers={map.servers} label="Rules that name you" />
          )}
        </>
      )}
    </section>
  );
}

/** Page tab: one project's agents on every server, and the rules that name the project. */
export function ProjectMcp({ project }: PageProps) {
  const name = project ?? "";
  const { data, failed } = useLoad(`project:${name}`, () =>
    Promise.all([
      call((r) => r.getMcpAccessMap({ projectId: projectId(name) })),
      call((r) => r.listMcpRulesNaming({ projectId: projectId(name) })),
    ]),
  );
  const [map, rules] = data ?? [null, null];
  return (
    <section>
      <Head title="MCP tools" />
      <Problem message={failed} />
      {!data && !failed && <Loader />}
      {rules && map && (
        <>
          <h2 className="mb-2 text-[15px] font-semibold">Rules for {name}</h2>
          {rules.length === 0 ? (
            <p className="text-muted-foreground small">
              No rule names {name}. Add one on a server's Access rules tab; it can go no further than the server lets
              projects go.
            </p>
          ) : (
            <RuleList rules={rules} servers={map.servers} label={`Rules for ${name}`} />
          )}
          <h2 className="mt-6 mb-2 text-[15px] font-semibold">Agents in {name}</h2>
          <AccessGrid map={map} label={`Agents in ${name} by MCP servers`} />
          <Truncated map={map} />
        </>
      )}
    </section>
  );
}

const RESULTS = [
  { id: "all", label: "All" },
  { id: "done", label: "Done" },
  { id: "held", label: "Held" },
  { id: "refused", label: "Refused or failed" },
] as const;
type ResultFilter = (typeof RESULTS)[number]["id"];

function ResultBadge({ c }: { c: ToolCall }) {
  const r = callResult(c);
  if (r.tone === "ok") return <Badge>{r.label}</Badge>;
  if (r.tone === "running") return <Pill tone="live">{r.label}</Pill>;
  if (r.tone === "held") return <Pill tone="warning">{r.label}</Pill>;
  return <Badge variant="destructive">{r.label}</Badge>;
}

/** Page: the gateway's MCP tool calls, newest first, with what the rules decided and how each call ended. */
export function McpActivity({ sub }: PageProps) {
  const start: FilterValue = sub ? { agent: [decodeURIComponent(sub)] } : {};
  const [picks, setPicks] = useState<FilterValue>(start);
  const picked = picks.agent ?? [];
  const [result, setResult] = useState<ResultFilter>("all");
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const { data: servers } = useLoad("servers", () => call((r) => r.listMcpServers()));
  const serverSlugs = (servers ?? []).filter((s) => picks.server?.includes(s.display_name)).map((s) => s.slug);
  // The API searches one server by name; more than one are narrowed here.
  const server = serverSlugs.length === 1 ? serverSlugs[0]! : "";

  // The server narrows by the agent and the server's name; the page joins each call with its outcome.
  const filter = () => ({
    ...(picked.length && isLive() ? { actor: picked.map((a) => `agent:${apiIdOf("agent", a) ?? a}`) } : {}),
    ...(server && isLive() ? { q: server } : {}),
  });
  useEffect(() => {
    let live = true;
    setLoaded(false);
    call((r) => r.mcpCallEvents(filter(), null)).then(
      (p) => {
        if (!live) return;
        setEvents(p.items);
        setNext(p.next ?? null);
        setLoaded(true);
        setFailed("");
      },
      (e: Error) => {
        if (!live) return;
        setFailed(e.message);
        setLoaded(true);
      },
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [picked.join("\n"), server]);
  const older = () =>
    call((r) => r.mcpCallEvents(filter(), next)).then(
      (p) => {
        setEvents((e) => [...e, ...p.items]);
        setNext(p.next ?? null);
      },
      (e: Error) => setFailed(e.message),
    );

  const calls = filterCalls(
    toCalls(events).map((c) => ({ ...c, agent: agentName(c.agent) })),
    { agents: picked, servers: serverSlugs, result },
  );
  const serverName = (slug: string) => servers?.find((s) => s.slug === slug)?.display_name ?? slug;
  const serverLogo = (slug: string) => {
    const s = servers?.find((x) => x.slug === slug);
    return s ? <ServerLogo catalogKey={s.catalog_key} icon={s.icon} name={s.display_name} /> : null;
  };
  const serverId = (slug: string) => servers?.find((s) => s.slug === slug)?.id;
  return (
    <section>
      <Head title="Tool calls" />
      <FilterBar
        className="mb-4"
        defaultValue={start}
        onChange={setPicks}
        filters={[
          { key: "agent", label: "Agent", options: agents.map((a) => a.name) },
          { key: "server", label: "Server", options: (servers ?? []).map((s) => s.display_name) },
        ]}
      >
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={result}
          onValueChange={(v) => v && setResult(v as ResultFilter)}
          aria-label="What became of the call"
        >
          {RESULTS.map((r) => (
            <ToggleGroupItem key={r.id} value={r.id}>
              {r.label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </FilterBar>
      <Problem message={failed} />
      {!loaded ? (
        <Loader />
      ) : calls.length === 0 ? (
        <Empty icon="token">No tool calls match. Calls show here once agents use an MCP server.</Empty>
      ) : (
        <div className="table-wrap">
          <Table aria-label="MCP tool calls">
            <TableHeader>
              <TableRow>
                <TableHead>When</TableHead>
                <TableHead>Agent</TableHead>
                <TableHead>Server</TableHead>
                <TableHead>Tool</TableHead>
                <TableHead>Result</TableHead>
                <TableHead>Why</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {calls.map((c) => {
                const id = serverId(c.server);
                return (
                  <TableRow key={c.id}>
                    {/* The short columns keep to one line (cells otherwise wrap anywhere), so the reason gets the rest. */}
                    <TableCell className="small text-muted-foreground" title={timeTitle(c.at)}>
                      <span className="whitespace-nowrap">{ago(secs(c.at))}</span>
                    </TableCell>
                    <TableCell>
                      <a href={agentHref(c.agent)} className="whitespace-nowrap">
                        {c.agent}
                      </a>
                    </TableCell>
                    <TableCell>
                      <span className="flex w-fit items-center gap-1.5 whitespace-nowrap">
                        {serverLogo(c.server)}
                        {id ? <a href={serverHref(id)}>{serverName(c.server)}</a> : serverName(c.server)}
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className="mono whitespace-nowrap">{c.tool}</span>
                    </TableCell>
                    <TableCell>
                      <ResultBadge c={c} />
                    </TableCell>
                    <TableCell className="small text-muted-foreground">
                      {callReason(c.reason, c.ruleId) ||
                        (c.ruleId && id ? <a href={serverHref(id, "rules")}>By a rule</a> : "")}
                      {/* A held call is released by a review (a changed tool) or a rule change (an approve rule). */}
                      {callResult(c).tone === "held" && id && (
                        <>
                          {" "}
                          <a href={serverHref(id, "tools")}>Review its tools</a> or{" "}
                          <a href={serverHref(id, "rules")}>its rules</a>
                        </>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {next && (
        <Button type="button" variant="outline" className="mt-3" onClick={older}>
          Show older calls
        </Button>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The agent's panel: what it gets on every server.

/** A section of an agent's panel: each MCP server it reaches and the tools it may call there. */
export function AgentMcpAccessSection({ agent }: { agent: string }) {
  const { data, failed } = useLoad<AgentMcpAccess>(`agent:${agent}`, () =>
    call((r) => r.getAgentMcpAccess(apiIdOf("agent", agent) ?? agent)),
  );
  const reach = data?.servers.filter((s) => s.reachable) ?? [];
  return (
    <section aria-labelledby="agent-mcp" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="grid gap-0.5">
        <h3 id="agent-mcp" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
          MCP tools
          {data && <Badge variant="secondary">{reach.length}</Badge>}
        </h3>
        <p className="m-0 text-muted-foreground">
          {failed
            ? failed
            : !data
              ? "Loading…"
              : data.servers.length === 0
                ? "No MCP servers are connected."
                : reach.length === 0
                  ? "It reaches no MCP server. No rule means no access."
                  : `What it may call now, on ${plural(reach.length, "server")}.`}
        </p>
      </header>
      {reach.map((s) => {
        const tools = s.tools.filter((t) => t.decision !== "hide");
        return (
          <div key={s.server.server_id} className="grid gap-1.5 rounded-[10px] border border-border px-3 py-2">
            <div className="flex items-center gap-2">
              <ServerLogo
                catalogKey={s.server.catalog_key}
                icon={s.server.icon}
                name={s.server.display_name}
                size={18}
              />
              <a href={serverHref(s.server.server_id)} className="min-w-0 flex-1 truncate font-medium">
                {s.server.display_name}
              </a>
              <span className="shrink-0 text-muted-foreground">
                {plural(tools.length, "tool")} of {s.tools.length}
              </span>
            </div>
            <ul className="m-0 flex list-none flex-wrap gap-1 p-0" aria-label={`Tools on ${s.server.display_name}`}>
              {tools.map((t) => (
                <li key={t.name}>
                  <Badge variant={t.decision === "approve" ? "secondary" : "outline"} title={decisionLabel(t.decision)}>
                    <span className="mono">{t.name}</span>
                    {t.decision === "approve" ? " · needs approval" : ""}
                  </Badge>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
      {data && (
        <a href={`#/access/mcp-activity/${encodeURIComponent(agent)}`} className="small">
          See its tool calls
        </a>
      )}
    </section>
  );
}

export const pages: Pages = {
  "access/mcp-access": AccessMapPage,
  "access/mcp-mine": McpMine,
  "access/mcp-activity": McpActivity,
  "secrets/mcp": ProjectMcp,
};
