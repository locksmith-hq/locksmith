// The list of servers.
import { BASE, Problem, call, managesServers, secs, setsRules } from "./api";
import { useCallback, useEffect, useState } from "react";
import type { McpCatalogEntry, McpProbe, McpRegistryServer, McpServer } from "@locksmith/control-plane-client";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { defaultsSummary, isSkill, toolsToReview } from "../mcp-servers-data";
import { Empty, Head, Icon, Switch, When, warn } from "../../kit";
import { STATUS, StatusPill } from "./status";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Button } from "@locksmith-hq/ui/button";
import { McpDirectory } from "../mcp-directory";
import { ConnectModal } from "./ConnectModal";
import { Loader } from "@locksmith-hq/ui/loader";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ServerLogo } from "../mcp-logo";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";

// ---------------------------------------------------------------------------------------------------------------
// The list

export function ServerList({ say }: { say: (note: string) => void }) {
  const admin = managesServers();
  const [catalog, setCatalog] = useState<McpCatalogEntry[]>([]);
  const [servers, setServers] = useState<McpServer[]>([]);
  const [toolCount, setToolCount] = useState<Record<string, { all: number; review: number; at: Tab }>>({});
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [connecting, setConnecting] = useState<McpCatalogEntry | null | undefined>(undefined);
  const [browsing, setBrowsing] = useState(false);
  const [fromRegistry, setFromRegistry] = useState<McpRegistryServer | null>(null);
  const [probed, setProbed] = useState<McpProbe | null>(null);
  const searchRegistry = useCallback((q: string, cursor?: string) => call((r) => r.listMcpRegistry(q, cursor)), []);
  const probe = useCallback((url: string) => call((r) => r.probeMcpServer(url)), []);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});

  useEffect(() => {
    Promise.all([call((r) => r.listMcpCatalog()).catch(() => []), call((r) => r.listMcpServers())]).then(
      ([c, s]) => {
        setCatalog(c);
        setServers(s);
        setLoaded(true);
        // Tool counts are a nicety: one read per server, and a failed one shows a dash.
        for (const x of s)
          call((r) => r.listMcpServerTools(x.id)).then(
            (t) => {
              const plain = t.filter((y) => !isSkill(y));
              // The count links to the tab that holds what waits: the Skills tab when only skills do.
              const at: Tab = toolsToReview(plain) > 0 ? "tools" : "skills";
              setToolCount((m) => ({ ...m, [x.id]: { all: plain.length, review: toolsToReview(t), at } }));
            },
            () => undefined,
          );
      },
      (e: Error) => {
        setFailed(e.message);
        setLoaded(true);
      },
    );
  }, []);

  const toggle = (s: McpServer, enabled: boolean) =>
    call((r) => r.updateMcpServer(s.id, { enabled })).then(
      (next) => {
        setServers((l) => l.map((x) => (x.id === s.id ? next : x)));
        say(enabled ? `${s.display_name} is on` : `${s.display_name} is off: agents lose its tools at once`);
      },
      (e: Error) => warn(e.message),
    );

  const words = q.trim().toLowerCase();
  const shown = servers.filter(
    (s) =>
      (!words || s.display_name.toLowerCase().includes(words)) &&
      (!filters["status"]?.length || filters["status"].includes(STATUS[s.status][0])) &&
      (!filters["on"]?.length || filters["on"].includes(s.enabled ? "On" : "Off")),
  );

  return (
    <section>
      <Head
        title="MCP servers"
        tools={
          // A search and the filters on the left of the row, the way to add a server on its right. Always a node, so
          // the header keeps one layout (and its button) while the list loads.
          <>
            {servers.length > 0 && (
              <FilterBar
                collapsed
                defaultValue={filters}
                onChange={setFilters}
                filters={[
                  { key: "status", label: "Status", options: [...new Set(servers.map((s) => STATUS[s.status][0]))] },
                  { key: "on", label: "On or off", options: ["On", "Off"] },
                ]}
              >
                <InputGroup className="h-8 w-full sm:w-64">
                  <InputGroupAddon>
                    <Icon name="search" />
                  </InputGroupAddon>
                  <InputGroupInput
                    type="search"
                    aria-label="Search MCP servers"
                    placeholder="Server name"
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                  />
                </InputGroup>
              </FilterBar>
            )}
          </>
        }
      >
        {admin && (
          <Button type="button" onClick={() => setBrowsing(true)}>
            <Icon name="plus" />
            Add server
          </Button>
        )}
      </Head>
      <Problem message={failed} />
      {browsing && (
        <McpDirectory
          catalog={catalog}
          servers={servers}
          onClose={() => setBrowsing(false)}
          onCustom={() => {
            setBrowsing(false);
            setConnecting(null);
          }}
          onConnect={(e) => {
            setBrowsing(false);
            setConnecting(e);
          }}
          searchRegistry={searchRegistry}
          onConnectRegistry={(e) => {
            setBrowsing(false);
            setFromRegistry(e);
            setConnecting(null);
          }}
          probe={probe}
          onConnectProbed={(p) => {
            setBrowsing(false);
            setProbed(p);
            setConnecting(null);
          }}
        />
      )}
      {connecting !== undefined && (
        <ConnectModal
          entry={connecting}
          registry={fromRegistry ?? undefined}
          probed={probed ?? undefined}
          servers={servers}
          onClose={() => {
            setConnecting(undefined);
            setFromRegistry(null);
            setProbed(null);
          }}
          onDone={(s) => {
            setConnecting(undefined);
            setFromRegistry(null);
            setProbed(null);
            setServers((l) => [...l, s]);
            say(`Connected ${s.display_name}. ${defaultsSummary(s.default_access)}`);
            location.hash = `${BASE}/${s.id}/rules`;
          }}
        />
      )}
      {!loaded ? (
        <Loader />
      ) : servers.length === 0 ? (
        <Empty icon="s_terminal">
          No MCP servers yet. {admin ? "Add one from Smith MCP, or by its address." : "Owners and admins add them."}
        </Empty>
      ) : shown.length === 0 ? (
        <Empty icon="search">No server matches. Clear the search or the filters to see every server.</Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Server</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead className="num">Tools</TableHead>
                <TableHead>On</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((s) => (
                <TableRow key={s.id}>
                  <TableCell>
                    <a href={`${BASE}/${s.id}`} className="strong flex min-w-0 items-center gap-2">
                      <ServerLogo catalogKey={s.catalog_key} icon={s.icon} name={s.display_name} />
                      {s.display_name}
                    </a>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusPill server={s} />
                      {(s.my_sign_in === "not_connected" || s.my_sign_in === "needs_sign_in") && (
                        <a href={`${BASE}/${s.id}/accounts`}>
                          <Pill tone="warning">{s.my_sign_in === "needs_sign_in" ? "Sign in again" : "Sign in"}</Pill>
                        </a>
                      )}
                    </div>
                  </TableCell>
                  <TableCell className={s.last_used_at ? undefined : "text-muted-foreground"}>
                    <When at={s.last_used_at ? secs(s.last_used_at) : null} />
                  </TableCell>
                  <TableCell className="num whitespace-nowrap">
                    <span className="mono">{toolCount[s.id]?.all ?? "—"}</span>
                    {setsRules() && !!toolCount[s.id]?.review && (
                      <a href={`${BASE}/${s.id}/${toolCount[s.id]!.at}`} className="ml-2">
                        <Pill tone="warning">{toolCount[s.id]!.review} to review</Pill>
                      </a>
                    )}
                  </TableCell>
                  <TableCell>
                    <Switch
                      label={`${s.display_name} on`}
                      checked={s.enabled}
                      disabled={!setsRules()}
                      onChange={(on) => void toggle(s, on)}
                    />
                  </TableCell>
                  <TableCell className="num w-10">
                    <RowActions
                      name={s.display_name}
                      actions={[
                        { label: "Tools", run: () => (location.hash = `${BASE}/${s.id}/tools`) },
                        { label: "Access", run: () => (location.hash = `${BASE}/${s.id}/rules`) },
                        ...(admin
                          ? [
                              { label: "Controls", run: () => (location.hash = `${BASE}/${s.id}/controls`) },
                              { label: "Settings", run: () => (location.hash = `${BASE}/${s.id}/settings`) },
                            ]
                          : []),
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// One server

export const TABS = [
  ["tools", "Tools"],
  ["skills", "Skills"],
  ["accounts", "Accounts"],
  ["rules", "Access"],
  ["controls", "Controls"],
  ["settings", "Settings"],
] as const;
export type Tab = (typeof TABS)[number][0];
