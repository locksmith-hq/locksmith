// MCP: how AI tools connect to Locksmith, in three layers with very different risk. The addresses are this install's
// own (from /config.json); one it has not set up is said so, never shown as a sample (self-host trial High 1).
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@locksmith-hq/ui/chart";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { Fragment, createContext, useContext, useState } from "react";
import type { Agent } from "../data";
import { blockOf, blockedUntil, type Block } from "../AgentBlock";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { mcpAddresses } from "../agentLogin";
import { Empty, Head, Icon, Switch, ago, plural, type PageProps, warn } from "../kit";
import { Pill } from "@locksmith-hq/ui/pill";
import { Gallery, Logo, integrationFor } from "./mcpConnect";
import {
  KIND_LABEL,
  clientLabel,
  useClients,
  useServers,
  useTools,
  type Client,
  type Kind,
  type Layer,
  type Tool,
} from "./platform-store";
import { isLive, write } from "../live";
import { ChangeAccess } from "./ChangeAccess";
import { paid } from "../paid";
import { Locked, useLocked } from "../plans";
import "../settings.css";
import "./platform.css";

const LAYERS: Layer[] = ["hub", "agent", "local"];
const NAME: Record<Layer, string> = { hub: "Hub MCP", agent: "Agent MCP", local: "Local MCP" };
/** Where a client connects to each layer on this install; `undefined` when the install has not set it up. */
const address = (layer: Layer): string | undefined => (layer === "local" ? "smith mcp" : mcpAddresses()[layer]);
/** What an admin sets so a layer gets an address. */
const NOT_SET: Record<"hub" | "agent", string> = {
  hub: "The Hub MCP is not set up on this install yet. An admin turns it on by setting LOCKSMITH_MCP_RESOURCE_URL to the public address of the server's /mcp, with sign-in set up.",
  agent:
    "The console does not know this install's gateway address yet. An admin sets LOCKSMITH_GATEWAY_URL to the address agents reach the gateway at; tools then connect to its /mcp.",
};

/** The gallery of tools for a layer, or a note on what to set when the install has no address for it yet. */
function ConnectGallery({ layer }: { layer: Layer }) {
  const url = address(layer);
  const agents = useContext(AgentControl)?.list;
  if (url === undefined && layer !== "local")
    return (
      <Alert>
        <AlertDescription>{NOT_SET[layer]}</AlertDescription>
      </Alert>
    );
  return layer === "agent" ? (
    <Gallery where="cloud" url={url ?? ""} agents={agents} />
  ) : (
    <Gallery where={layer} url={url ?? "smith mcp"} />
  );
}
const SIGNIN: Record<Layer, string> = {
  hub: "A user signs in with their Locksmith account in the browser the first time; the assistant then acts with that user's permissions and nothing more.",
  agent:
    "Each agent signs in with its ID and access key, or through its user's browser, and gets a 15-minute token that names the agent.",
  local:
    "There is no network sign-in. The command is started on the developer's own machine and talks to the desktop app, which that user has already unlocked.",
};
const OFFING: Record<Layer, string> = {
  hub: "Every assistant using the Hub MCP is disconnected at once. Users can still use the console.",
  agent:
    "Every agent loses its Locksmith tools at once. Jobs that reach keys through MCP fail until you turn it back on.",
  local:
    "Desktop apps in this organization refuse local MCP requests, and every developer's agent loses its Locksmith tools.",
};
const TABS: [string, string][] = [
  ["", "Overview"],
  ["hub", "Hub MCP"],
  ["agent", "Agent MCP"],
  ["local", "Local MCP"],
  ["clients", "Clients"],
  ["limits", "Limits"],
  ["approvals", "Approvals"],
];
const isLayer = (s: string | undefined): s is Layer => s === "hub" || s === "agent" || s === "local";

function Tabs({ at }: { at: string }) {
  const [clients] = useClients();
  return (
    <>
      <PageTabs
        label="Connect AI tools"
        current={at || "index"}
        className="mb-5"
        items={TABS.map(([k, label]) => ({
          id: k || "index",
          href: k ? `#/mcp/${k}` : "#/mcp",
          label: (
            <>
              {label}
              {k === "clients" && <span className="n">{clients.length}</span>}
            </>
          ),
        }))}
      />
    </>
  );
}

export function Mcp({ sub, say, agents }: PageProps) {
  const at = sub && TABS.some(([k]) => k === sub) ? sub : "";
  return (
    <AgentControl.Provider value={agents}>
      <section>
        {at === "" && <Overview />}
        {isLayer(at) && <LayerTab key={at} layer={at} say={say} />}
        {at === "clients" && <Clients say={say} />}
        {at === "limits" && <Limits say={say} />}
        {at === "approvals" && <Approvals say={say} />}
      </section>
    </AgentControl.Provider>
  );
}

/* ---------- Overview ---------- */

const PLAIN: Record<Layer, string> = { hub: "For you", agent: "For coding agents", local: "On your laptop" };
const WHAT: Record<Layer, string> = {
  hub: "Your assistant reads and manages Locksmith as you. It never returns a secret value.",
  agent: "Agents use keys through the gateway and get back only results, never the keys.",
  local: "Agents on your own machine, through the desktop app. No cloud and no network address.",
};

function Overview() {
  const [servers] = useServers();
  const [clients] = useClients();
  const [tools] = useTools();
  const onCount = (l: Layer) => tools.filter((t) => t.layer === l && t.on).length;
  return (
    <>
      <Head title="Connect AI tools" />
      <Tabs at="" />

      {address("agent") !== undefined && <ConnectGallery layer="agent" />}

      <OverviewCharts tools={tools} clients={clients} />

      <h2 className="pf-h">
        Connected now <span className="n">{clients.length}</span>
      </h2>
      {clients.length === 0 ? (
        <p className="pf-lead">
          {address("agent") !== undefined
            ? "Nothing is connected yet. Pick a tool above."
            : "Nothing is connected yet."}
        </p>
      ) : (
        // One row per client: the tool and its machine, the layer it uses, who it signed in as, and its last call. The
        // layer tells apart the same tool on the same machine reaching two layers.
        <Card variant="panel" className="overflow-hidden p-0">
          <ul className="m-0 list-none p-0" aria-label="Connected tools">
            {clients.slice(0, 5).map((c) => (
              <li
                key={c.id}
                className="grid grid-cols-[24px_minmax(0,1fr)_auto] items-center gap-x-3 px-5 py-2.5 text-[14px] [&+&]:border-t [&+&]:border-border min-[761px]:grid-cols-[24px_minmax(0,1fr)_120px_minmax(0,180px)_88px]"
              >
                <Logo id={integrationFor(c.app)} size={24} />
                <span className="min-w-0 truncate">
                  <b className="font-semibold">{c.name ?? c.app}</b>
                  {c.host ? <span className="text-muted-foreground"> on {c.host}</span> : null}
                </span>
                <span className="hidden text-[13px] text-muted-foreground min-[761px]:block">{NAME[c.layer]}</span>
                <span className="hidden truncate text-[13px] min-[761px]:block">{c.as}</span>
                <span className="text-right text-[13px] whitespace-nowrap text-muted-foreground">{ago(c.last)}</span>
              </li>
            ))}
          </ul>
          <div className="border-t border-border px-5 py-2.5 text-[13px]">
            <a href="#/mcp/clients">{clients.length > 5 ? `See all ${clients.length}` : "Manage connected tools"}</a>
          </div>
        </Card>
      )}

      <h2 className="pf-h">Where tools connect</h2>
      {/* Three layers of one kind: rows of one list, each with its state, its numbers and the way in. */}
      <Card variant="panel" className="overflow-hidden p-0">
        <ul className="m-0 list-none p-0" aria-label="Where tools connect">
          {LAYERS.map((l) => (
            <li
              key={l}
              // mc-layer sizes the name and the line under it (platform.css).
              className="mc-layer grid items-center gap-x-6 gap-y-2 px-5 py-3.5 [&+&]:border-t [&+&]:border-border min-[761px]:grid-cols-[minmax(0,1fr)_auto]"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h3>{PLAIN[l]}</h3>
                  <span className="text-[13px] text-muted-foreground">{NAME[l]}</span>
                  <Pill tone={servers[l] ? "live" : undefined}>{servers[l] ? "On" : "Off"}</Pill>
                </div>
                <p className="mb-0 max-w-[72ch] text-muted-foreground">{WHAT[l]}</p>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <span className="text-[13px] whitespace-nowrap text-muted-foreground">
                  {plural(onCount(l), "tool")} on · {plural(clients.filter((c) => c.layer === l).length, "client")}
                </span>
                <Button asChild variant="outline" size="sm">
                  <a href={`#/mcp/${l}`} aria-label={`Manage ${NAME[l]}`}>
                    Manage
                  </a>
                </Button>
              </div>
            </li>
          ))}
        </ul>
      </Card>

      <Card variant="panel" className="panel pf-rule block">
        <h2>
          <Icon name="shield" /> Agents never receive a stored secret value
        </h2>
        <p>
          An agent gets the <b>result</b> of using a key, such as an API response, never the key. The only exception is
          a short-lived credential for one job, which is off by default (see <a href="#/mcp/agent">For coding agents</a>
          ).
        </p>
      </Card>
    </>
  );
}

/* ---------- Overview charts ---------- */

const KINDS: Kind[] = ["read", "act", "change", "credential"];
/** One colour per kind of tool, in the order of risk: the riskier kinds take the warning and the danger colour. */
const KIND_COLOR: Record<Kind, string> = {
  read: "var(--chart-1)",
  act: "var(--chart-2)",
  change: "var(--chart-4)",
  credential: "var(--chart-5)",
};
const kindConfig = Object.fromEntries(
  KINDS.map((k) => [k, { label: KIND_LABEL[k], color: KIND_COLOR[k] }]),
) satisfies ChartConfig;
const recentConfig = { count: { label: "Clients", color: "var(--chart-1)" } } satisfies ChartConfig;
const axis = { tickLine: false, axisLine: false, fontSize: 12 } as const;
/** How long ago a client last called, in four steps (unix seconds). */
const RECENT: [string, number, number][] = [
  ["Last hour", 0, 3600],
  ["Today", 3600, 86400],
  ["This week", 86400, 7 * 86400],
  ["Older", 7 * 86400, Infinity],
];

/**
 * Two charts from what the page already holds: which kinds of tool each layer has on (what a connected tool may do),
 * and how recently each connected client last called (what is in use and what sits idle).
 */
function OverviewCharts({ tools, clients }: { tools: Tool[]; clients: Client[] }) {
  const byLayer = LAYERS.map((l) => ({
    layer: NAME[l],
    ...Object.fromEntries(KINDS.map((k) => [k, tools.filter((t) => t.layer === l && t.on && t.kind === k).length])),
  }));
  const used = KINDS.filter((k) => byLayer.some((r) => (r as unknown as Record<Kind, number>)[k] > 0));
  const now = Date.now() / 1000;
  const recent = RECENT.map(([label, from, upTo]) => ({
    label,
    count: clients.filter((c) => now - c.last > from && now - c.last <= upTo).length,
  }));
  return (
    <div className="mt-5 grid gap-4 min-[1000px]:grid-cols-2">
      <Card variant="panel" className="block p-5" role="region" aria-labelledby="mc-kinds">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
          <h2 id="mc-kinds" className="m-0 text-[15px] font-semibold">
            Tools on, by what they do
          </h2>
          <span className="inline-flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-muted-foreground">
            {used.map((k) => (
              <span key={k} className="inline-flex items-center gap-1.5">
                <i
                  aria-hidden="true"
                  className="inline-block size-2.5 rounded-[2px]"
                  style={{ background: KIND_COLOR[k] }}
                />
                {KIND_LABEL[k]}
              </span>
            ))}
          </span>
        </div>
        <ChartContainer config={kindConfig} className="mt-3 aspect-auto h-[168px] w-full">
          <BarChart data={byLayer} layout="vertical" margin={{ left: 0, right: 12, top: 4 }}>
            <CartesianGrid horizontal={false} />
            <XAxis type="number" allowDecimals={false} {...axis} />
            <YAxis type="category" dataKey="layer" width={84} {...axis} />
            <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
            {used.map((k) => (
              <Bar
                key={k}
                dataKey={k}
                stackId="on"
                fill={`var(--color-${k})`}
                stroke="var(--card)"
                strokeWidth={2}
                maxBarSize={22}
              />
            ))}
          </BarChart>
        </ChartContainer>
      </Card>
      <Card variant="panel" className="block p-5" role="region" aria-labelledby="mc-recent">
        <h2 id="mc-recent" className="m-0 text-[15px] font-semibold">
          Connected clients, by last call
        </h2>
        <ChartContainer config={recentConfig} className="mt-3 aspect-auto h-[168px] w-full">
          <BarChart data={recent} margin={{ left: 0, right: 8, top: 4 }}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="label" {...axis} />
            <YAxis allowDecimals={false} width={28} {...axis} />
            <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
            <Bar dataKey="count" fill="var(--color-count)" radius={[4, 4, 0, 0]} maxBarSize={40} />
          </BarChart>
        </ChartContainer>
      </Card>
    </div>
  );
}

/* ---------- One layer ---------- */

function LayerTab({ layer, say }: { layer: Layer; say: PageProps["say"] }) {
  const [servers, setServers] = useServers();
  const [tools, setTools] = useTools();
  const [clients, setClients] = useClients();
  const [ask, setAsk] = useState<string | null>(null);
  const [offAsk, setOffAsk] = useState(false);
  const mine = tools.filter((t) => t.layer === layer);
  const live = clients.filter((c) => c.layer === layer).length;
  const on = servers[layer];
  const setTool = (id: string, v: boolean) =>
    write(
      (r) => r.setTool(id, v),
      () => setTools((ts) => ts.map((t) => (t.id === id ? { ...t, on: v } : t))),
      warn,
    );
  const flip = (t: Tool, v: boolean) => {
    if (v && (t.kind === "change" || t.kind === "credential")) setAsk(t.id);
    else {
      setTool(t.id, v);
      setAsk(null);
    }
  };
  const turnOff = () =>
    write(
      (r) => r.unsupported("Turning a whole MCP layer off"),
      () => {
        setServers((s) => ({ ...s, [layer]: false }));
        setClients((cs) => cs.filter((c) => c.layer !== layer));
        setOffAsk(false);
        say(`${NAME[layer]} is off`);
      },
      warn,
    );
  return (
    <>
      {/* One title for the page; the tab under it says which layer this is. */}
      <Head title="Connect AI tools" />
      <Tabs at={layer} />

      <Card variant="panel" className="panel pf-block block">
        <h2>Server</h2>
        <SettingRow
          title={layer === "local" ? "Command" : "Address"}
          about={
            <span className="pf-wrap">
              {layer === "local" ? (
                <>
                  <code>smith mcp</code> starts on the developer's machine and talks to the desktop app.
                </>
              ) : address(layer) === undefined ? (
                "Not set up on this install yet. See below."
              ) : (
                <>
                  <code>{address(layer)}</code> Clients connect here over HTTPS.
                </>
              )}
            </span>
          }
        />
        <SettingRow title="How sign-in works" about={SIGNIN[layer]} />
        <SettingRow
          title={`${NAME[layer]} is ${on ? "on" : "off"}`}
          about={
            isLive()
              ? "The console cannot turn the whole server off yet. Turn off its tools below instead."
              : on
                ? `Turning it off: ${OFFING[layer]}`
                : "Nothing can connect. Tool settings below are kept. Clients have to connect again after you turn it on."
          }
        >
          {/* No endpoint turns a whole layer on or off: connected, the console offers no switch it cannot keep. */}
          {!isLive() && (
            <Switch
              label={`${NAME[layer]} server`}
              checked={on}
              onChange={(v) => (v ? setServers((s) => ({ ...s, [layer]: true })) : setOffAsk(true))}
            />
          )}
        </SettingRow>
        {offAsk && (
          <Alert variant="destructive">
            <AlertDescription>
              This disconnects {plural(live, "client")} now. {OFFING[layer]}
              <Button variant="destructive" size="sm" type="button" onClick={turnOff}>
                Turn off {NAME[layer]}
              </Button>
              <Button variant="ghost" size="sm" type="button" onClick={() => setOffAsk(false)}>
                Keep it on
              </Button>
            </AlertDescription>
          </Alert>
        )}
      </Card>

      <h2 className="pf-h">Connect a tool</h2>
      <ConnectGallery layer={layer} />

      <h2 className="pf-h">
        Tools{" "}
        <span className="n">
          {mine.filter((t) => t.on).length} of {mine.length} on
        </span>
      </h2>
      {layer !== "hub" && (
        <p className="pf-lead">
          Every tool here uses a key on the agent's behalf; none returns a stored value. <b>{KIND_LABEL.act}</b> means
          the gateway uses the key for the agent, and only where a grant and a policy allow it.{" "}
          <b>{KIND_LABEL.credential}</b> is the only kind that puts a credential in the agent's hands.
        </p>
      )}
      {layer === "hub" && (
        <p className="pf-lead">
          These run with the signed-in user's permissions. Tools that change things are off by default.
        </p>
      )}
      <div className="table-wrap pf-scroll" data-dim={!on}>
        <Table className="pf-tools">
          <TableHeader>
            <TableRow>
              <TableHead>Tool</TableHead>
              <TableHead>What it does</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>On</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {mine.map((t) => (
              <Fragment key={t.id}>
                <TableRow data-risk={t.kind === "credential" ? "credential" : undefined}>
                  <TableCell>
                    <code>{t.name}</code>
                  </TableCell>
                  <TableCell className="wrap">{t.about}</TableCell>
                  <TableCell>
                    <span className="pf-kind" data-k={t.kind}>
                      {KIND_LABEL[t.kind]}
                    </span>
                  </TableCell>
                  <TableCell>
                    <Switch label={t.name} checked={t.on} onChange={(v) => flip(t, v)} />
                  </TableCell>
                </TableRow>
                {ask === t.id && (
                  <TableRow className="detail">
                    <TableCell colSpan={4}>
                      <Alert variant="destructive">
                        <AlertDescription>
                          <span>
                            <b>Turn on {t.name}?</b> {t.risk}
                          </span>
                          <Button
                            variant="destructive"
                            size="sm"
                            type="button"
                            onClick={() => {
                              setTool(t.id, true);
                              setAsk(null);
                            }}
                          >
                            Turn on {t.name}
                          </Button>
                          <Button variant="ghost" size="sm" type="button" onClick={() => setAsk(null)}>
                            Keep it off
                          </Button>
                        </AlertDescription>
                      </Alert>
                    </TableCell>
                  </TableRow>
                )}
              </Fragment>
            ))}
          </TableBody>
        </Table>
      </div>
      {!on && <p className="hint">The server is off, so no client can call any of these.</p>}

      {layer === "agent" && <AgentTable />}
    </>
  );
}

/** The console's agents and its block and unblock (`PageProps["agents"]`), handed past the layer tab to AgentTable. */
export const AgentControl = createContext<PageProps["agents"]>(undefined);

/**
 * Whether each agent may use the Agent MCP. Off is the agent's block, through the console's own block (as on the
 * Agents page), which the gateway enforces: it refuses every call the agent makes, MCP and relay, within 10 seconds.
 */
export function AgentTable() {
  const control = useContext(AgentControl);
  // A block or an unblock waiting for its confirmation: the agent, and the block it would lift.
  const [asking, setAsking] = useState<{ name: string; lift?: NonNullable<Block> } | null>(null);
  if (!control) return null;
  const flip = (a: Agent, on: boolean) => {
    const b = blockOf(a);
    if (!on) setAsking({ name: a.name });
    // A timed block ends on its own, so lifting it early is asked; one until unblocked is what this switch set.
    else if (b?.until) setAsking({ name: a.name, lift: b });
    else control.unblock(a.name);
  };
  return (
    <>
      <h2 className="pf-h">
        Agents <span className="n">{control.list.length}</span>
      </h2>
      <p className="pf-lead">
        Which enrolled agents may use the Agent MCP. Turning one off blocks it until someone turns it back on: it stays
        signed in, but the gateway refuses every call it makes within 10 seconds and its live sessions end.
      </p>
      <div className="table-wrap pf-scroll">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Agent</TableHead>
              <TableHead>Machine</TableHead>
              <TableHead>May connect</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {control.list.map((a) => (
              <TableRow key={a.name}>
                <TableCell>
                  <span className="strong">{a.name}</span>
                  <br />
                  <span className="text-muted-foreground">{a.description}</span>
                </TableCell>
                <TableCell className="mono">{a.machine}</TableCell>
                <TableCell>
                  <Switch label={`${a.name} may connect`} checked={!blockOf(a)} onChange={(v) => flip(a, v)} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <ConfirmDialog
        danger={!asking?.lift}
        open={asking !== null}
        onClose={() => setAsking(null)}
        onConfirm={() => {
          if (!asking) return;
          if (asking.lift) control.unblock(asking.name);
          else control.block(asking.name, { duration: "indefinite" });
        }}
        title={
          asking?.lift
            ? `Lift the block on ${asking.name} ${blockedUntil(asking.lift)}?`
            : `Block ${asking?.name ?? ""} until someone unblocks it?`
        }
        confirmLabel={asking?.lift ? "Unblock agent" : "Block agent"}
      >
        {asking?.lift
          ? "It may use the Agent MCP and the gateway again right away, before its block would have ended."
          : "Within 10 seconds its live sessions end and the gateway refuses every call it makes. It stays connected and signed in, and works again as soon as someone unblocks it."}
      </ConfirmDialog>
    </>
  );
}

/* ---------- Limits ---------- */

/**
 * The workspace's limits on what an authorized app may have, with a separate limit for production. Setting them is
 * a Team feature and paid code (`paid.pages["mcp/limits"]`); without it, or on a plan without it, the tab is locked.
 * The limits that exist are enforced by the API either way.
 */
function Limits({ say }: { say: PageProps["say"] }) {
  const locked = useLocked("appLimits");
  const Page = paid.pages["mcp/limits"];
  return (
    <>
      <Head title="Connect AI tools" />
      <Tabs at="limits" />
      {!locked && Page ? <Page say={say} /> : <Locked feature="appLimits" />}
    </>
  );
}

/* ---------- Approvals ---------- */

/**
 * Changes by authorized apps that wait for a user to approve them, in production or in the areas the workspace
 * chose. Holding them is in the open build; the page is paid code (`paid.pages["mcp/approvals"]`). Turning approvals
 * on is an Enterprise feature, but deciding and turning them off work on any plan, so the page shows whenever the
 * build has it (it says what the plan allows). Without it the tab shows the upgrade notice.
 */
function Approvals({ say }: { say: PageProps["say"] }) {
  const Page = paid.pages["mcp/approvals"];
  return (
    <>
      <Head title="Connect AI tools" />
      <Tabs at="approvals" />
      {Page ? <Page say={say} /> : <Locked feature="changeApprovals" />}
    </>
  );
}

/* ---------- Clients ---------- */

function Clients({ say }: { say: PageProps["say"] }) {
  const [clients, setClients] = useClients();
  const [note, setNote] = useState("");
  const [changing, setChanging] = useState<string>();
  const editing = clients.find((c) => c.id === changing);
  const drop = (id: string) => {
    const c = clients.find((x) => x.id === id);
    if (!c) return;
    write(
      (r) => r.revokeClient(id),
      () => {
        setClients((cs) => cs.filter((x) => x.id !== id));
        say(`Disconnected ${clientLabel(c)}`);
        setNote(
          `${clientLabel(c)} is disconnected. Its next call fails with "session ended" and it has to sign in again.`,
        );
      },
      warn,
    );
  };
  return (
    <>
      <Head title="Connect AI tools" />
      <Tabs at="clients" />
      {note && (
        <p className="pf-note" role="status">
          <Icon name="clock" />
          {note}
        </p>
      )}
      {clients.length === 0 ? (
        <Empty icon="s_terminal">
          <b>No clients connected.</b> Add one from the <a href="#/mcp/hub">Hub</a>, <a href="#/mcp/agent">Agent</a> or{" "}
          <a href="#/mcp/local">Local</a> tab.
        </Empty>
      ) : (
        <div className="table-wrap pf-scroll">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Client</TableHead>
                <TableHead>Layer</TableHead>
                <TableHead>Signed in as</TableHead>
                <TableHead>Last call</TableHead>
                <TableHead>
                  <span className="sr-only">Disconnect</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {clients.map((c) => (
                <TableRow key={c.id}>
                  <TableCell>
                    <span className="mc-who">
                      <Logo id={integrationFor(c.app)} size={20} />
                      <span>
                        <span className="strong">{c.name ?? c.app}</span>
                        {c.host ? <span className="text-muted-foreground"> on {c.host}</span> : null}
                      </span>
                    </span>
                  </TableCell>
                  <TableCell>{NAME[c.layer]}</TableCell>
                  <TableCell>{c.as}</TableCell>
                  <TableCell>{ago(c.last)}</TableCell>
                  <TableCell className="num">
                    {c.access && (
                      <Button
                        variant="ghost"
                        size="sm"
                        type="button"
                        aria-label={`Change access for ${clientLabel(c)}`}
                        onClick={() => setChanging(c.id)}
                      >
                        Change access
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-(--destructive-text)"
                      type="button"
                      aria-label={`Disconnect ${clientLabel(c)} (${NAME[c.layer]})`}
                      onClick={() => drop(c.id)}
                    >
                      Disconnect
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {editing?.access && (
        <ChangeAccess
          label={clientLabel(editing)}
          logo={<Logo id={integrationFor(editing.app)} size={18} className="text-foreground" />}
          access={editing.access}
          onClose={() => setChanging(undefined)}
          onSave={(levels, places) =>
            new Promise<void>((resolve, reject) =>
              write(
                (r) => r.changeClientAccess(editing.access!.connection, levels, places),
                () => {
                  const keep = new Set(places.map((p) => p.environment));
                  setClients((cs) =>
                    cs.map((x) =>
                      x.id === editing.id && x.access
                        ? {
                            ...x,
                            access: {
                              ...x.access,
                              levels,
                              places: x.access.places.filter((p) => keep.has(p.environment)),
                            },
                          }
                        : x,
                    ),
                  );
                  say(`Changed access for ${clientLabel(editing)}`);
                  resolve();
                },
                (message) => reject(new Error(message)),
              ),
            )
          }
        />
      )}
    </>
  );
}
