// Smith MCP's directory: the side panel behind Add server. It lists the curated servers by category, each with its
// company's mark, publisher and what it does, plus a custom server by address. Picking one opens its detail panel:
// what it does, how the gateway signs in to it, its links, and Connect. A server that signs in only with OAuth is
// listed so people find it, but says it cannot be connected yet. After the curated list come the remote servers the
// API mirrors from the MCP Registry, searched on the API and marked "From the MCP Registry": Locksmith has not
// reviewed them, and connecting one checks it like any custom server.
import { DocsLink } from "../docs";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import type { McpCatalogEntry, McpProbe, McpRegistryServer, McpServer } from "@locksmith/control-plane-client";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ExternalLink } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Icon } from "../kit";
import { ServerLogo } from "./mcp-logo";

type Category = McpCatalogEntry["category"];

/** The directory's groups, in the order the API sorts them. */
const CATEGORY_LABELS: Record<Category, string> = {
  developer_tools: "Developer tools",
  data_and_analytics: "Data and analytics",
  payments: "Payments",
  productivity: "Productivity",
  ai_and_automation: "AI and automation",
};

const CATEGORIES = Object.keys(CATEGORY_LABELS) as Category[];

/** Whether an entry matches the search: its name, publisher, summary or category. */
const matches = (e: McpCatalogEntry, q: string) => {
  const needle = q.trim().toLowerCase();
  if (!needle) return true;
  return [e.display_name, e.publisher, e.summary, CATEGORY_LABELS[e.category]].some((t) =>
    t.toLowerCase().includes(needle),
  );
};

export function McpDirectory({
  catalog,
  servers,
  onConnect,
  searchRegistry,
  onConnectRegistry,
  probe,
  onConnectProbed,
  onCustom,
  onClose,
}: {
  catalog: readonly McpCatalogEntry[];
  /** The workspace's servers: an entry already connected says so. */
  servers: readonly McpServer[];
  /** Connect this entry: the caller opens its form. */
  onConnect: (e: McpCatalogEntry) => void;
  /** The MCP Registry's servers matching a search; leave out to list the curated servers only. */
  searchRegistry?: (q: string) => Promise<McpRegistryServer[]>;
  /** Connect a registry server: the caller opens a custom server's form, filled in. */
  onConnectRegistry?: (e: McpRegistryServer) => void;
  /** Try an address pasted in the search box: how the server signs in, and what is known about it. */
  probe?: (url: string) => Promise<McpProbe>;
  /** Connect an address that was tried: the caller opens a custom server's form, filled in. */
  onConnectProbed?: (p: McpProbe) => void;
  /** Add a server by its address. */
  onCustom: () => void;
  onClose: () => void;
}) {
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<McpCatalogEntry | null>(null);
  const [pickedRegistry, setPickedRegistry] = useState<McpRegistryServer | null>(null);
  const [registry, setRegistry] = useState<McpRegistryServer[]>([]);
  // The registry is searched on the API, a moment after the last key press.
  useEffect(() => {
    if (!searchRegistry) return;
    let live = true;
    const t = setTimeout(
      () =>
        searchRegistry(q.trim()).then(
          (l) => live && setRegistry(l),
          () => live && setRegistry([]),
        ),
      q ? 250 : 0,
    );
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [q, searchRegistry]);
  const [trying, setTrying] = useState(false);
  const [tried, setTried] = useState<{ url: string; problem?: string; oauth?: string } | null>(null);
  const address = /^https:\/\/\S+$/i.test(q.trim()) ? q.trim() : null;
  const tryAddress = (url: string) => {
    if (!probe) return;
    setTrying(true);
    setTried(null);
    probe(url).then(
      (p) => {
        setTrying(false);
        const known = p.catalog_key ? catalog.find((e) => e.catalog_key === p.catalog_key) : undefined;
        if (known) setPicked(known);
        else if (p.sign_in === "oauth") setTried({ url, oauth: p.display_name });
        else onConnectProbed?.(p);
      },
      (e: Error) => {
        setTrying(false);
        setTried({ url, problem: e.message });
      },
    );
  };
  const shown = address ? [] : catalog.filter((e) => matches(e, q));
  const connected = (e: McpCatalogEntry) => servers.filter((s) => s.catalog_key === e.catalog_key).length;
  return (
    <>
      <Sheet open={!picked && !pickedRegistry} onOpenChange={(o) => !o && onClose()}>
        <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
          <SheetHeader>
            <SheetTitle>Add an MCP server</SheetTitle>
            <SheetDescription>Pick a server from Smith MCP, or add one by its address.</SheetDescription>
            <DocsLink topic="mcp" />
          </SheetHeader>
          <SheetBody className="grid content-start gap-5">
            <InputGroup>
              <InputGroupAddon>
                <Icon name="search" />
              </InputGroupAddon>
              <InputGroupInput
                autoFocus
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search servers, or paste an https address"
                aria-label="Search servers"
              />
            </InputGroup>
            {address && probe && (
              <section aria-label="This address" className="grid gap-2">
                <Button
                  type="button"
                  variant="outline"
                  className="justify-start"
                  disabled={trying}
                  onClick={() => tryAddress(address)}
                >
                  {trying ? <Spinner /> : <Icon name="plus" />}
                  {trying ? "Trying the address…" : "Try this address"}
                </Button>
                <p className="m-0 text-[12px] text-muted-foreground">
                  The gateway connects with no credential to find out how the server signs in, its name and its tools.
                </p>
                {tried?.url === address && tried.problem && (
                  <p role="alert" className="m-0 text-[13px] text-destructive">
                    {tried.problem.charAt(0).toUpperCase() + tried.problem.slice(1)}
                  </p>
                )}
                {tried?.url === address && tried.oauth && (
                  <p role="status" className="m-0 text-[13px]">
                    {tried.oauth} signs users in with OAuth, which Locksmith does not support yet.
                  </p>
                )}
              </section>
            )}
            {!address && shown.length === 0 && registry.length === 0 && (
              <EmptyState kind="no-results" size="compact" title="No server matches">
                Try another name, or add a custom server.
              </EmptyState>
            )}
            {CATEGORIES.map((c) => {
              const list = shown.filter((e) => e.category === c);
              if (list.length === 0) return null;
              return (
                <section key={c} aria-label={CATEGORY_LABELS[c]} className="grid gap-1">
                  <h3 className="m-0 px-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">
                    {CATEGORY_LABELS[c]}
                  </h3>
                  <ul className="m-0 grid list-none gap-0.5 p-0">
                    {list.map((e) => (
                      <li key={e.catalog_key}>
                        <Button
                          type="button"
                          variant="ghost"
                          className="flex h-auto w-full items-center justify-start gap-3 px-2 py-2 text-left font-normal"
                          onClick={() => setPicked(e)}
                        >
                          <ServerLogo catalogKey={e.catalog_key} name={e.display_name} size={24} />
                          <span className="grid min-w-0 flex-1 gap-0.5">
                            <span className="truncate font-medium text-foreground">{e.display_name}</span>
                            <span className="truncate text-[12px] text-muted-foreground">{e.summary}</span>
                          </span>
                          {connected(e) > 0 ? (
                            <Badge variant="secondary">Connected</Badge>
                          ) : (
                            e.oauth_only && <Badge variant="outline">Soon</Badge>
                          )}
                        </Button>
                      </li>
                    ))}
                  </ul>
                </section>
              );
            })}
            {!address && registry.length > 0 && (
              <section aria-label="From the MCP Registry" className="grid gap-1">
                <h3 className="m-0 px-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">
                  From the MCP Registry
                </h3>
                <ul className="m-0 grid list-none gap-0.5 p-0">
                  {registry.map((e) => (
                    <li key={e.listing_id}>
                      <Button
                        type="button"
                        variant="ghost"
                        className="flex h-auto w-full items-center justify-start gap-3 px-2 py-2 text-left font-normal"
                        onClick={() => setPickedRegistry(e)}
                      >
                        <ServerLogo icon={e.icon} name={e.title} size={24} />
                        <span className="grid min-w-0 flex-1 gap-0.5">
                          <span className="truncate font-medium text-foreground">{e.title}</span>
                          <span className="truncate text-[12px] text-muted-foreground">
                            {e.description || e.publisher}
                          </span>
                        </span>
                        {servers.some((s) => s.url === e.url) && <Badge variant="secondary">Connected</Badge>}
                      </Button>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <section aria-label="Custom" className="grid gap-1">
              <h3 className="m-0 px-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">
                Custom
              </h3>
              <Button
                type="button"
                variant="ghost"
                className="flex h-auto w-full items-center justify-start gap-3 px-2 py-2 text-left font-normal"
                onClick={onCustom}
              >
                <span
                  aria-hidden="true"
                  className="grid size-6 flex-none place-items-center rounded-[5px] bg-muted text-muted-foreground"
                >
                  <Icon name="plus" />
                </span>
                <span className="grid min-w-0 flex-1 gap-0.5">
                  <span className="truncate font-medium text-foreground">Custom server</span>
                  <span className="truncate text-[12px] text-muted-foreground">
                    Any remote MCP server, by its https address.
                  </span>
                </span>
              </Button>
            </section>
          </SheetBody>
        </SheetContent>
      </Sheet>
      {pickedRegistry && (
        <RegistryDetail
          entry={pickedRegistry}
          connected={servers.filter((s) => s.url === pickedRegistry.url).length}
          onBack={() => setPickedRegistry(null)}
          onConnect={() => onConnectRegistry?.(pickedRegistry)}
        />
      )}
      {picked && (
        <ServerDetail
          entry={picked}
          connected={connected(picked)}
          onBack={() => setPicked(null)}
          onConnect={() => onConnect(picked)}
        />
      )}
    </>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-1">
      <dt className="text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">{label}</dt>
      <dd className="m-0 text-sm">{children}</dd>
    </div>
  );
}

function external(href: string, text: string) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="inline-flex items-center gap-1 underline underline-offset-3"
    >
      {text} <ExternalLink className="size-3" aria-hidden />
    </a>
  );
}

/** A server from the MCP Registry: what it says it does, its sign-in, its links, and Connect. */
function RegistryDetail({
  entry: e,
  connected,
  onBack,
  onConnect,
}: {
  entry: McpRegistryServer;
  connected: number;
  onBack: () => void;
  onConnect: () => void;
}) {
  return (
    <Sheet open onOpenChange={(o) => !o && onBack()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2.5">
            <ServerLogo icon={e.icon} name={e.title} size={28} />
            {e.title}
          </SheetTitle>
          <SheetDescription>{e.description}</SheetDescription>
          <Badge variant="outline" className="w-fit">
            From the MCP Registry
          </Badge>
        </SheetHeader>
        <SheetBody>
          <dl className="m-0 grid gap-5">
            <Fact label="Publisher">
              {e.publisher} <span className="mono text-muted-foreground">({e.name})</span>
            </Fact>
            <Fact label="Sign-in">
              {e.header ? (
                <>
                  A key in the <span className="mono">{e.header}</span> header, kept as a secret in Locksmith, so agents
                  never hold it.{e.header_hint ? ` The registry says: ${e.header_hint}` : ""}
                </>
              ) : (
                "None listed. Connect checks the server, and says so if it asks for a sign-in."
              )}
            </Fact>
            <Fact label="Tools">
              {connected > 0
                ? "Connected. Its Tools tab lists them."
                : "Listed when you connect it. Nobody can call one until you add an access rule."}
            </Fact>
            <Fact label="Address">
              <span className="mono break-all">{e.url}</span>
            </Fact>
            {e.version && <Fact label="Version">{e.version}</Fact>}
            {(e.website_url || e.repository_url) && (
              <Fact label="Links">
                <span className="flex flex-wrap gap-x-4 gap-y-1">
                  {e.website_url && external(e.website_url, "Website")}
                  {e.repository_url && external(e.repository_url, "Source code")}
                </span>
              </Fact>
            )}
            <Fact label="Review">
              Locksmith has not reviewed this server. Check its publisher before you give agents its tools.
            </Fact>
          </dl>
        </SheetBody>
        <SheetFooter className="flex-row border-t">
          <Button type="button" onClick={onConnect}>
            Connect
          </Button>
          <Button type="button" variant="outline" onClick={onBack}>
            Back
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

/** One directory entry: what it does, how the gateway signs in, its links, and Connect. */
function ServerDetail({
  entry: e,
  connected,
  onBack,
  onConnect,
}: {
  entry: McpCatalogEntry;
  /** How many of the workspace's servers came from this entry. */
  connected: number;
  onBack: () => void;
  onConnect: () => void;
}) {
  return (
    <Sheet open onOpenChange={(o) => !o && onBack()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        <SheetHeader>
          <SheetTitle className="flex items-center gap-2.5">
            <ServerLogo catalogKey={e.catalog_key} name={e.display_name} size={28} />
            {e.display_name}
          </SheetTitle>
          <SheetDescription>{e.summary}</SheetDescription>
        </SheetHeader>
        <SheetBody>
          <dl className="m-0 grid gap-5">
            <Fact label="Publisher">{e.publisher}</Fact>
            <Fact label="Sign-in">
              {e.oauth_only ? (
                <>{e.display_name} signs in with OAuth. Connecting it through the gateway is coming soon.</>
              ) : e.auth === "none" ? (
                "None. The server takes no credential."
              ) : (
                <>
                  {e.credential_hint}, kept as a secret in Locksmith. The gateway sends it in the{" "}
                  <span className="mono">{e.header}</span> header, so agents never hold it.
                </>
              )}
            </Fact>
            <Fact label="Tools">
              {connected > 0
                ? `Connected ${connected === 1 ? "once" : `${connected} times`}. Each server's Tools tab lists them.`
                : "Listed when you connect it. Nobody can call one until you add an access rule."}
            </Fact>
            <Fact label="Address">
              <span className="mono break-all">{e.url}</span>
            </Fact>
            <Fact label="Links">
              <span className="flex flex-wrap gap-x-4 gap-y-1">
                {external(e.website_url, "Website")}
                {e.docs_url !== e.website_url && external(e.docs_url, "Documentation")}
              </span>
            </Fact>
          </dl>
        </SheetBody>
        <SheetFooter className="flex-row border-t">
          <Button type="button" disabled={e.oauth_only} onClick={onConnect}>
            Connect
          </Button>
          <Button type="button" variant="outline" onClick={onBack}>
            Back
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
