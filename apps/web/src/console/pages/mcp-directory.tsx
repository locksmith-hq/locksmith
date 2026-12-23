// Smith MCP's directory: the side panel behind Add server. It lists the curated servers by category, each with its
// company's mark, publisher and what it does, plus a custom server by address. Picking one opens its detail panel:
// what it does, how the gateway signs in to it, its links, and Connect. After the curated list come the MCP Registry's remote
// servers, a page at a time, searched on the API and marked "From the MCP Registry": Locksmith has not
// reviewed them, and connecting one checks it like any custom server.
import { DocsLink } from "../docs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import type {
  McpCatalogEntry,
  McpProbe,
  McpRegistryList,
  McpRegistryServer,
  McpServer,
} from "@locksmith/control-plane-client";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ExternalLink } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Icon, ago } from "../kit";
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

/** The registry refuses a shorter search. */
const MIN_SEARCH = 3;

const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);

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
  /** A page of the MCP Registry's servers, all of them or those matching a search; leave out to list the curated servers only. */
  searchRegistry?: (q: string, cursor?: string) => Promise<McpRegistryList>;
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
  const [next, setNext] = useState<string | null>(null);
  const [reading, setReading] = useState<"first" | "more" | null>(null);
  const [registryFailed, setRegistryFailed] = useState(false);
  const asked = useRef(0);
  const readRegistry = useCallback(
    (search: string, cursor?: string) => {
      if (!searchRegistry) return;
      // An answer to an earlier search is dropped.
      const mine = ++asked.current;
      setReading(cursor ? "more" : "first");
      setRegistryFailed(false);
      searchRegistry(search, cursor).then(
        (page) => {
          if (mine !== asked.current) return;
          setReading(null);
          setNext(page.next_cursor);
          setRegistry((had) => {
            const kept = cursor ? had : [];
            const seen = new Set(kept.map((e) => e.listing_id));
            return [...kept, ...page.items.filter((e) => !seen.has(e.listing_id))];
          });
        },
        () => {
          if (mine !== asked.current) return;
          setReading(null);
          setRegistryFailed(true);
          if (!cursor) {
            setRegistry([]);
            setNext(null);
          }
        },
      );
    },
    [searchRegistry],
  );
  const address = /^https:\/\/\S+$/i.test(q.trim()) ? q.trim() : null;
  const search = address ? null : q.trim();
  const tooShort = !!search && search.length < MIN_SEARCH;
  // All of the registry when the panel opens, then what matches, a moment after the last key press.
  useEffect(() => {
    if (search === null) return;
    if (tooShort) {
      setRegistry([]);
      setNext(null);
      setReading(null);
      setRegistryFailed(false);
      return;
    }
    const t = setTimeout(() => readRegistry(search), search ? 250 : 0);
    return () => {
      clearTimeout(t);
      asked.current++;
    };
  }, [search, tooShort, readRegistry]);
  // A registry entry rarely says how its server signs in, so its address is tried first. One that can't be tried opens
  // its form all the same: connecting it says what is wrong.
  const connectRegistry = (e: McpRegistryServer, found?: McpProbe) => {
    if (!probe || !onConnectProbed) return onConnectRegistry?.(e);
    const connect = (p: McpProbe) => {
      const known = p.catalog_key ? catalog.find((c) => c.catalog_key === p.catalog_key) : undefined;
      if (known) onConnect(known);
      else onConnectProbed({ ...p, registry: p.registry ?? e, display_name: e.title });
    };
    if (found) return connect(found);
    setTrying(true);
    probe(e.url).then(
      (p) => {
        setTrying(false);
        connect(p);
      },
      () => {
        setTrying(false);
        onConnectRegistry?.(e);
      },
    );
  };
  const [trying, setTrying] = useState(false);
  const [tried, setTried] = useState<{ url: string; problem?: string } | null>(null);
  const tryAddress = (url: string) => {
    if (!probe) return;
    setTrying(true);
    setTried(null);
    probe(url).then(
      (p) => {
        setTrying(false);
        const known = p.catalog_key ? catalog.find((e) => e.catalog_key === p.catalog_key) : undefined;
        if (known) setPicked(known);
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
  // A place to start, before anyone searches. Each server is in its category too.
  const popular = q.trim()
    ? []
    : [...catalog].filter((e) => e.popular_rank !== null).sort((a, b) => a.popular_rank! - b.popular_rank!);
  const row = (e: McpCatalogEntry) => (
    <li key={e.catalog_key} className="min-w-0">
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
        {connected(e) > 0 && <Badge variant="secondary">Connected</Badge>}
      </Button>
    </li>
  );
  return (
    <>
      {!picked && !pickedRegistry && (
        <Modal wide onClose={onClose} label="Add an MCP server">
          <ModalHeader>
            <ModalTitle>Add an MCP server</ModalTitle>
            <ModalDescription>Pick a server from Smith MCP, or add one by its address.</ModalDescription>
            <DocsLink topic="mcp" />
          </ModalHeader>
          <ModalBody className="grid content-start gap-5">
            {/* The list is long: the search stays in reach while it scrolls. */}
            <div className="sticky top-0 z-10 bg-background py-1">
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
            </div>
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
              </section>
            )}
            {!address &&
              shown.length === 0 &&
              registry.length === 0 &&
              !reading &&
              !next &&
              !registryFailed &&
              !tooShort && (
                <EmptyState kind="no-results" size="compact" title="No server matches">
                  Try another name, or add a custom server.
                </EmptyState>
              )}
            {popular.length > 0 && (
              <section aria-label="Popular" className="grid gap-1">
                <h3 className="m-0 px-2 text-[13px] font-medium text-muted-foreground">Popular</h3>
                <ul className="m-0 grid list-none gap-0.5 p-0 sm:grid-cols-2">{popular.map(row)}</ul>
              </section>
            )}
            {CATEGORIES.map((c) => {
              const list = shown.filter((e) => e.category === c);
              if (list.length === 0) return null;
              return (
                <section key={c} aria-label={CATEGORY_LABELS[c]} className="grid gap-1">
                  <h3 className="m-0 px-2 text-[13px] font-medium text-muted-foreground">{CATEGORY_LABELS[c]}</h3>
                  <ul className="m-0 grid list-none gap-0.5 p-0">{list.map(row)}</ul>
                </section>
              );
            })}
            <section aria-label="Custom" className="grid gap-1">
              <h3 className="m-0 px-2 text-[13px] font-medium text-muted-foreground">Custom</h3>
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
            {tooShort && searchRegistry && (
              <p role="status" className="m-0 px-2 text-[12px] text-muted-foreground">
                Type at least {MIN_SEARCH} characters to search the MCP Registry.
              </p>
            )}
            {!address && (registry.length > 0 || reading || next || registryFailed) && (
              <section aria-label="From the MCP Registry" className="grid gap-1">
                <h3 className="m-0 px-2 text-[13px] font-medium text-muted-foreground">From the MCP Registry</h3>
                <p className="m-0 px-2 text-[12px] text-muted-foreground">
                  Not reviewed by Locksmith. Check a server's publisher before you connect it.
                </p>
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
                        {e.deprecated && <Badge variant="outline">Deprecated</Badge>}
                        {servers.some((s) => s.url === e.url) && <Badge variant="secondary">Connected</Badge>}
                      </Button>
                    </li>
                  ))}
                </ul>
                {registryFailed && (
                  <p role="alert" className="m-0 px-2 text-[13px] text-destructive">
                    The MCP Registry could not be read.
                  </p>
                )}
                {(reading || next || registryFailed) && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="mx-2 mt-1 justify-self-start"
                    disabled={!!reading}
                    onClick={() => readRegistry(q.trim(), next ?? undefined)}
                  >
                    {reading && <Spinner />}
                    {reading ? "Loading servers…" : registryFailed ? "Try again" : "Show more"}
                  </Button>
                )}
              </section>
            )}
          </ModalBody>
        </Modal>
      )}
      {pickedRegistry && (
        <RegistryDetail
          entry={pickedRegistry}
          connected={servers.filter((s) => s.url === pickedRegistry.url).length}
          onBack={() => setPickedRegistry(null)}
          busy={trying}
          probe={probe}
          onConnect={(found) => connectRegistry(pickedRegistry, found)}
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
      <dt className="text-[13px] font-medium text-muted-foreground">{label}</dt>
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

/** How a server that was asked signs its users in. */
const SIGN_INS: Record<McpProbe["sign_in"], string> = {
  none: "None: it answers without one.",
  key: "A key in a header, kept as a secret in Locksmith.",
  oauth: "OAuth: each user signs in with their own account.",
};

/** A server from the MCP Registry: what it says it does, its sign-in, its links, and Connect. */
function RegistryDetail({
  entry: e,
  connected,
  busy,
  probe,
  onBack,
  onConnect,
}: {
  entry: McpRegistryServer;
  connected: number;
  /** Its address is being tried. */
  busy: boolean;
  /** Ask the server for its sign-in and tools; leave out when it can't be asked from here. */
  probe?: (url: string) => Promise<McpProbe>;
  onBack: () => void;
  /** With what the server said, when it was already asked. */
  onConnect: (found?: McpProbe) => void;
}) {
  const [found, setFound] = useState<McpProbe | null>(null);
  const [asking, setAsking] = useState(false);
  const [problem, setProblem] = useState("");
  const ask = () => {
    setAsking(true);
    setProblem("");
    probe?.(e.url)
      .then(setFound, (x: Error) => setProblem(x.message))
      .finally(() => setAsking(false));
  };
  return (
    <Modal wide onClose={onBack}>
      <ModalHeader icon={<ServerLogo icon={e.icon} name={e.title} size={18} className="text-foreground" />}>
        <ModalTitle>{e.title}</ModalTitle>
        <ModalDescription>{e.description}</ModalDescription>
        <Badge variant="outline" className="w-fit">
          From the MCP Registry
        </Badge>
      </ModalHeader>
      <ModalBody>
        {e.deprecated && (
          <Alert className="mb-5">
            <AlertDescription>
              Its publisher marked this server as deprecated.
              {e.deprecation_note ? ` They say: ${e.deprecation_note}` : " Look for its replacement first."}
            </AlertDescription>
          </Alert>
        )}
        <dl className="m-0 grid gap-5">
          <Fact label="Publisher">
            <span className="flex flex-wrap items-center gap-2">
              {e.publisher} <span className="mono text-muted-foreground">({e.name})</span>
              <Badge variant="secondary">
                {e.publisher_proof === "github" ? "GitHub account verified" : "Domain verified"}
              </Badge>
            </span>
          </Fact>
          <Fact label="Sign-in">
            {e.header && (!found || found.sign_in === "key") ? (
              <>
                A key in the <span className="mono">{e.header}</span> header, kept as a secret in Locksmith, so agents
                never hold it.{e.header_hint ? ` The registry says: ${e.header_hint}` : ""}
              </>
            ) : found ? (
              SIGN_INS[found.sign_in]
            ) : (
              "None listed. Connect finds out."
            )}
          </Fact>
          <Fact label="Tools">
            {connected > 0 ? (
              "Connected. Its Tools tab lists them."
            ) : found?.tools.length ? (
              <ul aria-label="Tools" className="m-0 grid max-h-60 list-none gap-2 overflow-y-auto p-0">
                {found.tools.map((x) => (
                  <li key={x.name} className="grid gap-0.5">
                    <span className="mono">{x.name}</span>
                    {x.description && (
                      <span className="line-clamp-2 text-[12px] text-muted-foreground">{x.description}</span>
                    )}
                  </li>
                ))}
              </ul>
            ) : found ? (
              found.sign_in === "none" ? (
                "It lists none."
              ) : (
                "It lists them only after a sign-in. You see them when you connect it."
              )
            ) : (
              <span className="grid justify-items-start gap-2">
                Listed when you connect it. Nobody can call one until you add an access rule.
                {probe && (
                  <Button type="button" variant="outline" size="sm" disabled={asking || busy} onClick={ask}>
                    {asking && <Spinner />}
                    {asking ? "Asking the server…" : "Show tools"}
                  </Button>
                )}
                {problem && (
                  <span role="alert" className="text-destructive">
                    {problem}
                  </span>
                )}
              </span>
            )}
          </Fact>
          <Fact label="Address">
            <span className="mono break-all">{e.url}</span>
          </Fact>
          {e.version && <Fact label="Version">{e.version}</Fact>}
          {e.updated_at && <Fact label="Last updated">{ago(Math.floor(Date.parse(e.updated_at) / 1000))}</Fact>}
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
      </ModalBody>
      <ModalFooter>
        <Button type="button" variant="outline" onClick={onBack}>
          Back
        </Button>
        <Button type="button" disabled={busy || asking} onClick={() => onConnect(found ?? undefined)}>
          {busy && <Spinner />}
          {busy ? "Trying the address…" : "Connect"}
        </Button>
      </ModalFooter>
    </Modal>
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
    <Modal wide onClose={onBack}>
      <ModalHeader
        icon={<ServerLogo catalogKey={e.catalog_key} name={e.display_name} size={18} className="text-foreground" />}
      >
        <ModalTitle>{e.display_name}</ModalTitle>
        <ModalDescription>{e.summary}</ModalDescription>
      </ModalHeader>
      <ModalBody>
        <dl className="m-0 grid gap-5">
          <Fact label="Publisher">{e.publisher}</Fact>
          <Fact label="Sign-in">
            {e.oauth ? (
              <>
                Each user signs in with their own {e.display_name} account (OAuth), and their agents use it.
                {!e.oauth_only && (
                  <>
                    {" "}
                    Or one key for everyone: {lowerFirst(e.credential_hint)}, kept as a secret in Locksmith.
                    {e.credential_optional && " It also works with no sign-in."}
                  </>
                )}
              </>
            ) : e.auth === "none" ? (
              "None. The server takes no credential."
            ) : e.credential_optional ? (
              <>
                None needed. To use your own account, connect it with {lowerFirst(e.credential_hint)}, kept as a secret
                in Locksmith so agents never hold it.
              </>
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
      </ModalBody>
      <ModalFooter>
        <Button type="button" variant="outline" onClick={onBack}>
          Back
        </Button>
        <Button type="button" onClick={onConnect}>
          Connect
        </Button>
      </ModalFooter>
    </Modal>
  );
}
