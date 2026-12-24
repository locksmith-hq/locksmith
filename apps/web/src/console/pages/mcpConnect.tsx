// Connect an AI tool: a gallery of every client in the integrations catalog (`@locksmith/integrations`), with its
// real logo. Choosing one opens a side panel with numbered steps: the best way to add it first, then sign-in, then a
// first thing to try. Adding a client to the catalog adds it here; nothing in this file names a client.
import { DocsLink } from "../docs";
import { ICONS, INTEGRATIONS, render, type Integration, type Rendered, type Server } from "@locksmith/integrations";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { Button } from "@locksmith-hq/ui/button";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { Item, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@locksmith-hq/ui/sheet";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { StepList, StepListItem } from "@locksmith-hq/ui/step-list";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ChevronDown, CircleCheck, ExternalLink } from "lucide-react";
import { useEffect, useState } from "react";
import { defaultIssuer, mcpAddresses, readIssuer } from "../agentLogin";
import { account, type Agent } from "../data";
import { isLive } from "../live";

export type Where = "cloud" | "hub" | "local";

/** The agent sign-in's issuer, once the API has said it. */
function useIssuer(): string {
  const [issuer, setIssuer] = useState(defaultIssuer);
  useEffect(() => {
    if (!isLive()) return;
    let shown = true;
    void readIssuer().then((i) => shown && setIssuer(i));
    return () => {
      shown = false;
    };
  }, []);
  return issuer;
}

const KINDS: [Integration["kind"] | "all", string][] = [
  ["all", "All"],
  ["ide", "Coding tools"],
  ["app", "Chat apps"],
  ["framework", "Agent code"],
];

const HOW: Record<Rendered["kind"], string> = {
  marketplace: "From its marketplace",
  deeplink: "One click",
  steps: "In its settings",
  cli: "One command",
  config: "A config file",
  code: "A few lines of code",
};

/** The server a client connects to. Tools a person uses sign in as that person; agent code signs in as its agent.
 * The gateway is not named `locksmith`: that is the local server `smith init` writes into a repository, and a client
 * that merges user and project settings (Codex) refuses to start when one name is both a URL and a command. */
function serverFor(where: Where, url: string, kind: Integration["kind"], issuer: string): Server {
  if (where === "local") return { transport: "stdio", name: "locksmith", command: "smith", args: ["mcp"] };
  const at = { transport: "http", name: where === "hub" ? "locksmith-hub" : "locksmith-gateway", url } as const;
  return where === "hub" || kind !== "framework" ? { ...at, auth: "oauth" } : { ...at, auth: "agent", issuer };
}

/** A client's logo. One-colour logos are drawn in the text colour so they read in light and dark themes. */
export function Logo({ id, size = 28, className }: { id: string; size?: number; className?: string }) {
  const icon = ICONS[id] ?? ICONS["other"];
  return icon ? <BrandIcon svg={icon.svg} mono={icon.mono} size={size} className={className} /> : null;
}

/** The catalog entry that best matches a client's reported name ("Claude Code", "Cursor"...). */
export function integrationFor(app: string): string {
  const a = app.toLowerCase();
  return INTEGRATIONS.find((i) => i.name.toLowerCase().startsWith(a) || i.id === a)?.id ?? "other";
}

function Way({ r, client }: { r: Rendered; client: string }) {
  if (r.href)
    return (
      <Button asChild>
        <a href={r.href} {...(r.href.startsWith("https:") ? { target: "_blank", rel: "noreferrer" } : {})}>
          <Logo id={client} size={18} /> {r.label}
        </a>
      </Button>
    );
  const language =
    r.kind === "cli" ? "bash" : r.kind === "steps" ? undefined : r.language === "typescript" ? "ts" : r.language;
  return (
    <>
      {r.file && (
        <p className="mc-file">
          In <code>{r.file}</code>
        </p>
      )}
      <CodeBlock>
        <CodeBlockContent language={language} wrap={r.kind === "steps" || r.kind === "cli"}>
          {r.text ?? ""}
        </CodeBlockContent>
        {r.kind !== "steps" && (
          <CodeBlockActions>
            <CodeBlockCopyButton value={r.text ?? ""} />
          </CodeBlockActions>
        )}
      </CodeBlock>
    </>
  );
}

/** The catalog entry of an agent's product ("OpenAI Codex", "Claude Code"), when it is one the catalog has. */
function toolOf(product: string | null | undefined): string | undefined {
  const p = product?.toLowerCase().replace("visual studio code", "vs code");
  if (!p) return undefined;
  // The longest name first, so Claude Code is not taken for Claude.
  return INTEGRATIONS.map((i) => ({ id: i.id, name: i.name.toLowerCase().replace(/ \(.*/, "") }))
    .sort((x, y) => y.name.length - x.name.length)
    .find((i) => p.includes(i.name))?.id;
}

/** The agent this tool became while the panel was open, by name: each Allow makes a new agent. One the catalog knows as
 * another tool is not it; one it does not know may be. */
function useAllowed(tool: string, agents: readonly Agent[] | undefined): string | undefined {
  const [before] = useState(() => new Set(agents?.map((a) => a.name)));
  const me = account.email;
  if (!me) return undefined;
  return agents?.find(
    (a) =>
      !before.has(a.name) &&
      a.profile?.type === "person" &&
      a.profile.person?.email === me &&
      (toolOf(a.profile.product) ?? tool) === tool,
  )?.name;
}

/** Whether the user allowed the tool, so nobody has to go and look. The console does not hear whether the tool then took
 * its token, so it says no more than that: the last step shows it works. */
function SignInState({ name, allowed }: { name: string; allowed: string | undefined }) {
  return (
    <p className="mc-after flex items-center gap-2" role="status">
      {allowed ? (
        <>
          <CircleCheck className="size-4 shrink-0 text-success" aria-hidden />
          <span>
            Allowed. It is <b className="font-semibold">{allowed}</b> under{" "}
            <a className="ls-link" href="#/access/agents">
              Agents
            </a>
            .
          </span>
        </>
      ) : (
        <>
          <Spinner className="shrink-0" aria-hidden /> Waiting for {name} to sign in
        </>
      )}
    </p>
  );
}

function Steps({ i, server, agents }: { i: Integration; server: Server; agents: readonly Agent[] | undefined }) {
  const allowed = useAllowed(i.id, agents);
  const [first, ...more] = render(i, server);
  if (!first) return null;
  const oauth = server.transport === "http" && server.auth === "oauth";
  return (
    <div className="mc-steps">
      <StepList>
        {i.kind === "framework" && (
          <StepListItem title="Create the agent">
            <p>
              Under{" "}
              <a className="ls-link" href="#/access/agents">
                Agents
              </a>
              , choose New agent. It shows two settings to copy, <code>LOCKSMITH_AGENT_ID</code> and{" "}
              <code>LOCKSMITH_ENROLLMENT_SECRET</code>: put them where the code runs, from your secret store.
            </p>
          </StepListItem>
        )}
        <StepListItem title={`Add Locksmith to ${i.name}`}>
          <Way r={first} client={i.id} />
          {first.note && <p className="mc-after">{first.note}</p>}
        </StepListItem>
        {server.transport === "stdio" ? (
          <StepListItem title="Keep the desktop app open">
            <p>The command talks to the Locksmith app on this machine. Unlock it once and you are done.</p>
          </StepListItem>
        ) : oauth ? (
          <StepListItem title="Sign in and choose Allow">
            <p>
              {i.name} opens Locksmith in your browser. After you allow it, it becomes an agent of this workspace and
              can use only the secrets you can, without ever seeing their values.
            </p>
            {agents && <SignInState name={i.name} allowed={allowed} />}
          </StepListItem>
        ) : null}
        <StepListItem title="Try it">
          <p>
            {i.kind === "framework"
              ? "List the tools your agent now has: you should see list_my_keys and relay_http_request. It renews its sign-in by itself."
              : "Ask: “Which Locksmith keys can I use?” The answer lists key names, never values."}
          </p>
        </StepListItem>
      </StepList>
      {more.length > 0 && (
        <Collapsible className="mc-more">
          <CollapsibleTrigger asChild>
            <Button variant="ghost" size="sm" type="button">
              Other ways to add it <ChevronDown aria-hidden />
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent>
            {more.map((r, n) => (
              <div key={n} className="mc-way">
                <h4>{r.label}</h4>
                <Way r={r} client={i.id} />
                {r.note && <p className="mc-after">{r.note}</p>}
              </div>
            ))}
          </CollapsibleContent>
        </Collapsible>
      )}
      <a className="mc-docs" href={i.docs} target="_blank" rel="noreferrer">
        {i.name} documentation <ExternalLink aria-hidden />
      </a>
    </div>
  );
}

/** The lines that connect an agent's own code to the gateway, for the framework picked: they read the agent's two
 * settings from the environment, so they hold nothing of this agent and can go in a repository. */
export function FrameworkCode() {
  const url = mcpAddresses().agent;
  const issuer = useIssuer();
  const [id, setId] = useState<string | null>(null);
  if (url === undefined) return null;
  const ways = INTEGRATIONS.flatMap((i) => {
    const code = i.kind === "framework" ? render(i, serverFor("cloud", url, i.kind, issuer))[0] : undefined;
    return code ? [{ i, code }] : [];
  });
  const chosen = ways.find((w) => w.i.id === id) ?? ways[0];
  if (!chosen) return null;
  return (
    <>
      <ToggleGroup
        type="single"
        variant="outline"
        size="sm"
        value={chosen.i.id}
        onValueChange={(v) => v && setId(v)}
        aria-label="Framework"
        className="flex-wrap"
      >
        {ways.map(({ i }) => (
          <ToggleGroupItem key={i.id} value={i.id}>
            <Logo id={i.id} size={16} /> {i.name}
          </ToggleGroupItem>
        ))}
      </ToggleGroup>
      <div className="max-h-56 overflow-y-auto">
        <Way r={chosen.code} client={chosen.i.id} />
      </div>
    </>
  );
}

/** Every catalog client that can connect `where`, as a filterable grid of cards; a card opens its steps. With the
 * workspace's `agents`, the steps say when the tool has connected. */
export function Gallery({ where, url, agents }: { where: Where; url: string; agents?: readonly Agent[] | undefined }) {
  const [kind, setKind] = useState<(typeof KINDS)[number][0]>("all");
  const [open, setOpen] = useState<string | null>(null);
  const issuer = useIssuer();
  const usable = INTEGRATIONS.map((i) => ({ i, first: render(i, serverFor(where, url, i.kind, issuer))[0] })).filter(
    (x): x is { i: Integration; first: Rendered } => x.first !== undefined,
  );
  const kinds = KINDS.filter(([k]) => k === "all" || usable.some((x) => x.i.kind === k));
  const shown = usable.filter((x) => kind === "all" || x.i.kind === kind);
  const chosen = usable.find((x) => x.i.id === open)?.i;
  return (
    <>
      {kinds.length > 2 && (
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={kind}
          onValueChange={(v) => v && setKind(v as typeof kind)}
          aria-label="Show"
          className="mc-filter"
        >
          {kinds.map(([k, label]) => (
            <ToggleGroupItem key={k} value={k}>
              {label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      )}
      <ul className="mc-grid">
        {shown.map(({ i, first }) => (
          <li key={i.id}>
            <Item asChild variant="outline" size="sm">
              <button type="button" onClick={() => setOpen(i.id)}>
                <ItemMedia>
                  <Logo id={i.id} />
                </ItemMedia>
                <ItemContent>
                  <ItemTitle>{i.name}</ItemTitle>
                  <ItemDescription>{HOW[first.kind]}</ItemDescription>
                </ItemContent>
              </button>
            </Item>
          </li>
        ))}
      </ul>
      <Sheet open={chosen !== undefined} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="mc-sheet">
          {chosen && (
            <>
              <SheetHeader icon={<Logo id={chosen.id} size={18} className="text-foreground" />}>
                <SheetTitle>Connect {chosen.name}</SheetTitle>
                <SheetDescription>Three steps. Your secrets never reach {chosen.name}.</SheetDescription>
                <DocsLink topic="connect" />
              </SheetHeader>
              <SheetBody>
                <Steps i={chosen} server={serverFor(where, url, chosen.kind, issuer)} agents={agents} />
              </SheetBody>
            </>
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}
