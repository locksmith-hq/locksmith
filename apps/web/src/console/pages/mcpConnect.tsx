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
import { StepList, StepListItem } from "@locksmith-hq/ui/step-list";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ChevronDown, ExternalLink } from "lucide-react";
import { useState } from "react";

export type Where = "cloud" | "hub" | "local";
const TOKEN_ENV = "LOCKSMITH_MCP_TOKEN";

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

/** The server a client connects to. Tools a person uses sign in as that person; agent code uses the agent's token.
 * The gateway is not named `locksmith`: that is the local server `smith init` writes into a repository, and a client
 * that merges user and project settings (Codex) refuses to start when one name is both a URL and a command. */
function serverFor(where: Where, url: string, kind: Integration["kind"]): Server {
  if (where === "local") return { transport: "stdio", name: "locksmith", command: "smith", args: ["mcp"] };
  const auth = where === "hub" || kind !== "framework" ? "oauth" : "token";
  return {
    transport: "http",
    name: where === "hub" ? "locksmith-hub" : "locksmith-gateway",
    url,
    auth,
    tokenEnv: TOKEN_ENV,
  };
}

/** A client's logo. One-colour logos are drawn in the text colour so they read in light and dark themes. */
export function Logo({ id, size = 28 }: { id: string; size?: number }) {
  const icon = ICONS[id] ?? ICONS["other"];
  return icon ? <BrandIcon svg={icon.svg} mono={icon.mono} size={size} /> : null;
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
        <a href={r.href}>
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

function Steps({ i, where, url }: { i: Integration; where: Where; url: string }) {
  const server = serverFor(where, url, i.kind);
  const [first, ...more] = render(i, server);
  if (!first) return null;
  const oauth = server.transport === "http" && server.auth === "oauth";
  return (
    <div className="mc-steps">
      <StepList>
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
          </StepListItem>
        ) : (
          <StepListItem title="Give it the agent's token">
            <p>
              Put the token in <code>{TOKEN_ENV}</code> where the code runs. You get it once, when you create the agent
              under Agents.
            </p>
          </StepListItem>
        )}
        <StepListItem title="Try it">
          <p>
            {i.kind === "framework"
              ? "List the tools your agent now has: you should see list_my_keys and relay_http_request."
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

/** Every catalog client that can connect `where`, as a filterable grid of cards; a card opens its steps. */
export function Gallery({ where, url }: { where: Where; url: string }) {
  const [kind, setKind] = useState<(typeof KINDS)[number][0]>("all");
  const [open, setOpen] = useState<string | null>(null);
  const usable = INTEGRATIONS.map((i) => ({ i, first: render(i, serverFor(where, url, i.kind))[0] })).filter(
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
              <SheetHeader>
                <div className="mc-head">
                  <Logo id={chosen.id} size={40} />
                  <div className="min-w-0">
                    <SheetTitle>Connect {chosen.name}</SheetTitle>
                    <SheetDescription>Three steps. Your secrets never reach {chosen.name}.</SheetDescription>
                    <DocsLink topic="connect" />
                  </div>
                </div>
              </SheetHeader>
              <SheetBody>
                <Steps i={chosen} where={where} url={url} />
              </SheetBody>
            </>
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}
