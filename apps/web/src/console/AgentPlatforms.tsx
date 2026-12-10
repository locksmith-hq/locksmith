// Agent Gateway > Agents > Agent platforms: the platforms Locksmith trusts to sign Workload Authorization Grants.
// A platform is not an agent. Each of its agents becomes an agent of its own the first time it signs in, and starts
// with the access set here.
import { useState } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { GATEWAY_PLACEHOLDER, agentAddresses } from "./agentLogin";
import { projects } from "./data";
import { Empty, Head, Icon, ago, plural, warn } from "./kit";
import { agentPlatforms, isLive, platformAccessNames, send, workloadIdentities } from "./live";

/** A trusted agent platform as the page shows it. `access` items are "project" or "project/environment". */
export interface Platform {
  name: string;
  issuer: string;
  workspace: string | null;
  access: string[];
  last: number | null;
}

const fromApi = (): Platform[] =>
  agentPlatforms().map((w) => ({
    name: w.name,
    issuer: w.issuer ?? "",
    workspace: w.conditions.find((c) => c.claim === "workspace")?.pattern ?? null,
    access: platformAccessNames(w),
    last: w.last_used_at ? Math.floor(Date.parse(w.last_used_at) / 1000) : null,
  }));

/** The MCP server address a platform's agents connect to, or null when the console does not know the gateway's. */
export const mcpAddress = (gateway = agentAddresses().gateway) =>
  gateway === GATEWAY_PLACEHOLDER ? null : `${gateway}/mcp`;

/** Agent platforms by the domain that issues their grants, and the kit logo each one gets. */
const ISSUER_LOGOS: [domain: string, logo: string][] = [
  ["anthropic.com", "claude"],
  ["claude.ai", "claude"],
  ["openai.com", "openai"],
  ["google.com", "gemini"],
  ["googleapis.com", "gemini"],
];

/** The kit logo for a platform: from its issuer's domain, else whatever its name says (null: the plain icon). */
export function platformLogo(issuer: string): string | null {
  let host: string;
  try {
    host = new URL(issuer).hostname.toLowerCase();
  } catch {
    return null;
  }
  return ISSUER_LOGOS.find(([d]) => host === d || host.endsWith(`.${d}`))?.[1] ?? null;
}

/** Checks the add form. Answers the field to fix and why, or null when it can be sent. */
export function checkPlatform(
  f: { name: string; issuer: string },
  taken: readonly string[],
): { field: "name" | "issuer"; message: string } | null {
  if (!f.name.trim()) return { field: "name", message: "Give the platform a name" };
  if (taken.includes(f.name.trim()))
    return { field: "name", message: `${f.name.trim()} is taken by a platform or a machine. Pick another name` };
  let url: URL;
  try {
    url = new URL(f.issuer.trim());
  } catch {
    return { field: "issuer", message: "Paste the platform's issuer URL, starting with https://" };
  }
  if (url.protocol !== "https:") return { field: "issuer", message: "The issuer URL must start with https://" };
  return null;
}

/** "Everything in acme-api", "acme-api/staging" or "Nothing": what a platform's new agents start with. */
const accessText = (a: string) => (a.includes("/") ? a : `Everything in ${a}`);
const isProd = (a: string) => {
  const [project, env] = a.split("/");
  const p = projects.find((x) => x.id === project);
  return env ? (p?.prod.includes(env) ?? false) : (p?.prod.length ?? 0) > 0;
};

export function AgentPlatforms({ say }: { say: (m: string) => void }) {
  const [list, setList] = useState<Platform[]>(() => (isLive() ? fromApi() : []));
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<Platform | null>(null);
  const remove = (p: Platform) =>
    send((r) => r.revokeMachine(p.name)).then(() => {
      setList((l) => l.filter((x) => x.name !== p.name));
      say(`Removed ${p.name}. Its agents can no longer sign in with its grants`);
    });
  const rows: DataTableRow[] = list.map((p) => ({
    id: p.name,
    platform: (
      <span className="flex min-w-0 items-center gap-2.5">
        <AgentLogo logo={platformLogo(p.issuer)} name={p.name} type="service" size={28} />
        <span className="grid min-w-0 gap-0.5">
          <span className="strong truncate">{p.name}</span>
          <span className="small mono truncate text-muted-foreground" title={p.issuer}>
            {p.issuer}
          </span>
        </span>
      </span>
    ),
    access: p.access.length ? (
      <span className="grid gap-1">
        {p.access.map((a) => (
          <span key={a} className="small flex items-center gap-1.5">
            {accessText(a)}
            {isProd(a) && <Badge className="tag-prod">Production</Badge>}
          </span>
        ))}
      </span>
    ) : (
      <span className="text-muted-foreground">Nothing: give each agent access after it signs in</span>
    ),
    workspace: p.workspace ? (
      <span className="mono small">{p.workspace}</span>
    ) : (
      <span className="text-muted-foreground">Any</span>
    ),
    last: <span className="text-muted-foreground">{p.last === null ? "Not yet" : ago(p.last)}</span>,
    actions: <RowActions name={p.name} actions={[{ label: "Remove", run: () => setRemoving(p), danger: true }]} />,
  }));
  return (
    <section>
      <Head
        title="Agent platforms"
        sub="Platforms whose agents sign in with a short-lived grant the platform signs. Nothing is stored for them. Each agent on a platform becomes an agent here the first time it signs in, with the starting access you set."
      >
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add platform
        </Button>
      </Head>
      {list.length === 0 ? (
        <Empty icon="sessions">
          <b>No agent platforms yet.</b> Add one to let its agents connect to the gateway without an access key.
        </Empty>
      ) : (
        <div className="table-wrap">
          <DataTable
            columns={[
              { key: "platform", label: "Platform" },
              { key: "access", label: "New agents start with" },
              { key: "workspace", label: "Platform workspace" },
              { key: "last", label: "Last sign-in" },
              { key: "actions", label: "", num: true },
            ]}
            rows={rows}
          />
        </div>
      )}
      {list.length > 0 && <Connect />}
      {adding && (
        <AddPlatform
          // Platforms and machines share one list of names on the control plane.
          taken={[...new Set([...list.map((p) => p.name), ...workloadIdentities().map((w) => w.name)])]}
          onClose={() => setAdding(false)}
          onAdded={(p) => {
            setList((l) => [...l, p]);
            setAdding(false);
            say(`Added ${p.name}`);
          }}
        />
      )}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => (removing ? remove(removing).catch((e: Error) => warn(e.message)) : undefined)}
        title={`Remove ${removing?.name ?? ""}?`}
        confirmLabel="Remove"
      >
        Its agents can no longer sign in with the platform's grants. The agents it already created stay on the Agents
        page with their access until you remove them.
      </ConfirmDialog>
    </section>
  );
}

/** What to set on the platform's side: the MCP server address of this gateway. */
function Connect() {
  const address = mcpAddress();
  return (
    <div className="mt-6 grid gap-2">
      <h2 className="text-base font-semibold">Connect from the platform</h2>
      {address ? (
        <>
          <p className="small text-muted-foreground">
            On the platform, add this MCP server with its workload identity credential. Nothing else is needed.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="mono rounded border px-2 py-1">{address}</code>
            <CopyButton value={address} label="MCP server address" />
          </div>
        </>
      ) : (
        <p className="small text-muted-foreground">
          This console does not know the gateway's address, so it cannot show the MCP server to add on the platform. Ask
          whoever runs this install for the gateway address, and add /mcp to it.
        </p>
      )}
    </div>
  );
}

function AddPlatform({
  taken,
  onClose,
  onAdded,
}: {
  taken: readonly string[];
  onClose: () => void;
  onAdded: (p: Platform) => void;
}) {
  const [name, setName] = useState("");
  const [issuer, setIssuer] = useState("");
  const [workspace, setWorkspace] = useState("");
  const [access, setAccess] = useState<string[]>([]);
  const [error, setError] = useState<{ field: "name" | "issuer"; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const toggle = (a: string, on: boolean) =>
    setAccess((l) => {
      const project = a.split("/")[0]!;
      // A whole project covers its environments, so picking it clears them.
      const rest = a.includes("/") ? l : l.filter((x) => !x.startsWith(`${project}/`));
      return on ? [...rest.filter((x) => x !== a), a] : rest.filter((x) => x !== a);
    });
  const submit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const bad = checkPlatform({ name, issuer }, taken);
    setError(bad);
    if (bad) return;
    const p: Platform = {
      name: name.trim(),
      issuer: issuer.trim(),
      workspace: workspace.trim() || null,
      access,
      last: null,
    };
    setBusy(true);
    send((r) => r.addPlatform({ ...p, workspace: p.workspace ?? undefined }))
      .then(
        () => onAdded(p),
        (err: Error) => warn(err.message),
      )
      .finally(() => setBusy(false));
  };
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
        <form className="flex h-full min-h-0 flex-col" onSubmit={submit} aria-label="Add platform" noValidate>
          <SheetHeader>
            <SheetTitle>Add platform</SheetTitle>
            <SheetDescription>
              Trust grants signed by an agent platform. Its agents sign in without an access key.
            </SheetDescription>
          </SheetHeader>
          <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
            <Field data-invalid={error?.field === "name" || undefined}>
              <FieldLabel htmlFor="platform-name">Name</FieldLabel>
              <Input
                id="platform-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                autoFocus
                autoComplete="off"
                placeholder="Claude agents"
              />
              {error?.field === "name" && <FieldError>{error.message}</FieldError>}
            </Field>
            <Field data-invalid={error?.field === "issuer" || undefined}>
              <FieldLabel htmlFor="platform-issuer">Issuer URL</FieldLabel>
              <Input
                id="platform-issuer"
                value={issuer}
                onChange={(e) => setIssuer(e.target.value)}
                type="url"
                autoComplete="off"
                spellCheck={false}
                className="mono"
                placeholder="https://identity.example.com/issuers/…"
              />
              {error?.field === "issuer" ? (
                <FieldError>{error.message}</FieldError>
              ) : (
                <FieldDescription>Copy it from the platform's workload identity settings.</FieldDescription>
              )}
            </Field>
            <Field>
              <FieldLabel htmlFor="platform-workspace">Platform workspace (optional)</FieldLabel>
              <Input
                id="platform-workspace"
                value={workspace}
                onChange={(e) => setWorkspace(e.target.value)}
                autoComplete="off"
                spellCheck={false}
                className="mono"
              />
              <FieldDescription>Only agents of this workspace on the platform may sign in.</FieldDescription>
            </Field>
            <FieldSet>
              <FieldLegend>New agents start with</FieldLegend>
              <FieldDescription>
                Every agent of this platform gets this access when it first signs in. Change an agent's access on its
                own page later.
              </FieldDescription>
              <div className="grid gap-3" role="group" aria-label="New agents start with">
                {projects.map((p) => {
                  const whole = access.includes(p.id);
                  return (
                    <div key={p.id} className="grid gap-1.5">
                      <label className="flex items-center gap-2 text-sm font-medium">
                        <Checkbox checked={whole} onCheckedChange={(v) => toggle(p.id, v === true)} />
                        Everything in {p.id}
                      </label>
                      <div className="ml-6 flex flex-wrap gap-x-4 gap-y-1.5">
                        {p.envs.map((env) => {
                          const a = `${p.id}/${env}`;
                          return (
                            <label key={env} className="flex items-center gap-2 text-sm">
                              <Checkbox
                                checked={whole || access.includes(a)}
                                disabled={whole}
                                onCheckedChange={(v) => toggle(a, v === true)}
                              />
                              {env}
                              {p.prod.includes(env) && env !== "production" && (
                                <Badge className="tag-prod">Production</Badge>
                              )}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
              <p className="small text-muted-foreground">
                {access.length
                  ? `${plural(access.length, "item")} picked.`
                  : "Nothing picked: new agents start with no access."}
              </p>
            </FieldSet>
          </SheetBody>
          <SheetFooter className="flex-row border-t">
            <Button type="submit" disabled={busy}>
              Add platform
            </Button>
            <Button variant="outline" type="button" onClick={onClose}>
              Cancel
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
