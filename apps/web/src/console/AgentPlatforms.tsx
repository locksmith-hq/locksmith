// Agent Gateway > Agents > Agent platforms: the platforms Locksmith trusts to sign Workload Authorization Grants.
// A platform is not an agent. Each of its agents becomes an agent of its own the first time it signs in, and starts
// with the access set here.
import { DocsLink } from "./docs";
import { useState } from "react";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { FormSteps } from "./FormSteps";
import { Modal, ModalDescription, ModalTitle } from "./Modal";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { GATEWAY_PLACEHOLDER, agentAddresses } from "./agentLogin";
import { projects } from "./data";
import { Picked } from "./GiveAccess";
import { TargetRow, describe, everyWord, targetFrom } from "./TargetPicker";
import { Head, Icon, ago, warn } from "./kit";
import { agentPlatforms, isLive, platformAccessNames, send, workloadIdentities } from "./live";

/** The console on sample data has no API to name the workspace. */
const SAMPLE_AUDIENCE = "https://gateway.example.com/v1/oauth/org_sample";

/** A trusted agent platform as the page shows it. `access` items are "project" or "project/environment". */
export interface Platform {
  name: string;
  issuer: string;
  /** Its workspace, or your organization there, that the agents must belong to. */
  workspace: string | null;
  /** The issuer URL to enter on a platform whose customers share one issuer: this workspace's own. */
  audience: string | null;
  access: string[];
  last: number | null;
}

const fromApi = (): Platform[] =>
  agentPlatforms().map((w) => ({
    name: w.name,
    issuer: w.issuer ?? "",
    workspace: w.conditions.find((c) => c.claim === "workspace" || c.claim === "tenant")?.pattern ?? null,
    audience: sharedIssuer(w.issuer ?? "") ? w.audience : null,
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
];

/** The kit logo for a platform, from its issuer's domain only (null: the plain service icon). Never from its name. */
export function platformLogo(issuer: string): string | null {
  let host: string;
  try {
    host = new URL(issuer).hostname.toLowerCase();
  } catch {
    return null;
  }
  return ISSUER_LOGOS.find(([d]) => host === d || host.endsWith(`.${d}`))?.[1] ?? null;
}

/**
 * Whether all customers of an agent platform share this issuer, so that one organization there must be named. The API
 * decides (`shared_wag_issuer`); the form only asks for what it will want.
 */
export function sharedIssuer(issuer: string): boolean {
  try {
    const url = new URL(issuer.trim());
    return url.hostname === "identity.anthropic.com" && !/^\/issuers\/./.test(url.pathname);
  } catch {
    return false;
  }
}

/** What the admin enters on such a platform, from the audience the API gave it (`<token endpoint's folder>/org_…`). */
export const signInValues = (audience: string) => ({
  tokenEndpoint: `${audience.slice(0, audience.lastIndexOf("/"))}/token`,
  issuer: audience,
});

type PlatformField = "name" | "issuer" | "organization";

/** Checks the add form. Answers the field to fix and why, or null when it can be sent. */
export function checkPlatform(
  f: { name: string; issuer: string; organization?: string },
  taken: readonly string[],
): { field: PlatformField; message: string } | null {
  if (!f.name.trim()) return { field: "name", message: "Give the platform a name" };
  if (taken.includes(f.name.trim()))
    return {
      field: "name",
      message: `${f.name.trim()} is taken by a platform or a machine identity. Pick another name`,
    };
  let url: URL;
  try {
    url = new URL(f.issuer.trim());
  } catch {
    return { field: "issuer", message: "Paste the platform's issuer URL, starting with https://" };
  }
  if (url.protocol !== "https:") return { field: "issuer", message: "The issuer URL must start with https://" };
  if (sharedIssuer(f.issuer) && !/^[\w-]+$/.test(f.organization?.trim() ?? ""))
    return { field: "organization", message: "Paste your organization ID from the platform" };
  return null;
}

/** A platform's default access item in words: "All of acme-api" or "acme-api / staging". */
const accessText = (a: string) => (a.includes("/") ? a.replace("/", " / ") : `All of ${a}`);
/** The picker's value for a default access item ("project:<p>" or "env:<p>/<e>"), and back. */
const pickOf = (a: string) => (a.includes("/") ? `env:${a}` : `project:${a}`);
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
        <AgentLogo logo={platformLogo(p.issuer)} type="agent_identity" size={28} />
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
      <span className="text-muted-foreground">None</span>
    ),
    workspace: p.workspace ? (
      <span className="mono small">{p.workspace}</span>
    ) : (
      <span className="text-muted-foreground">{sharedIssuer(p.issuer) ? "Not set" : "Any"}</span>
    ),
    last: <span className="text-muted-foreground">{p.last === null ? "Not yet" : ago(p.last)}</span>,
    actions: <RowActions name={p.name} actions={[{ label: "Remove", run: () => setRemoving(p), danger: true }]} />,
  }));
  return (
    <section>
      <Head title="Agent platforms">
        {/* With none yet, the way to add one sits in the empty state, under what a platform is for. */}
        {list.length > 0 && (
          <Button type="button" onClick={() => setAdding(true)}>
            <Icon name="plus" />
            Add platform
          </Button>
        )}
      </Head>
      {list.length === 0 ? (
        <EmptyState
          title="No agent platforms yet"
          action={
            <Button type="button" onClick={() => setAdding(true)}>
              <Icon name="plus" />
              Add platform
            </Button>
          }
        >
          Add one to let its agents connect to the gateway without an access key.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <DataTable
            columns={[
              { key: "platform", label: "Platform" },
              { key: "access", label: "Default access" },
              { key: "workspace", label: "Organization or workspace" },
              { key: "last", label: "Last sign-in" },
              { key: "actions", label: "", num: true },
            ]}
            rows={rows}
          />
        </div>
      )}
      {list.length > 0 && <Connect audience={list.find((p) => p.audience)?.audience ?? null} />}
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

function Address({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="small min-w-32 text-muted-foreground">{label}</span>
      <code className="mono rounded border px-2 py-1 break-all">{value}</code>
      <CopyButton value={value} label={label} />
    </div>
  );
}

/** What to set on the platform's side: this gateway's MCP server, and where to sign in when the platform asks. */
function Connect({ audience }: { audience: string | null }) {
  const address = mcpAddress();
  const signIn = audience && signInValues(audience);
  return (
    <div className="mt-6 grid gap-2">
      <h2 className="text-base font-semibold">Connect from the platform</h2>
      {address ? (
        <>
          <p className="small text-muted-foreground">
            On the platform, add this MCP server with its workload identity credential. Nothing else is needed.
          </p>
          <Address label="MCP server address" value={address} />
        </>
      ) : (
        <p className="small text-muted-foreground">
          This console does not know the gateway's address, so it cannot show the MCP server to add on the platform. Ask
          whoever runs this install for the gateway address, and add /mcp to it.
        </p>
      )}
      {signIn && (
        <>
          <p className="small mt-2 text-muted-foreground">
            In Claude Tag, connect an authorization server with these. The issuer URL is this workspace's own.
          </p>
          <Address label="Token endpoint" value={signIn.tokenEndpoint} />
          <Address label="Issuer URL" value={signIn.issuer} />
        </>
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
  const [organization, setOrganization] = useState("");
  const shared = sharedIssuer(issuer);
  const [access, setAccess] = useState<string[]>([]);
  const [error, setError] = useState<{ field: PlatformField; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const envs = projects.flatMap((p) => p.envs.map((e) => `${p.id}/${e}`));
  // A whole project covers its environments, so picking it drops them.
  const pick = (a: string) =>
    setAccess((l) => [...l.filter((x) => x !== a && (a.includes("/") || !x.startsWith(`${a}/`))), a]);
  const drop = (a: string) => setAccess((l) => l.filter((x) => x !== a));
  const free = (a: string) => !access.includes(a) && !access.includes(a.split("/")[0]!);
  const option = (a: string, keywords: string) => {
    const t = targetFrom(pickOf(a), []);
    return (
      t && (
        <CommandItem key={a} value={a} keywords={[keywords]} onSelect={() => pick(a)} className="gap-3">
          <TargetRow t={t} />
        </CommandItem>
      )
    );
  };
  const submit = () => {
    const p: Platform = {
      name: name.trim(),
      issuer: issuer.trim(),
      workspace: (shared ? organization : workspace).trim() || null,
      audience: shared && !isLive() ? SAMPLE_AUDIENCE : null,
      access,
      last: null,
    };
    setBusy(true);
    const pinned = p.workspace ?? undefined;
    send((r) => r.addPlatform({ ...p, workspace: undefined, [shared ? "organization" : "workspace"]: pinned }))
      .then(
        (made) => onAdded({ ...p, audience: shared && made ? made.audience : p.audience }),
        (err: Error) => warn(err.message),
      )
      .finally(() => setBusy(false));
  };
  return (
    <Modal onClose={onClose} wide>
      <FormSteps
        label="Add platform"
        header={
          <>
            <ModalTitle>Add platform</ModalTitle>
            <ModalDescription>
              Trust grants signed by an agent platform. Its agents sign in without an access key.
            </ModalDescription>
            <DocsLink topic="connect" />
          </>
        }
        submit="Add platform"
        busy={busy}
        onSubmit={submit}
        steps={[
          {
            name: "Platform",
            check: () => {
              const bad = checkPlatform({ name, issuer, organization }, taken);
              setError(bad);
              return !bad;
            },
            body: (
              <>
                <Field data-invalid={error?.field === "name" || undefined}>
                  <FieldLabel required htmlFor="platform-name">
                    Name
                  </FieldLabel>
                  <Input
                    aria-required
                    id="platform-name"
                    aria-invalid={error?.field === "name" || undefined}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    autoFocus
                    autoComplete="off"
                    placeholder="Claude agents"
                  />
                  {error?.field === "name" && <FieldError>{error.message}</FieldError>}
                </Field>
                <Field data-invalid={error?.field === "issuer" || undefined}>
                  <FieldLabel required htmlFor="platform-issuer">
                    Issuer URL
                  </FieldLabel>
                  <Input
                    aria-required
                    id="platform-issuer"
                    aria-invalid={error?.field === "issuer" || undefined}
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
                {shared ? (
                  <Field data-invalid={error?.field === "organization" || undefined}>
                    <FieldLabel required htmlFor="platform-organization">
                      Organization ID
                    </FieldLabel>
                    <Input
                      aria-required
                      id="platform-organization"
                      aria-invalid={error?.field === "organization" || undefined}
                      value={organization}
                      onChange={(e) => setOrganization(e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      className="mono"
                      placeholder="org_…"
                    />
                    {error?.field === "organization" ? (
                      <FieldError>{error.message}</FieldError>
                    ) : (
                      <FieldDescription>
                        Every customer of this platform has the same issuer. Only agents of your organization may sign
                        in.
                      </FieldDescription>
                    )}
                  </Field>
                ) : (
                  <Field>
                    <FieldLabel htmlFor="platform-workspace">Platform workspace</FieldLabel>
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
                )}
              </>
            ),
          },
          {
            name: "Default access",
            body: (
              <Field>
                <FieldLabel id="platform-access">Default access{access.length > 0 && ` (${access.length})`}</FieldLabel>
                <FieldDescription>
                  Each agent from this platform gets this access the first time it signs in. You can change an agent's
                  access later on the Grants page.
                </FieldDescription>
                {access.length > 0 && (
                  <div
                    className="grid max-h-28 gap-1.5 overflow-y-auto"
                    role="list"
                    aria-label="Chosen projects and environments"
                  >
                    {access.map((a) => {
                      const t = targetFrom(pickOf(a), []);
                      return (
                        t && (
                          <div role="listitem" key={a}>
                            <Picked label={`Remove ${describe(t)}`} onRemove={() => drop(a)}>
                              <TargetRow t={t} />
                            </Picked>
                          </div>
                        )
                      );
                    })}
                  </div>
                )}
                <Command
                  label="Search projects and environments"
                  filter={everyWord}
                  className="h-auto rounded-md border shadow-none"
                >
                  <CommandInput placeholder="Search projects and environments" />
                  <CommandList className="max-h-64">
                    <CommandEmpty>Nothing matches.</CommandEmpty>
                    {projects.some((p) => free(p.id)) && (
                      <CommandGroup heading="Whole projects">
                        {projects
                          .filter((p) => free(p.id))
                          .map((p) => option(p.id, `${p.id} all secrets every environment project`))}
                      </CommandGroup>
                    )}
                    {envs.some(free) && (
                      <CommandGroup heading="Environments">
                        {envs.filter(free).map((e) => option(e, `${e.replace("/", " ")} all secrets environment`))}
                      </CommandGroup>
                    )}
                  </CommandList>
                </Command>
                {access.length === 0 && (
                  <FieldDescription>None picked: new agents get no access until you give it.</FieldDescription>
                )}
              </Field>
            ),
          },
        ]}
      />
    </Modal>
  );
}
