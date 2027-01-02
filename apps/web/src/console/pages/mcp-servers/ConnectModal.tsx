// Connecting a server.
import {
  GRANT_MAX,
  GRANT_MAX_ABOUT,
  formFromCatalog,
  formFromProbe,
  formFromRegistry,
  formProblems,
  newServerBody,
  signInChoices,
  signedIn,
  slugify,
  type ServerForm,
  type SignInChoice,
} from "../mcp-servers-data";
import type { Secret } from "../gateway-data";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { McpSignIn } from "../McpSignIn";
import { call, useCredentialSecrets } from "./api";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { TextField } from "../../TextField";
import { SecretPicker } from "../secret-picker";
import { Dropdown, Option } from "../../../Dropdown";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@locksmith-hq/ui/item";
import { Switch } from "../../kit";
import { Textarea } from "@locksmith-hq/ui/textarea";
import type { McpCatalogEntry, McpProbe, McpRegistryServer, McpServer } from "@locksmith/control-plane-client";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { useState } from "react";
import { Modal, ModalDescription, ModalTitle } from "../../Modal";
import { FormSteps } from "../../FormSteps";
import { ServerLogo } from "../mcp-logo";
import { DocsLink } from "../../docs";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { ExternalLink } from "lucide-react";
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@locksmith-hq/ui/input-group";
import { DefaultsGrid } from "./RulesTab";

export const ALL_CHOICES: readonly SignInChoice[] = ["oauth", "secret_header", "none"];

/** Sign-in method: each user's own account (OAuth), or a header with one secret for everyone. Under Header a
 * checkbox leaves the header out. A catalog server offers only the ways it has. */
export function CredentialFields({
  f,
  set,
  errs,
  secrets,
  offered,
  hint,
  choices,
}: {
  f: ServerForm;
  set: (p: Partial<ServerForm>) => void;
  errs: ReturnType<typeof formProblems>;
  secrets: readonly Secret[];
  offered: readonly Secret[];
  hint?: string;
  choices: readonly SignInChoice[];
}) {
  const chosen = secrets.find((s) => s.id === f.secretId);
  const url = f.url.trim();
  const takesHeader = choices.includes("secret_header");
  return (
    <FieldSet>
      <FieldLegend>Sign-in method</FieldLegend>
      {choices.includes("oauth") && choices.length > 1 && (
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={f.auth === "oauth" ? "oauth" : "header"}
          onValueChange={(v) => v && set({ auth: v === "oauth" ? "oauth" : takesHeader ? "secret_header" : "none" })}
          aria-label="Sign-in"
        >
          <ToggleGroupItem value="oauth">OAuth</ToggleGroupItem>
          <ToggleGroupItem value="header">Header</ToggleGroupItem>
        </ToggleGroup>
      )}
      {f.auth === "oauth" ? (
        <Field data-invalid={!!errs.signIn || undefined}>
          <FieldDescription>Each user signs in with their own account, and their agents use it.</FieldDescription>
          <McpSignIn
            key={url}
            name={f.displayName.trim() || "the server"}
            ownClient
            done={signedIn(f)}
            start={(client) =>
              call((r) =>
                r.startMcpSignIn({
                  ...(f.catalogKey ? { catalog_key: f.catalogKey } : { url }),
                  ...(client ? { client } : {}),
                }),
              )
            }
            onDone={(flow) => set({ flowId: flow.id, signedInUrl: url })}
          />
          {errs.signIn && <FieldError>{errs.signIn}</FieldError>}
        </Field>
      ) : (
        <>
          {takesHeader && choices.includes("none") && (
            <Field orientation="horizontal">
              <Checkbox
                id="mcp-no-header"
                checked={f.auth === "none"}
                onCheckedChange={(on) => set({ auth: on === true ? "none" : "secret_header" })}
              />
              <FieldLabel htmlFor="mcp-no-header" className="font-normal">
                Connect without an auth header
              </FieldLabel>
            </Field>
          )}
          {f.auth === "none" ? (
            <FieldDescription>No credential is sent to the server.</FieldDescription>
          ) : (
            <>
              <div className="grid gap-4 sm:grid-cols-[10rem_1fr]">
                <TextField
                  id="mcp-header"
                  required
                  label="Header"
                  value={f.header}
                  error={errs.header}
                  onChange={(header) => set({ header })}
                />
                <TextField
                  id="mcp-template"
                  required
                  label="Value"
                  value={f.template}
                  error={errs.template}
                  hint="{secret} becomes the value of the secret below."
                  onChange={(template) => set({ template })}
                />
              </div>
              <Field data-invalid={!!errs.secret || undefined}>
                <FieldLabel required id="mcp-secret">
                  Secret
                </FieldLabel>
                <SecretPicker
                  short
                  chosen={chosen}
                  offered={offered}
                  onPick={(s) => set({ secretId: s.id, secretVersion: null })}
                  onClear={() => set({ secretId: "", secretVersion: null })}
                />
                {errs.secret ? (
                  <FieldError>{errs.secret}</FieldError>
                ) : (
                  <FieldDescription>
                    {hint ? `${hint}. ` : ""}Agents never see it. A secret used by a binding or another server is not
                    listed.
                  </FieldDescription>
                )}
              </Field>
            </>
          )}
        </>
      )}
    </FieldSet>
  );
}

export function GrantMaxField({
  value,
  onChange,
}: {
  value: ServerForm["grantMax"];
  onChange: (v: ServerForm["grantMax"]) => void;
}) {
  return (
    <Field>
      <FieldLabel htmlFor="mcp-grant-max">Project admins may allow</FieldLabel>
      <Dropdown id="mcp-grant-max" value={value} onChange={(v) => onChange(v as ServerForm["grantMax"])}>
        {GRANT_MAX.map((g) => (
          <Option key={g.id} value={g.id}>
            {g.label}
          </Option>
        ))}
      </Dropdown>
      <FieldDescription>{GRANT_MAX_ABOUT}</FieldDescription>
    </Field>
  );
}

/** What the server may ask the agent's user mid-call (MCP elicitation), passed on by Smith MCP. */
export function UserInputFields({
  f,
  set,
  error,
}: {
  f: ServerForm;
  set: (p: Partial<ServerForm>) => void;
  error?: string;
}) {
  return (
    <FieldSet>
      <FieldLegend>Questions to the user</FieldLegend>
      <FieldDescription>
        What the server may ask the agent's user during a call. Forms that ask for a password, token or key are always
        refused.
      </FieldDescription>
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Forms</ItemTitle>
          <ItemDescription>Pick an option or fill in a field.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Forms" checked={f.forms} onChange={(forms) => set({ forms })} />
        </ItemActions>
      </Item>
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Links</ItemTitle>
          <ItemDescription>Open a page, such as a sign-in, on the hosts below only.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Links" checked={f.links} onChange={(links) => set({ links })} />
        </ItemActions>
      </Item>
      {(f.links || f.linkHosts.trim()) && (
        <Field data-invalid={!!error || undefined}>
          <FieldLabel required={f.links} htmlFor="mcp-link-hosts">
            Link hosts
          </FieldLabel>
          <Textarea
            id="mcp-link-hosts"
            aria-required={f.links}
            className="mono"
            rows={3}
            placeholder={"auth.example.com\n*.example.com"}
            value={f.linkHosts}
            aria-invalid={!!error || undefined}
            onChange={(e) => set({ linkHosts: e.target.value })}
          />
          {error ? (
            <FieldError>{error}</FieldError>
          ) : (
            <FieldDescription>One per line. *.example.com covers every name under it.</FieldDescription>
          )}
        </Field>
      )}
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Dynamic skills</ItemTitle>
          <ItemDescription>Serve skills whose files change without a digest Locksmith can check.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch
            label="Dynamic skills"
            checked={f.dynamicSkills}
            onChange={(dynamicSkills) => set({ dynamicSkills })}
          />
        </ItemActions>
      </Item>
    </FieldSet>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Connect

/** An API detail as a sentence: capital first letter, full stop. */
function sentence(text: string): string {
  const t = text.trim();
  if (!t) return t;
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

/** Connect a catalog server (`entry`) or a custom one (`entry` null). The API saves it only after the gateway
 * signed in and listed its tools. */
/** What trying the address found, above the form it filled in. */
function ProbeFound({ probe }: { probe: McpProbe }) {
  const names = probe.tools.map((t) => t.title || t.name);
  return (
    <Alert>
      <AlertDescription>
        {probe.sign_in === "none"
          ? `It answered with no sign-in and offers ${names.length} ${names.length === 1 ? "tool" : "tools"}${
              names.length ? `: ${names.slice(0, 6).join(", ")}${names.length > 6 ? ", and more" : ""}` : ""
            }.`
          : probe.sign_in === "oauth"
            ? "It signs users in with OAuth."
            : `It asks for a key. Pick the secret that holds it${
                probe.registry?.header_hint ? ` (the MCP Registry says: ${probe.registry.header_hint})` : ""
              }.`}
      </AlertDescription>
    </Alert>
  );
}

export function ConnectModal({
  entry,
  registry,
  probed,
  servers,
  onDone,
  onClose,
}: {
  entry: McpCatalogEntry | null;
  /** A server from the MCP Registry: a custom server, filled in from it. */
  registry?: McpRegistryServer;
  /** An address the gateway tried: a custom server, filled in with what it found. */
  probed?: McpProbe;
  servers: readonly McpServer[];
  onDone: (s: McpServer) => void;
  onClose: () => void;
}) {
  const [start] = useState(() =>
    probed
      ? formFromProbe(
          probed,
          servers.map((s) => s.slug),
        )
      : registry
        ? formFromRegistry(
            registry,
            servers.map((s) => s.slug),
          )
        : formFromCatalog(
            entry,
            servers.map((s) => s.slug),
          ),
  );
  const [f, setF] = useState(start);
  const [tried, setTried] = useState(false);
  const [slugEdited, setSlugEdited] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const { all, offered } = useCredentialSecrets(servers);
  const set = (p: Partial<ServerForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? formProblems(f) : {};
  const title = entry
    ? `Connect ${entry.display_name}`
    : probed
      ? `Connect ${probed.display_name}`
      : registry
        ? `Connect ${registry.title}`
        : "Add a custom server";
  /** A step is done when none of its own fields has a problem; with no names, when none of the form's has. */
  const passes =
    (...names: (keyof ReturnType<typeof formProblems>)[]) =>
    () => {
      const now = formProblems(f);
      const ok = names.length ? !names.some((k) => now[k]) : Object.keys(now).length === 0;
      setTried(!ok);
      return ok;
    };
  const submit = () => {
    setBusy(true);
    setFailed("");
    call((r) => r.createMcpServer(newServerBody(f))).then(
      (s) => {
        setBusy(false);
        onDone(s);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(err.message);
      },
    );
  };
  return (
    <Modal wide onClose={onClose} label={title} unsaved={JSON.stringify(f) !== JSON.stringify(start)}>
      <FormSteps
        label={title}
        icon={
          entry && (
            <ServerLogo
              catalogKey={entry.catalog_key}
              name={entry.display_name}
              size={18}
              className="text-foreground"
            />
          )
        }
        header={
          <>
            <ModalTitle>{title}</ModalTitle>
            <ModalDescription>
              Locksmith connects and lists the server's tools first. It is saved only if that works.
            </ModalDescription>
            <DocsLink topic="mcp" />
          </>
        }
        submit={entry ? "Connect" : "Add server"}
        busy={busy}
        busyLabel="Checking…"
        error={
          failed && (
            <>
              <strong>Couldn't connect.</strong> {sentence(failed)}
            </>
          )
        }
        onSubmit={submit}
        steps={[
          {
            name: "Server",
            check: passes("displayName", "url", "slug"),
            body: (
              <>
                {probed && <ProbeFound probe={probed} />}
                {!entry && (
                  <Field>
                    <FieldLabel>Logo</FieldLabel>
                    <AvatarUpload
                      name={f.displayName.trim()}
                      src={f.icon}
                      shape="square"
                      hint="Your company's or the tool's logo, shown beside the server's name."
                      onChange={(icon) => set({ icon })}
                      onRemove={() => set({ icon: null })}
                    />
                  </Field>
                )}
                <TextField
                  id="mcp-name"
                  required
                  label="Name"
                  mono={false}
                  value={f.displayName}
                  error={errs.displayName}
                  onChange={(displayName) =>
                    // A custom server's gateway address follows its name until someone edits the address itself
                    // (self-host trial 8). A catalog server's address comes from the catalog.
                    set(
                      entry || slugEdited
                        ? { displayName }
                        : {
                            displayName,
                            slug: slugify(
                              displayName,
                              servers.map((x) => x.slug),
                            ),
                          },
                    )
                  }
                />
                {entry ? (
                  <Field>
                    <FieldLabel>Address</FieldLabel>
                    <p className="mono text-sm">{entry.url}</p>
                    <FieldDescription>
                      <a
                        href={entry.docs_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1"
                      >
                        {entry.display_name} documentation <ExternalLink className="size-3" aria-hidden />
                      </a>
                    </FieldDescription>
                  </Field>
                ) : (
                  <TextField
                    id="mcp-url"
                    required
                    label="Address"
                    placeholder="https://mcp.example.com/mcp"
                    value={f.url}
                    error={errs.url}
                    hint="The server's https address."
                    onChange={(url) => set({ url })}
                  />
                )}
                <Field data-invalid={!!errs.slug || undefined}>
                  <FieldLabel required htmlFor="mcp-slug">
                    Address for agents
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupAddon>
                      <InputGroupText>/mcp/upstream/</InputGroupText>
                    </InputGroupAddon>
                    <InputGroupInput
                      aria-required
                      id="mcp-slug"
                      className="mono"
                      value={f.slug}
                      spellCheck={false}
                      autoComplete="off"
                      aria-invalid={!!errs.slug || undefined}
                      onChange={(e) => {
                        setSlugEdited(true);
                        set({ slug: e.target.value });
                      }}
                    />
                  </InputGroup>
                  {errs.slug ? (
                    <FieldError>{errs.slug}</FieldError>
                  ) : (
                    <FieldDescription>Where agents find it. It cannot change later.</FieldDescription>
                  )}
                </Field>
              </>
            ),
          },
          {
            name: "Sign-in",
            check: passes(),
            body: (
              <CredentialFields
                f={f}
                set={set}
                errs={errs}
                secrets={all}
                offered={offered}
                hint={entry?.credential_hint}
                choices={entry ? signInChoices(entry) : ALL_CHOICES}
              />
            ),
          },
          {
            name: "Access",
            body: (
              <>
                <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
                <FieldSet>
                  <FieldLegend variant="label">Default access</FieldLegend>
                  <FieldDescription>
                    What agents get on a reviewed tool when no exception covers it. You can change it later.
                  </FieldDescription>
                  <DefaultsGrid value={f.defaults} onChange={(defaults) => set({ defaults })} />
                </FieldSet>
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}
