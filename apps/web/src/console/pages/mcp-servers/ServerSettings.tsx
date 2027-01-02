// A server's details and settings.
import type { McpCatalogEntry, McpServer } from "@locksmith/control-plane-client";
import { type FormEvent, type ReactNode, useEffect, useState } from "react";
import { formFromServer, formProblems, serverPatch, signInChoices, type ServerForm } from "../mcp-servers-data";
import { BASE, call, useCredentialSecrets } from "./api";
import { Card } from "@locksmith-hq/ui/card";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { ServerLogo } from "../mcp-logo";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { TextField } from "../../TextField";
import { ALL_CHOICES, CredentialFields, GrantMaxField, UserInputFields } from "./ConnectModal";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { paid } from "../../paid";
import { Head, Switch, warn } from "../../kit";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@locksmith-hq/ui/item";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

/** The logo, name, address and sign-in, in one card. */
function ServerDetails({
  server,
  setServer,
  say,
}: {
  server: McpServer;
  setServer: (s: McpServer) => void;
  say: (note: string) => void;
}) {
  const [f, setF] = useState(() => formFromServer(server));
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const [servers, setServers] = useState<McpServer[]>([server]);
  useEffect(() => {
    call((r) => r.listMcpServers()).then(setServers, () => undefined);
  }, []);
  // What the directory says about a server that came from it: whether it also works without a key.
  const [entry, setEntry] = useState<McpCatalogEntry>();
  useEffect(() => {
    if (!server.catalog_key) return;
    call((r) => r.listMcpCatalog()).then(
      (c) => setEntry(c.find((e) => e.catalog_key === server.catalog_key)),
      () => undefined,
    );
  }, [server.catalog_key]);
  const { all, offered } = useCredentialSecrets(servers, server.id);
  const set = (p: Partial<ServerForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? formProblems(f, true) : {};
  const patch = serverPatch(server, f);
  const changed = Object.keys(patch).length > 0;
  const current = all.find((s) => s.id === server.secret_id);
  const save = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(formProblems(f, true)).length || !changed) return;
    setBusy(true);
    setFailed("");
    call((r) => r.updateMcpServer(server.id, patch)).then(
      (next) => {
        setBusy(false);
        setServer(next);
        setF(formFromServer(next));
        setTried(false);
        say(`Saved ${next.display_name}`);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(err.message);
      },
    );
  };
  const [logoBusy, setLogoBusy] = useState(false);
  const [logoFailed, setLogoFailed] = useState("");
  const putLogo = (icon: string | null) => {
    setLogoBusy(true);
    setLogoFailed("");
    call((r) => r.setMcpServerIcon(server.id, icon)).then(
      (next) => {
        setLogoBusy(false);
        setServer(next);
        say(icon ? `New logo for ${next.display_name}` : `Removed the logo of ${next.display_name}`);
      },
      (err: Error) => {
        setLogoBusy(false);
        setLogoFailed(err.message);
      },
    );
  };
  return (
    <Card variant="panel" className="mb-6 max-w-2xl p-6">
      <form className="grid gap-6" onSubmit={save} aria-label="Server settings" noValidate>
        {server.catalog_key ? (
          <Field>
            <FieldLabel>Logo</FieldLabel>
            <div className="flex items-center gap-3">
              <ServerLogo catalogKey={server.catalog_key} name={server.display_name} size={40} />
              <FieldDescription>{server.display_name}'s own logo, set by the catalog.</FieldDescription>
            </div>
          </Field>
        ) : (
          <Field>
            <FieldLabel>Logo</FieldLabel>
            <AvatarUpload
              name={server.display_name}
              src={server.icon}
              shape="square"
              hint="Shown beside the server's name. PNG, JPEG or WebP; saved as soon as you pick it."
              busy={logoBusy}
              error={logoFailed || undefined}
              onChange={putLogo}
              onRemove={() => putLogo(null)}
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
          onChange={(displayName) => set({ displayName })}
        />
        {server.catalog_key ? (
          <Field>
            <FieldLabel>Address</FieldLabel>
            <p className="mono text-sm">{server.url}</p>
            <FieldDescription>Set by the catalog. Agents reach it at /mcp/upstream/{server.slug}.</FieldDescription>
          </Field>
        ) : (
          <TextField
            id="mcp-url"
            required
            label="Address"
            value={f.url}
            error={errs.url}
            hint={`Agents reach it at /mcp/upstream/${server.slug}.`}
            onChange={(url) => set({ url })}
          />
        )}
        <CredentialFields
          f={f}
          set={set}
          errs={errs}
          secrets={all}
          offered={current && !offered.includes(current) ? [current, ...offered] : offered}
          choices={server.catalog_key ? (entry ? signInChoices(entry) : [server.auth]) : ALL_CHOICES}
          hint={entry?.credential_hint}
        />
        {f.auth === "secret_header" && (
          <FieldDescription className="-mt-4">
            {f.secretVersion
              ? `Always uses version ${f.secretVersion} of the secret.`
              : "Always uses the newest version of the secret."}
          </FieldDescription>
        )}
        <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
        <UserInputFields f={f} set={set} error={errs.linkHosts} />
        {failed && (
          <Alert variant="destructive">
            <AlertDescription>{failed}</AlertDescription>
          </Alert>
        )}
        {/* Undo, then Save at the right end: the same order as every form's footer. */}
        <div className="-mx-6 -mb-6 flex justify-end gap-2 border-t border-border px-6 py-4">
          <Button type="button" variant="outline" disabled={!changed} onClick={() => setF(formFromServer(server))}>
            Undo
          </Button>
          <Button type="submit" disabled={busy || !changed}>
            Save changes
          </Button>
        </div>
      </form>
    </Card>
  );
}

/** Everything on the Settings tab: what the server is comes first, then what can be done with it. */
export function SettingsTab({
  server,
  setServer,
  say,
  test,
}: {
  server: McpServer;
  setServer: (s: McpServer) => void;
  say: (note: string) => void;
  test: ReactNode;
}) {
  const [deleting, setDeleting] = useState(false);
  // Who runs the server day to day: a page that only a build with it has (see ../paid.ts).
  const Steward = paid.pages["mcp/server-steward"];
  const toggle = (enabled: boolean) =>
    call((r) => r.updateMcpServer(server.id, { enabled })).then(
      (next) => {
        setServer(next);
        say(enabled ? `${next.display_name} is on` : `${next.display_name} is off: agents lose its tools at once`);
      },
      (err: Error) => warn(err.message),
    );
  const remove = () =>
    call((r) => r.deleteMcpServer(server.id)).then(
      () => {
        say(`Deleted ${server.display_name}. Agents lost its tools.`);
        location.hash = BASE;
      },
      (err: Error) => {
        warn(err.message);
        throw err;
      },
    );

  return (
    <>
      <Head title="Settings" />
      <ServerDetails key={server.updated_at} server={server} setServer={setServer} say={say} />
      {test}
      <Item variant="outline" className="mb-6 max-w-2xl">
        <ItemContent>
          <ItemTitle>Turned {server.enabled ? "on" : "off"}</ItemTitle>
          <ItemDescription>
            Off hides every tool from every agent at once, whatever the rules say. The rules stay.
          </ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Server on" checked={server.enabled} onChange={(on) => void toggle(on)} />
        </ItemActions>
      </Item>
      {Steward && <Steward serverId={server.id} />}
      <Card variant="panel" className="mt-6 max-w-2xl items-start gap-3 p-6" role="region" aria-labelledby="mcp-delete">
        <div className="min-w-0">
          <h2 id="mcp-delete" className="m-0 text-[15px] font-semibold">
            Delete this server
          </h2>
          <p className="m-0 mt-1 text-sm text-muted-foreground">
            Agents lose its tools at once, and its rules and tool reviews are deleted.{" "}
            {server.auth === "oauth" ? "Every user's sign-in to it is deleted too." : "The secret stays."}
          </p>
        </div>
        <Button type="button" variant="destructive" onClick={() => setDeleting(true)}>
          Delete server
        </Button>
      </Card>
      <ConfirmDialog
        danger
        open={deleting}
        onClose={() => setDeleting(false)}
        onConfirm={remove}
        title={`Delete ${server.display_name}?`}
        confirmLabel="Delete"
      >
        Agents lose its tools at once, and its rules are deleted. This cannot be undone.
      </ConfirmDialog>
    </>
  );
}
