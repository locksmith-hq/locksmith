// Secret sharing: links that hand one secret to someone outside the workspace (owner decision 2026-12-06).
//
// A link holds a key after `#` that no server sees. A pasted value is sealed to it in this browser. A saved secret is
// shared as it is stored: the gateway seals its data key to the link, so the value never comes to this page either.
// The person who opens the link gets the value in their own browser (SharedLinkPage).
import { localDateTime } from "./time";
import { useEffect, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Secret as SecretValue } from "@locksmith-hq/ui/secret";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import type { Client } from "@locksmith/control-plane-client";
import { toast } from "sonner";
import { Dropdown, Option } from "../Dropdown";
import * as seed from "./data";
import { Head, Icon, NOW, ago, inTime } from "./kit";
import { isLive, linkFor, openSharedLink, send } from "./live";
import { DocsLink } from "./docs";

const TTLS = [
  [3600, "1 hour"],
  [86400, "1 day"],
  [604800, "7 days"],
] as const;
const VIEWS = [
  [1, "1 view"],
  [5, "5 views"],
  [10, "10 views"],
] as const;

/** Where a share stands now. Sample rows have no state: work it out from the times and views. */
const stateOf = (s: seed.Share) =>
  s.state ?? (s.expires <= NOW ? "expired" : s.views >= s.maxViews ? "used" : "active");

const STATE: Record<NonNullable<seed.Share["state"]>, [label: string, variant: "secondary" | "outline"]> = {
  active: ["Active", "secondary"],
  expired: ["Expired", "outline"],
  used: ["Used", "outline"],
  revoked: ["Revoked", "outline"],
};

/** A random link key for sample data: it opens nothing. */
const sampleLink = () =>
  linkFor(
    btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, ""),
  );

const ref = (s: seed.Secret) => `${s.project} / ${s.env} / ${s.name}`;

/** The project a link belongs to: its saved secret's, or the project whose page a value was pasted on. */
const projectOf = (s: seed.Share) => s.project || s.secret?.project || undefined;

/**
 * Make a share link: for `secret` when it is given (a secret's row), otherwise for a pasted value or a saved secret
 * picked here. The link is shown once, in this panel, and kept nowhere. Every new link joins the Secret sharing list.
 */
export function ShareSheet({
  open,
  onClose,
  secrets,
  secret,
  project,
  onMade,
}: {
  open: boolean;
  onClose: () => void;
  /** The saved secrets the viewer can pick from. */
  secrets: seed.Secret[];
  /** Share this saved secret (from its row). */
  secret?: seed.Secret;
  /** The project whose page this is: a pasted value is listed there. */
  project?: string;
  onMade?: (s: seed.Share) => void;
}) {
  const [what, setWhat] = useState<"secret" | "value">(secret || secrets.length ? "secret" : "value");
  const [picked, setPicked] = useState(secret?.id ?? secrets[0]?.id ?? "");
  const [ttl, setTtl] = useState("86400");
  const [views, setViews] = useState("1");
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [link, setLink] = useState<string | null>(null);
  const s = secret ?? (what === "secret" ? secrets.find((x) => x.id === picked) : undefined);
  const prod = !!s && seed.isProd(s.project, s.env);
  const close = () => {
    setLink(null);
    setError(undefined);
    setTyped("");
    onClose();
  };

  const submit = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (busy) return;
    const form = e.currentTarget;
    const data = new FormData(form);
    const label = String(data.get("label") ?? "").trim();
    const field = form.querySelector<HTMLInputElement>("input[name=value]");
    // Read once and cleared now: the console never keeps a typed value.
    const value = field?.value ?? "";
    if (field) field.value = "";
    if (!label) return setError("Enter a name.");
    if (what === "value" && !s && !value) return setError("Enter a value.");
    if (s && prod && typed !== s.name) return setError(`Type ${s.name} to share a production secret.`);
    setError(undefined);
    setBusy(true);
    const base = { label, ttl: Number(ttl), views: Number(views) };
    const made = s
      ? send((r) => r.shareSecret({ ...base, secretId: s.id, project: s.project, env: s.env, confirmProduction: prod }))
      : send((r) => r.shareValue({ ...base, value, project }));
    made.then(
      (r) => {
        setBusy(false);
        const share: seed.Share = r?.share ?? {
          id: `shr_new${NOW}${Math.random().toString(36).slice(2, 6)}`,
          label,
          by: seed.viewer()?.name ?? "You",
          created: NOW,
          expires: NOW + Number(ttl),
          views: 0,
          maxViews: Number(views),
          ...(s
            ? { project: s.project, secret: { project: s.project, env: s.env, name: s.name }, version: s.version }
            : project
              ? { project }
              : {}),
        };
        setLink(r?.link ?? sampleLink());
        // Whichever page made it, the link is on the Secret sharing pages from now on.
        seed.shares.unshift(share);
        onMade?.(share);
      },
      (err: Error) => {
        setBusy(false);
        setError(err.message);
      },
    );
  };

  return (
    <Sheet open={open} onOpenChange={(o) => !o && !busy && close()}>
      <SheetContent className="data-[side=right]:sm:max-w-md">
        {link ? (
          <div className="flex h-full min-h-0 flex-col">
            <SheetHeader>
              <SheetTitle>Share link created</SheetTitle>
              <SheetDescription>
                Copy the link now. It is shown only once and is not stored by Locksmith. Anyone with the link can view
                the secret until it expires or reaches its view limit.
              </SheetDescription>
            </SheetHeader>
            <SheetBody className="grid content-start gap-4">
              <InputGroup>
                <InputGroupInput readOnly value={link} aria-label="Share link" className="font-mono text-xs" />
                <InputGroupAddon align="inline-end">
                  <CopyButton value={link} label="link" />
                </InputGroupAddon>
              </InputGroup>
              {!isLive() && (
                <p className="m-0 text-[13px] text-muted-foreground">Sample data: this link is not functional.</p>
              )}
            </SheetBody>
            <SheetFooter>
              <Button type="button" onClick={close}>
                Done
              </Button>
            </SheetFooter>
          </div>
        ) : (
          <form className="flex h-full min-h-0 flex-col" onSubmit={submit} aria-label="Share a secret" aria-busy={busy}>
            <SheetHeader>
              <SheetTitle>{secret ? `Share ${secret.name}` : "Share a secret"}</SheetTitle>
              <SheetDescription>
                Create an expiring, view-limited link for someone outside this workspace. Agents cannot use share links.
              </SheetDescription>
              <DocsLink topic="share" />
            </SheetHeader>
            <SheetBody className="grid content-start gap-5 pb-2">
              {!secret && (
                <Field>
                  <FieldLabel id="share-what">Source</FieldLabel>
                  <ToggleGroup
                    type="single"
                    value={what}
                    onValueChange={(v) => v && setWhat(v as typeof what)}
                    aria-labelledby="share-what"
                    size="sm"
                    className="w-fit"
                  >
                    <ToggleGroupItem value="secret" disabled={!secrets.length}>
                      Saved secret
                    </ToggleGroupItem>
                    <ToggleGroupItem value="value">New value</ToggleGroupItem>
                  </ToggleGroup>
                </Field>
              )}
              {secret ? (
                <Card variant="panel" className="gap-1 p-4">
                  <span className="mono text-[13px] font-semibold">{secret.name}</span>
                  <span className="text-[13px] text-muted-foreground">
                    v{secret.version} in {secret.project} / {secret.env}
                  </span>
                </Card>
              ) : what === "secret" ? (
                <Field>
                  <FieldLabel htmlFor="share-secret">Secret</FieldLabel>
                  <Dropdown id="share-secret" value={picked} onChange={setPicked} aria-label="Secret">
                    {secrets.map((x) => (
                      <Option key={x.id} value={x.id}>
                        {ref(x)}
                      </Option>
                    ))}
                  </Dropdown>
                  <FieldDescription>Shares the current version.</FieldDescription>
                </Field>
              ) : (
                <PasswordField
                  label="Value"
                  name="value"
                  required
                  disabled={busy}
                  placeholder="Paste the value"
                  autoComplete="off"
                  help="Encrypted in your browser. Locksmith cannot read it."
                />
              )}
              <Field>
                <FieldLabel htmlFor="share-label">Name</FieldLabel>
                <Input
                  id="share-label"
                  name="label"
                  required
                  autoComplete="off"
                  maxLength={200}
                  disabled={busy}
                  placeholder={s ? `${s.name} for the agency` : "Staging database password"}
                  key={s?.id ?? what}
                  defaultValue={s ? `${s.name} from ${s.env}` : ""}
                />
                <FieldDescription>Shown in the share list and to the recipient.</FieldDescription>
              </Field>
              <div className="grid grid-cols-2 gap-4">
                <Field>
                  <FieldLabel htmlFor="share-ttl">Expiration</FieldLabel>
                  <Dropdown id="share-ttl" value={ttl} onChange={setTtl} disabled={busy}>
                    {TTLS.map(([v, l]) => (
                      <Option key={v} value={v}>
                        {l}
                      </Option>
                    ))}
                  </Dropdown>
                </Field>
                <Field>
                  <FieldLabel htmlFor="share-views">Maximum views</FieldLabel>
                  <Dropdown id="share-views" value={views} onChange={setViews} disabled={busy}>
                    {VIEWS.map(([v, l]) => (
                      <Option key={v} value={v}>
                        {l}
                      </Option>
                    ))}
                  </Dropdown>
                </Field>
              </div>
              {s && prod && (
                <Alert className="*:[svg]:text-(--warning-text)">
                  <Icon name="alert" />
                  <AlertTitle>Production secret</AlertTitle>
                  <AlertDescription>
                    <p className="m-0">The recipient will have a production credential. Type {s.name} to confirm.</p>
                    <Input
                      aria-label={`Type ${s.name} to confirm`}
                      value={typed}
                      onChange={(e) => setTyped(e.target.value)}
                      autoComplete="off"
                      spellCheck={false}
                      className="mono mt-2"
                      placeholder={s.name}
                    />
                  </AlertDescription>
                </Alert>
              )}
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
              <p className="m-0 flex gap-2 text-[13px] text-muted-foreground">
                <Icon name="lock" />
                {s
                  ? "End-to-end encrypted: the value is never sent to this page, and only the link can decrypt it."
                  : "End-to-end encrypted: the decryption key exists only in the link."}
              </p>
            </SheetBody>
            <SheetFooter className="flex-row gap-2">
              <Button type="submit" disabled={busy || (!!s && prod && typed !== s.name)}>
                {busy && <Spinner />}
                {busy ? "Creating link…" : "Create link"}
              </Button>
              <Button variant="ghost" type="button" disabled={busy} onClick={close}>
                Cancel
              </Button>
            </SheetFooter>
          </form>
        )}
      </SheetContent>
    </Sheet>
  );
}

/**
 * The Secret sharing page: the links made in this workspace, or in one project when `project` is given, and a new one
 * for a saved secret or a new value. The API lists what the viewer may see: every link for owners and admins, a
 * project's links for its admins, their own for anyone else.
 */
export function Sharing({ secrets, project }: { secrets: seed.Secret[]; project?: string }) {
  const inScope = (s: seed.Share) => !project || projectOf(s) === project;
  const [rows, setRows] = useState(() => seed.shares.filter(inScope));
  const [adding, setAdding] = useState(false);
  const [revoking, setRevoking] = useState<seed.Share | null>(null);
  // Fresh from the API each time the page opens, and again when the tab comes back into view: links made elsewhere
  // (a secret's menu, another tab) show up, and a link opened in another browser shows as used.
  useEffect(() => {
    let on = true;
    const load = () =>
      send((r) => r.listShares(project)).then(
        (l) => {
          if (on && l) setRows(l);
        },
        () => {},
      );
    void load();
    const again = () => {
      if (document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", again);
    window.addEventListener("focus", again);
    return () => {
      on = false;
      document.removeEventListener("visibilitychange", again);
      window.removeEventListener("focus", again);
    };
  }, [project]);
  const revoke = (s: seed.Share) =>
    send((r) => r.revokeShare(s.id)).then(
      () => {
        setRows((rs) => rs.map((x) => (x.id === s.id ? { ...x, state: "revoked" } : x)));
        const kept = seed.shares.find((x) => x.id === s.id);
        if (kept) kept.state = "revoked";
        toast.success(`Revoked ${s.label}`, { description: "The link no longer works." });
      },
      (e: Error) => {
        toast.error("The link was not revoked", { description: e.message });
        throw e;
      },
    );
  return (
    <section>
      <Head
        title="Secret sharing"
        sub={
          project
            ? `Links to secrets in ${project}. Each link expires and has a view limit. Revoke a link to stop it working at once. Agents cannot use share links.`
            : "Share a saved secret or a new value with someone outside this workspace through an expiring, view-limited link. Revoke a link to stop it working at once. Agents cannot use share links."
        }
      >
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Share a secret
        </Button>
      </Head>
      {rows.length === 0 ? (
        <EmptyState title="No share links">
          {project
            ? `Links to secrets in ${project} appear here. You can also share a saved secret from its menu on the Secrets page.`
            : "Share links you create appear here. You can also share a saved secret from its menu on the Secrets page."}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                {!project && <TableHead>Project</TableHead>}
                <TableHead>Created by</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Views</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => {
                const state = stateOf(s);
                const [label, variant] = STATE[state];
                return (
                  <TableRow key={s.id}>
                    <TableCell>
                      <span className="strong">{s.label}</span>
                      <br />
                      <span className="text-[13px] text-muted-foreground">
                        {s.secret ? (
                          <>
                            <span className="mono">{s.secret.name}</span>
                            {s.secret.project &&
                              ` v${s.version ?? 1} in ${project ? s.secret.env : `${s.secret.project} / ${s.secret.env}`}`}
                          </>
                        ) : (
                          "New value"
                        )}
                      </span>
                    </TableCell>
                    {!project && (
                      <TableCell className={projectOf(s) ? undefined : "text-muted-foreground"}>
                        {projectOf(s) ?? "Workspace"}
                      </TableCell>
                    )}
                    <TableCell>{s.by}</TableCell>
                    <TableCell>{ago(s.created)}</TableCell>
                    <TableCell className={state === "active" ? undefined : "text-muted-foreground"}>
                      {state === "active" ? inTime(s.expires) : state === "used" ? "Used up" : ago(s.expires)}
                    </TableCell>
                    <TableCell className="mono">
                      {s.views} of {s.maxViews}
                    </TableCell>
                    <TableCell>
                      <Badge variant={variant}>{label}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {state === "active" && (
                        <RowActions
                          name={s.label}
                          actions={[{ label: "Revoke", run: () => setRevoking(s), danger: true }]}
                        />
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      <ShareSheet
        open={adding}
        onClose={() => setAdding(false)}
        secrets={secrets}
        project={project}
        onMade={(s) => setRows((rs) => [s, ...rs.filter((x) => x.id !== s.id)])}
      />
      <ConfirmDialog
        danger
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        onConfirm={() => (revoking ? revoke(revoking) : undefined)}
        title={revoking ? `Revoke the link for ${revoking.label}?` : ""}
        confirmLabel="Revoke link"
      >
        The link stops working immediately. Anyone who already viewed it may still have the value; rotate the secret if
        needed.
      </ConfirmDialog>
    </section>
  );
}

/**
 * The page a share link opens (`#/s/<key>`), signed in or not. The value is opened in this browser with the key from
 * the link; opening counts a view, so it waits for the person to ask.
 */
export function SharedLinkPage({ client, linkKey }: { client?: Client; linkKey: string }) {
  const [state, setState] = useState<
    | { at: "ready" }
    | { at: "opening" }
    | { at: "open"; label: string; value: string; expires: number; viewsLeft: number }
    | { at: "gone" }
  >({ at: "ready" });
  const reveal = () => {
    if (!client) return setState({ at: "gone" });
    setState({ at: "opening" });
    openSharedLink(client, linkKey).then(
      (r) => {
        // The key leaves the address bar: a reload or a shared screen cannot use the link again.
        history.replaceState(null, "", location.pathname);
        setState({ at: "open", ...r });
      },
      () => setState({ at: "gone" }),
    );
  };
  return (
    <main className="grid min-h-svh place-items-center bg-background p-6">
      <Card variant="panel" className="w-full max-w-lg gap-4 p-6">
        <Wordmark className="h-6 w-auto self-start" />
        {state.at === "open" ? (
          <>
            <div className="grid gap-1">
              <h1 className="m-0 text-lg font-semibold">{state.label}</h1>
              <p className="m-0 text-[13px] text-muted-foreground">
                {state.viewsLeft === 0
                  ? "This was the last view. The link no longer works."
                  : `${state.viewsLeft} ${state.viewsLeft === 1 ? "view" : "views"} remaining. Expires ${localDateTime(state.expires, { zone: true })}.`}
              </p>
            </div>
            <SecretValue value={state.value} label={state.label} className="w-full" defaultRevealed />
            <p className="m-0 flex gap-2 text-[13px] text-muted-foreground">
              <Icon name="lock" />
              Decrypted in your browser. Locksmith never has access to this value. Store it securely.
            </p>
          </>
        ) : state.at === "gone" ? (
          <EmptyState kind="no-results" title="Link unavailable">
            This link has expired, reached its view limit, been revoked, or is incomplete. Ask the sender for a new one.
          </EmptyState>
        ) : (
          <>
            <div className="grid gap-1">
              <h1 className="m-0 text-lg font-semibold">Shared secret</h1>
              <p className="m-0 text-[13px] text-muted-foreground">
                This link may allow only one view. Reveal the secret when you are ready to store it.
              </p>
            </div>
            <Button type="button" className="self-start" onClick={reveal} disabled={state.at === "opening"}>
              {state.at === "opening" && <Spinner />}
              {state.at === "opening" ? "Decrypting…" : "Reveal secret"}
            </Button>
          </>
        )}
      </Card>
    </main>
  );
}
