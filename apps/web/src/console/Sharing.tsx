// Secret sharing: links that hand one secret to someone outside the workspace (owner decision 2026-12-06).
//
// A link holds a key after `#` that no server sees. A pasted value is sealed to it in this browser. A saved secret is
// shared as it is stored: the gateway seals its data key to the link, so the value never comes to this page either.
// The person who opens the link gets the value in their own browser (SharedLinkPage).
import { localDateTime } from "./time";
import { Check } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, AlertTitle } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Label } from "@locksmith-hq/ui/label";
import { NumberField } from "@locksmith-hq/ui/number-field";
import { reportError, withFlow } from "@locksmith/browser-telemetry";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Secret as SecretValue } from "@locksmith-hq/ui/secret";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import type { Client } from "@locksmith/control-plane-client";
import { toast } from "sonner";
import { Dropdown, Option } from "../Dropdown";
import * as seed from "./data";
import { Head, Icon, NOW, When, ago, inTime } from "./kit";
import { SecretValueField, takeSecretValue } from "./SecretValueField";
import { livePlan } from "./plans";
import { isLive, linkFor, openSharedLink, send, sharedLinkOpens } from "./live";
import { DocsLink } from "./docs";
import { FormSteps } from "./FormSteps";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

/** The limits the API takes: a link lives one minute to five years, and opens 1 to 999 times. A plan may allow less. */
const MIN_TTL = 60;
const MAX_TTL_DAYS = 5 * 365;
const MAX_VIEWS = 999;

const pad = (n: number) => String(n).padStart(2, "0");
const ymd = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const hhmm = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;

/** Where a share stands now. Sample rows have no state: work it out from the times and views. */
const stateOf = (s: seed.Share) =>
  s.state ??
  (s.expires !== null && s.expires <= NOW
    ? "expired"
    : s.maxViews !== null && s.views >= s.maxViews
      ? "used"
      : "active");

const STATE: Record<NonNullable<seed.Share["state"]>, [label: string, variant: "secondary" | "outline"]> = {
  active: ["Active", "secondary"],
  expired: ["Expired", "outline"],
  used: ["Used", "outline"],
  revoked: ["Revoked", "outline"],
  preparing: ["Preparing", "outline"],
  failed: ["Failed", "outline"],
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
  // Expiration: a day and a time of the sender's choosing (one day from now to start), or none.
  const [day, setDay] = useState(() => ymd(new Date(Date.now() + 86_400_000)));
  const [time, setTime] = useState(() => hhmm(new Date()));
  const [noExpiry, setNoExpiry] = useState(false);
  const [views, setViews] = useState(1);
  const [noViewLimit, setNoViewLimit] = useState(false);
  const [, redraw] = useState(0);
  const at = new Date(`${day}T${time || "00:00"}`);
  // A plan that names a limit has no links without one.
  const { shareDays, shareViews } = livePlan;
  const maxDays = Math.min(shareDays ?? MAX_TTL_DAYS, MAX_TTL_DAYS);
  const maxViews = Math.min(shareViews ?? MAX_VIEWS, MAX_VIEWS);
  const latest = new Date(Date.now() + maxDays * 86_400_000);
  const expiryProblem = noExpiry
    ? ""
    : !day || !time || Number.isNaN(at.getTime())
      ? "Pick a date and time."
      : at.getTime() < Date.now() + MIN_TTL * 1000
        ? "Pick a time at least one minute from now."
        : at > latest
          ? shareDays == null
            ? "Pick a date within five years, or choose No expiration."
            : `Pick a date within ${maxDays} days. That is the longest on your plan.`
          : "";
  const viewsProblem =
    noViewLimit || (Number.isInteger(views) && views >= 1 && views <= maxViews)
      ? ""
      : `Enter a whole number from 1 to ${maxViews}.`;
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
    // Read once and cleared now: the console never keeps a typed value.
    const value = takeSecretValue(form);
    if (!label) return setError("Enter a name.");
    if (what === "value" && !s && !value) return setError("Enter a value.");
    if (s && prod && typed !== s.name) return setError(`Type ${s.name} to share a production secret.`);
    if (expiryProblem || viewsProblem) return setError(expiryProblem || viewsProblem);
    // Worked out again now: the time picked may have come too close while the dialog stayed open.
    const ttl = noExpiry ? null : Math.floor((at.getTime() - Date.now()) / 1000);
    // Drawing again shows the field's own message.
    if (ttl !== null && ttl < MIN_TTL) return redraw((n) => n + 1);
    const most = noViewLimit ? null : views;
    setError(undefined);
    setBusy(true);
    const base = { label, ttl, views: most };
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
          expires: ttl === null ? null : NOW + ttl,
          views: 0,
          maxViews: most,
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

  if (!open) return null;
  return (
    <Modal onClose={() => !busy && close()}>
      {link ? (
        <>
          <ModalHeader icon={<Check />} iconTone="success">
            <ModalTitle>Share link created</ModalTitle>
            <ModalDescription>
              Copy the link now. It is shown only once and is not stored by Locksmith. Anyone with the link can view the
              secret until it expires, reaches its view limit or is revoked.
            </ModalDescription>
          </ModalHeader>
          <ModalBody className="grid content-start gap-4">
            {/* Blocked in Session Replay: the link holds its key. */}
            <InputGroup data-sentry-block>
              <InputGroupInput readOnly value={link} aria-label="Share link" className="font-mono text-xs" />
              <InputGroupAddon align="inline-end">
                <CopyButton value={link} label="link" />
              </InputGroupAddon>
            </InputGroup>
            {!isLive() && (
              <p className="m-0 text-[13px] text-muted-foreground">Sample data: this link is not functional.</p>
            )}
          </ModalBody>
          <ModalFooter>
            <Button type="button" onClick={close}>
              Done
            </Button>
          </ModalFooter>
        </>
      ) : (
        <FormSteps
          label="Share a secret"
          icon={secret && <Icon name="key" />}
          header={
            <>
              <ModalTitle>{secret ? `Share ${secret.name}` : "Share a secret"}</ModalTitle>
              <ModalDescription>
                Create a link for someone outside this workspace. Agents cannot use share links.
              </ModalDescription>
              <DocsLink topic="share" />
            </>
          }
          submit="Create link"
          busy={busy}
          busyLabel="Creating link…"
          disabled={(!!s && prod && typed !== s.name) || !!expiryProblem || !!viewsProblem}
          error={error}
          onSubmit={submit}
          steps={[
            {
              name: "Secret",
              body: (
                <>
                  {prod && (
                    <Alert variant="warning">
                      <Icon name="alert" />
                      <AlertTitle>Shares a production secret</AlertTitle>
                    </Alert>
                  )}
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
                      <FieldLabel required htmlFor="share-secret">
                        Secret
                      </FieldLabel>
                      <Dropdown aria-required id="share-secret" value={picked} onChange={setPicked} aria-label="Secret">
                        {secrets.map((x) => (
                          <Option key={x.id} value={x.id}>
                            {ref(x)}
                          </Option>
                        ))}
                      </Dropdown>
                      <FieldDescription>Shares the current version.</FieldDescription>
                    </Field>
                  ) : (
                    <SecretValueField
                      busy={busy}
                      relayed={false}
                      help="Encrypted in your browser. Locksmith cannot read it."
                    />
                  )}
                  <Field>
                    <FieldLabel required htmlFor="share-label">
                      Name
                    </FieldLabel>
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
                  <p className="m-0 flex gap-2 text-[13px] text-muted-foreground">
                    <Icon name="lock" />
                    {s
                      ? "End-to-end encrypted: the value is never sent to this page, and only the link can decrypt it."
                      : "End-to-end encrypted: the decryption key exists only in the link."}
                  </p>
                </>
              ),
            },
            {
              name: "Limits",
              body: (
                <>
                  {noExpiry && (
                    <Alert variant="warning">
                      <Icon name="alert" />
                      <AlertTitle>{noViewLimit ? "Never expires and has no view limit" : "Never expires"}</AlertTitle>
                    </Alert>
                  )}
                  <div className="grid gap-2">
                    <div className="grid grid-cols-[minmax(0,1fr)_120px] items-start gap-3">
                      <DatePicker
                        label="Expiration date"
                        required={!noExpiry}
                        value={noExpiry ? "" : day}
                        min={ymd(new Date())}
                        max={ymd(latest)}
                        presets={[1, 7, 30].filter((d) => d <= maxDays)}
                        disabled={busy || noExpiry}
                        onChange={setDay}
                      />
                      <div className="flex flex-col gap-1.5">
                        <Label
                          required={!noExpiry}
                          htmlFor="share-time"
                          className={noExpiry ? "opacity-50" : undefined}
                        >
                          Time
                        </Label>
                        <Input
                          id="share-time"
                          aria-required={!noExpiry}
                          type="time"
                          value={noExpiry ? "" : time}
                          disabled={busy || noExpiry}
                          aria-invalid={expiryProblem ? "true" : undefined}
                          onChange={(e) => setTime(e.target.value)}
                        />
                      </div>
                    </div>
                    {shareDays == null && (
                      <div>
                        <Label className="w-fit font-normal">
                          <Checkbox
                            checked={noExpiry}
                            disabled={busy}
                            onCheckedChange={(on) => setNoExpiry(on === true)}
                          />
                          No expiration
                        </Label>
                      </div>
                    )}
                    {!noExpiry && (
                      <p
                        className={`m-0 text-[13px] ${expiryProblem ? "text-(--destructive-text)" : "text-muted-foreground"}`}
                      >
                        {expiryProblem || `Expires ${localDateTime(at.getTime() / 1000, { zone: true })}.`}
                      </p>
                    )}
                  </div>
                  <div className="grid gap-2">
                    <NumberField
                      label="Maximum views"
                      required={!noViewLimit}
                      value={noViewLimit ? Number.NaN : views}
                      min={1}
                      max={maxViews}
                      step={1}
                      disabled={busy || noViewLimit}
                      error={viewsProblem || undefined}
                      help={noViewLimit ? undefined : `1 to ${maxViews}.`}
                      onChange={setViews}
                    />
                    {shareViews == null && (
                      <div>
                        <Label className="w-fit font-normal">
                          <Checkbox
                            checked={noViewLimit}
                            disabled={busy}
                            onCheckedChange={(on) => setNoViewLimit(on === true)}
                          />
                          No view limit
                        </Label>
                      </div>
                    )}
                  </div>
                  {s && prod && (
                    <Field>
                      <FieldLabel required htmlFor="share-confirm">
                        Type {s.name} to confirm
                      </FieldLabel>
                      <Input
                        aria-required
                        id="share-confirm"
                        value={typed}
                        onChange={(e) => setTyped(e.target.value)}
                        autoComplete="off"
                        spellCheck={false}
                        className="mono"
                        placeholder={s.name}
                      />
                    </Field>
                  )}
                </>
              ),
            },
          ]}
        />
      )}
    </Modal>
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
      <Head title="Secret sharing">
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
                    <TableCell>
                      <When at={s.created} />
                    </TableCell>
                    <TableCell className={state === "active" ? undefined : "text-muted-foreground"}>
                      {s.expires === null
                        ? state === "used"
                          ? "Used up"
                          : "No expiration"
                        : ["active", "preparing", "failed"].includes(state)
                          ? inTime(s.expires)
                          : state === "used"
                            ? "Used up"
                            : ago(s.expires)}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {s.maxViews === null ? (
                        <>
                          {s.views} <span className="text-muted-foreground">· No limit</span>
                        </>
                      ) : (
                        `${s.views} of ${s.maxViews}`
                      )}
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
 * the link; opening counts a view, so it waits for the person to ask. A link that no longer
 * works says so at once, from a check that counts nothing.
 */
export function SharedLinkPage({ client, linkKey }: { client?: Client; linkKey: string }) {
  const [state, setState] = useState<
    | { at: "checking" }
    | { at: "ready" }
    | { at: "opening" }
    | { at: "open"; label: string; value: string; expires: number | null; viewsLeft: number | null }
    | { at: "gone" }
  >({ at: client ? "checking" : "ready" });
  useEffect(() => {
    if (!client) return;
    let gone = false;
    sharedLinkOpens(client, linkKey).then((opens) => {
      if (!gone) setState((s) => (s.at === "checking" ? { at: opens ? "ready" : "gone" } : s));
    });
    return () => {
      gone = true;
    };
  }, [client, linkKey]);
  const reveal = () => {
    if (!client) return setState({ at: "gone" });
    setState({ at: "opening" });
    // Decrypting in this browser is the critical flow `console.secret_reveal`: a failure is reported with its tag.
    withFlow("console.secret_reveal", () => openSharedLink(client, linkKey)).then(
      (r) => {
        // The key leaves the address bar: a reload or a shared screen cannot use the link again.
        history.replaceState(null, "", location.pathname);
        setState({ at: "open", ...r });
      },
      (e: unknown) => {
        // An unknown, expired, used-up or revoked link is the API's one 404: the link's state, not a failure.
        if ((e as { status?: number } | null)?.status !== 404) reportError(e);
        setState({ at: "gone" });
      },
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
                  : [
                      state.viewsLeft === null
                        ? "No view limit."
                        : `${state.viewsLeft} ${state.viewsLeft === 1 ? "view" : "views"} remaining.`,
                      state.expires === null
                        ? "No expiration."
                        : `Expires ${localDateTime(state.expires, { zone: true })}.`,
                    ].join(" ")}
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
        ) : state.at === "checking" ? (
          <Spinner aria-label="Checking the link" />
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
