// One held request: what the agent would do, and the user's answer. Denying is a click. Approving is not: Rust asks the
// user through the system (Touch ID, or the password) and approves only after that.
import { useState, type ReactNode } from "react";
import { Fingerprint } from "lucide-react";
import { unwrap } from "@locksmith/sdk";
import { AgentLogo } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Facts } from "@locksmith-hq/ui/facts";
import { Label } from "@locksmith-hq/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { api, call, messageOf } from "../../lib/bridge";
import { Code } from "./Code";
import { covers, moreLine, passes, removes, title, updateLine, type Approval, type Pass } from "./words";

/** Text the agent sends. A long one scrolls inside its box, by keyboard too. */
function Sent({ label, text, notes }: { label: string; text?: string | null; notes: (string | false | undefined)[] }) {
  const said = notes.filter(Boolean).join(", ");
  return (
    <div className="grid gap-1">
      {text != null && (
        <pre
          tabIndex={0}
          aria-label={label}
          className="max-h-48 overflow-auto rounded-md border border-border bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap wrap-anywhere"
        >
          {text}
        </pre>
      )}
      {said && <p className="text-xs text-muted-foreground first-letter:uppercase">{said}</p>}
    </div>
  );
}

const Lines = ({ label, children }: { label: string; children: ReactNode }) => (
  <ul aria-label={label} className="grid gap-1">
    {children}
  </ul>
);

const size = (bytes: number) => (bytes < 1024 ? `${bytes} bytes` : `${(bytes / 1024).toFixed(1)} KB`);

function facts(a: Approval) {
  const { preview: p, secret_name, expires_at } = a;
  const { action, query, headers = [], body } = p;
  const rows: { label: string; value: ReactNode }[] = [];
  const add = (label: string, value: ReactNode) => rows.push({ label, value });
  if (action?.kind === "git_push") {
    const more = moreLine(action);
    add("Repository", `${p.host}${p.path}`);
    add(
      "Changes",
      <Lines label="Changes">
        {action.updates.map((u) => (
          <li key={u.ref} className={removes(u) ? "font-semibold" : undefined}>
            {updateLine(u)}
          </li>
        ))}
        {more && <li>{more}</li>}
      </Lines>,
    );
    if (action.options?.length) add("Push options", action.options.join(", "));
  } else if (action?.kind === "database") {
    add("Database", action.database);
    add("Host", p.host);
    add("User", action.role ?? "Made for each connection");
  } else if (action?.kind === "ssh") {
    add("Server", p.host);
    add("Port", String(action.port));
    add("User", action.user);
  } else if (action?.kind === "cloud_credentials") {
    add("Role", action.role);
    if (action.region) add("Region", action.region);
    add("Lasts", `${Math.round(action.duration_secs / 60)} minutes`);
    add(
      "Allows",
      action.allows?.length ? (
        <Lines label="Allows">
          {action.allows.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </Lines>
      ) : (
        "Everything the role may do"
      ),
    );
  } else {
    add("Call", <span className="font-mono">{`${p.method} ${p.host}${p.path}`}</span>);
  }
  if (p.truncated) add("Address", "Too long to show in full: only its start is shown");
  if (query) {
    const notes = [query.truncated && "only the start is shown", query.redacted && "credentials cut out"];
    add("Query", <Sent label="Query" text={query.text} notes={notes} />);
  }
  if (headers.length || p.headers_truncated) {
    const text = headers.map((h) => `${h.name}: ${h.text}${h.truncated ? "…" : ""}`).join("\n");
    const notes = [
      p.headers_truncated && "there are more headers than are shown",
      headers.some((h) => h.truncated) && "a value ending in … is cut short",
    ];
    add("Headers", <Sent label="Headers" text={text || null} notes={notes} />);
  }
  if (body) {
    const notes = [
      size(body.bytes),
      body.text == null && "not shown: it is not plain text, or holds files or XML",
      body.text != null && body.truncated && "only the start is shown",
      body.redacted && "credentials cut out",
    ];
    add("Body", <Sent label="Body" text={body.text} notes={notes} />);
  }
  if (secret_name) add("Secret", <span className="font-mono">{secret_name}</span>);
  if (a.approvals_needed > 1) add("Approvals", `${a.approvals_given} of ${a.approvals_needed}`);
  add("Closes", <TimeStamp at={Date.parse(expires_at)} />);
  return rows;
}

interface Props {
  approval: Approval;
  /** Whether an answer is on its way, the system's question included. */
  onBusy: (busy: boolean) => void;
  /** Gets what became of the request, in words. */
  onAnswer: (said: string) => void;
}

export function Request({ approval: a, onBusy, onAnswer }: Props) {
  const ways = passes(a);
  const [way, setWay] = useState(0);
  const [busy, setBusy] = useState<"approve" | "deny">();
  const [error, setError] = useState("");
  const [code, setCode] = useState(false);
  const chosen = ways[way];

  const run = (what: "approve" | "deny", work: () => Promise<void>) => {
    setBusy(what);
    onBusy(true);
    setError("");
    work()
      .catch((e: unknown) => setError(messageOf(e)))
      .finally(() => {
        setBusy(undefined);
        onBusy(false);
      });
  };
  const approve = (pass: Pass, label: string) =>
    run("approve", async () => {
      const outcome = await call<"approved" | "code_needed" | { waiting: { left: number } }>(
        "plugin:presence|approve",
        { id: a.id, pass },
      );
      if (outcome === "code_needed") return setCode(true);
      if (typeof outcome === "object") {
        const { left } = outcome.waiting;
        return onAnswer(
          `Approval recorded. ${a.agent_name} waits for ${left} more ${left === 1 ? "approval" : "approvals"}.`,
        );
      }
      onAnswer(`Approved: ${label.toLowerCase()}. ${a.agent_name} can try again now.`);
    });
  const deny = () =>
    run("deny", async () => {
      const path = { approval_id: a.id };
      unwrap(await api.POST("/v1/agent-approvals/{approval_id}/deny", { params: { path }, body: {} }));
      onAnswer(`Declined. ${a.agent_name} is told no for the next hour.`);
    });

  return (
    <>
      <div className="flex items-center gap-3">
        <AgentLogo name={a.agent_name} type={a.requested_by ? "person" : "agent_identity"} />
        <div className="min-w-0">
          <h2 className="truncate font-semibold">{a.agent_name}</h2>
          <p className="text-sm text-muted-foreground">
            Asked <TimeStamp at={Date.parse(a.created_at)} />
          </p>
        </div>
      </div>
      <Facts className="[&>dd]:min-w-0 [&>dd]:wrap-anywhere" items={facts(a)} />
      {a.can_approve && chosen ? (
        <div className="grid gap-1.5">
          <Label htmlFor="approve-for">Allow</Label>
          <Select value={String(way)} onValueChange={(v) => setWay(Number(v))} disabled={ways.length < 2 || !!busy}>
            <SelectTrigger id="approve-for" className="w-48">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ways.map((w, i) => (
                <SelectItem key={w.label} value={String(i)}>
                  {w.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="text-sm text-muted-foreground">{covers(a, chosen.pass)}</p>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">
          {a.approvals_needed > 1
            ? "It waits for other approvers. You can decline it."
            : a.chosen_approvers
              ? "This environment's approvers, or an owner or admin, approve it. You can decline it."
              : "An owner or admin set this limit, so one of them approves it. You can decline it."}
        </p>
      )}
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <div className="flex gap-2">
        {a.can_approve && chosen && (
          <Button type="button" disabled={!!busy} onClick={() => approve(chosen.pass, chosen.label)}>
            {busy === "approve" ? <Spinner aria-hidden /> : <Fingerprint />}
            {busy === "approve" ? "Confirm that it is you" : "Approve"}
          </Button>
        )}
        <Button type="button" variant="outline" disabled={!!busy} onClick={deny}>
          Decline
        </Button>
      </div>
      {code && chosen && (
        <Code
          what={title(a)}
          onClose={() => setCode(false)}
          onEntered={() => {
            setCode(false);
            approve(chosen.pass, chosen.label);
          }}
        />
      )}
    </>
  );
}
