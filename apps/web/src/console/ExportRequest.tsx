// #/export/<workspace>/<export>: a user approves an export they started with `smith export --workspace`. The command
// shows this address and a code, and the page shows the same code. It is the only place an export can be approved: it
// takes the console's own session and a fresh 2FA code, so a program on the user's computer cannot do it for them.
// No value reaches this page.
import { useEffect, useState } from "react";
import { FileKey, TriangleAlert } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Head } from "./kit";
import { isLive, openWorkspace, send, type WorkspaceExportView } from "./live";
import { withFreshCode } from "./stepUp";
import { localDateTime } from "./time";

const SAMPLE: WorkspaceExportView = {
  id: "wex_sample",
  code: "K7QF-2MXD",
  state: "waiting",
  item_count: 48,
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
};

const ENDED: Record<Exclude<WorkspaceExportView["state"], "waiting">, [title: string, body: string]> = {
  approved: ["Export approved", "The command is writing the file. Delete that file as soon as you have used it."],
  denied: ["Export declined", "The command was given no value."],
  expired: ["Export expired", "It was not approved in time, or a newer one took its place. Run the command again."],
};

export function ExportRequest({ org, id, workspace }: { org: string; id: string; workspace: string }) {
  const [item, setItem] = useState<WorkspaceExportView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const place = isLive() ? openWorkspace(org) : "open";
  useEffect(() => {
    if (place !== "open") return;
    let gone = false;
    setItem(null);
    setError(null);
    send((r) => r.workspaceExport(id)).then(
      (found) => !gone && setItem(found ?? SAMPLE),
      (e: unknown) => !gone && setError(e instanceof Error ? e.message : String(e)),
    );
    return () => {
      gone = true;
    };
  }, [id, place]);

  const decide = async (approve: boolean) => {
    setBusy(approve ? "approve" : "deny");
    setError(null);
    try {
      const now = await withFreshCode(() => send((r) => r.decideWorkspaceExport(id, approve)));
      setItem((was) => now ?? (was && { ...was, state: approve ? "approved" : "denied" }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const body = () => {
    if (place !== "open") {
      return (
        <EmptyState
          icon={<FileKey />}
          title="This export is for another workspace"
          action={
            place === "other" ? <Button onClick={() => openWorkspace(org, true)}>Open the workspace</Button> : undefined
          }
        >
          {place === "other" ? "Open that workspace to approve it." : "Sign in as the user who ran the command."}
        </EmptyState>
      );
    }
    if (!item && error) {
      return (
        <EmptyState kind="error" title="This export can't be opened">
          {error}
        </EmptyState>
      );
    }
    if (!item) return <Spinner aria-label="Loading the export" />;
    if (item.state !== "waiting") {
      const [title, text] = ENDED[item.state];
      return (
        <EmptyState icon={<FileKey />} title={title}>
          {text}
        </EmptyState>
      );
    }
    return (
      <Card className="max-w-[600px] gap-5 p-6">
        <div className="grid gap-1.5">
          <span className="text-sm text-muted-foreground" id="export-code">
            Code
          </span>
          <output aria-labelledby="export-code" className="font-mono text-3xl font-semibold tracking-wider">
            {item.code}
          </output>
          <span className="text-sm text-muted-foreground">
            Your terminal must show the same code. If it does not, or you did not run the command, decline it.
          </span>
        </div>
        <Facts
          items={[
            { label: "Workspace", value: workspace },
            { label: "Secrets", value: `${item.item_count}, from every project and environment` },
            { label: "Requested", value: localDateTime(item.created_at) },
            { label: "Expires", value: localDateTime(item.expires_at) },
          ]}
        />
        <Alert>
          <TriangleAlert className="text-(--warning-text)!" aria-hidden="true" />
          <AlertTitle>Every value will be readable in a file</AlertTitle>
          <AlertDescription>
            The file is on the computer where the command runs. Any program or AI agent there that runs as you can read
            it until you delete it.
          </AlertDescription>
        </Alert>
        {error && (
          <p role="alert" className="m-0 text-sm text-(--destructive-text)">
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="outline" disabled={busy !== null} onClick={() => void decide(false)}>
            {busy === "deny" ? "Declining" : "Decline"}
          </Button>
          <Button disabled={busy !== null} onClick={() => void decide(true)}>
            {busy === "approve" ? "Approving" : "Approve export"}
          </Button>
        </div>
      </Card>
    );
  };
  return (
    <section>
      <Head title="Export workspace" />
      {body()}
    </section>
  );
}
