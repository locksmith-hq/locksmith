// What a server's state and its tools' risks look like.
import {
  STATUS_LABEL,
  decisionLabel,
  defaultEffectLabel,
  disconnectedSince,
  effectLabel,
  serverIssues,
  type Effect,
} from "../mcp-servers-data";
import type { McpAccessCheck, McpDefaultEffect, McpServer, McpToolRisk } from "@locksmith/control-plane-client";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { BASE, secs } from "./api";
import { ago } from "../../kit";
import { Pill } from "@locksmith-hq/ui/pill";
import { OperationBadge } from "../McpToolReview";
import { Badge } from "@locksmith-hq/ui/badge";

export const STATUS = STATUS_LABEL;

/**
 * What is wrong with a server, each line with its fix. The status stays one word; this says why, and the server goes
 * back to Connected by itself once the fix lands.
 */
export function Issues({
  server,
  admin,
  checking,
  onCheck,
}: {
  server: McpServer;
  admin: boolean;
  checking: boolean;
  onCheck: () => void;
}) {
  const issues = serverIssues(server);
  if (!issues.length) return null;
  const [label] = STATUS[server.status];
  return (
    <Alert variant={issues.every((i) => i.id === "disabled") ? "default" : "destructive"} className="mb-4">
      <AlertTitle>
        {server.enabled ? label : "Disabled"}:{" "}
        {issues.length === 1 ? "1 thing to fix" : `${issues.length} things to fix`}
      </AlertTitle>
      <AlertDescription>
        <ul className="mt-1 grid w-full gap-2">
          {issues.map((i) => (
            <li key={i.id} className="flex flex-wrap items-center justify-between gap-3">
              <span>{i.text}</span>
              {admin &&
                (i.fix === "check" ? (
                  <Button type="button" variant="outline" size="sm" disabled={checking} onClick={onCheck}>
                    {checking && <Spinner />}
                    {i.fixLabel}
                  </Button>
                ) : (
                  <Button asChild variant="outline" size="sm">
                    <a href={`${BASE}/${server.id}/settings`}>{i.fixLabel}</a>
                  </Button>
                ))}
            </li>
          ))}
        </ul>
        {!admin && <p className="mt-2">An admin can fix this.</p>}
      </AlertDescription>
    </Alert>
  );
}

/** The server's status, with when it was last checked and what went wrong on hover. */
export function StatusPill({ server }: { server: McpServer }) {
  const [label, tone] = STATUS[server.status];
  const when = server.checked_at ? `Checked ${ago(secs(server.checked_at))}` : "Never checked";
  const base = server.check_problem ? `${when}: ${server.check_problem}` : when;
  const title = server.disconnected_at ? `${disconnectedSince(server.disconnected_at)} ${base}` : base;
  return (
    <Pill tone={tone} title={title}>
      {label}
    </Pill>
  );
}

/** A tool's reviewed operation, or that nobody reviewed it. */
export function RiskBadge({ risk }: { risk: McpToolRisk }) {
  return risk === "unreviewed" ? <Pill tone="warning">Not reviewed</Pill> : <OperationBadge operation={risk} />;
}

export function EffectBadge({ effect }: { effect: Effect }) {
  return (
    <Badge variant={effect === "deny" ? "destructive" : effect === "approve" ? "secondary" : "default"}>
      {effectLabel(effect)}
    </Badge>
  );
}

export function DecisionBadge({ decision }: { decision: McpAccessCheck["tools"][number]["decision"] }) {
  return (
    <Badge variant={decision === "hide" ? "outline" : decision === "approve" ? "secondary" : "default"}>
      {decisionLabel(decision)}
    </Badge>
  );
}

export function DefaultBadge({ effect }: { effect: McpDefaultEffect }) {
  return (
    <Badge variant={effect === "hide" ? "outline" : effect === "approve" ? "secondary" : "default"}>
      {defaultEffectLabel(effect)}
    </Badge>
  );
}
