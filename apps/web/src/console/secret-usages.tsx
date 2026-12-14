import { useEffect, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Skeleton } from "@locksmith-hq/ui/skeleton";
import type { SecretUsage } from "@locksmith/control-plane-client";
import { send } from "./live";

type Kind = SecretUsage["kind"];

/** What each use is called, one and many. */
const NOUN: Record<Kind, [string, string]> = {
  mcp_server: ["MCP server", "MCP servers"],
  binding: ["binding", "bindings"],
  integration: ["integration", "integrations"],
  agent_grant: ["agent grant", "agent grants"],
  access_grant: ["access grant", "access grants"],
  share: ["share link", "share links"],
};
/** The label in front of a list of uses: who or what holds them. */
const LABEL: Record<Kind, string> = {
  mcp_server: "MCP servers",
  binding: "Bindings",
  integration: "Integrations",
  agent_grant: "Agents",
  access_grant: "Users and groups",
  share: "Shared with",
};
const ORDER: Kind[] = ["mcp_server", "binding", "integration", "agent_grant", "access_grant", "share"];

/** Where a use can be fixed, when the console has a page for it. */
const link = (u: SecretUsage) =>
  u.kind === "mcp_server" && u.ref_id
    ? `#/access/mcp-servers/${u.ref_id}/settings`
    : u.kind === "integration"
      ? "#/integrations"
      : null;

const group = (items: SecretUsage[]) =>
  ORDER.map((k) => [k, items.filter((u) => u.kind === k)] as const).filter(([, us]) => us.length > 0);

/** "2 MCP servers and 1 binding": the uses of one side, counted by kind. Past the list's limit, "50 of 200". */
export const countLine = (items: SecretUsage[]) => {
  const parts = group(items).map(([k, us]) => {
    const all = Math.max(us.length, ...us.map((u) => u.of_kind ?? 0));
    const shown = all > us.length ? `${us.length} of ${all}` : `${all}`;
    return `${shown} ${NOUN[k][all === 1 ? 0 : 1]}`;
  });
  return parts.length < 2 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
};

function Uses({ items }: { items: SecretUsage[] }) {
  return (
    <ul className="mt-1 grid gap-1">
      {group(items).map(([k, us]) => (
        <li key={k}>
          <span className="text-muted-foreground">{LABEL[k]}: </span>
          {us.map((u, i) => {
            const to = link(u);
            return (
              <span key={`${u.ref_id ?? ""}${u.name}${i}`}>
                {i > 0 && ", "}
                {to ? (
                  <a href={to} className="font-medium underline underline-offset-2">
                    {u.name}
                  </a>
                ) : (
                  <span className="font-medium">{u.name}</span>
                )}
              </span>
            );
          })}
        </li>
      ))}
    </ul>
  );
}

/**
 * The delete dialog's account of what the secret is used for: what stops working and what goes with it. Sample data
 * has no uses to show, so nothing is shown there.
 */
export function SecretUsages({ project, env, secretId }: { project: string; env: string; secretId: string }) {
  const [state, setState] = useState<SecretUsage[] | "loading" | "failed" | null>("loading");
  useEffect(() => {
    let live = true;
    setState("loading");
    send((r) => r.secretUsages(project, env, secretId)).then(
      (items) => live && setState(items ?? null),
      () => live && setState("failed"),
    );
    return () => {
      live = false;
    };
  }, [project, env, secretId]);

  if (state === null) return null;
  if (state === "loading")
    return (
      <div role="status" aria-label="Checking what uses this secret" className="grid gap-2">
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-4 w-1/2" />
      </div>
    );
  if (state === "failed")
    return (
      <Alert>
        <AlertTitle>We couldn't check what uses this secret</AlertTitle>
        <AlertDescription>Anything that signs in with it stops working once it's deleted.</AlertDescription>
      </Alert>
    );
  const breaks = state.filter((u) => u.breaks);
  const goes = state.filter((u) => !u.breaks);
  if (!state.length) return <p className="text-sm text-muted-foreground">Nothing uses this secret right now.</p>;
  return (
    <div className="grid gap-3">
      {breaks.length > 0 && (
        <Alert variant="destructive">
          <AlertTitle>{countLine(breaks)} will stop working</AlertTitle>
          <AlertDescription>
            <Uses items={breaks} />
            <p className="mt-2">Each one needs a new secret. Owners and admins are told about each MCP server.</p>
          </AlertDescription>
        </Alert>
      )}
      {goes.length > 0 && (
        <Alert>
          <AlertTitle>{countLine(goes)} will be removed</AlertTitle>
          <AlertDescription>
            <Uses items={goes} />
          </AlertDescription>
        </Alert>
      )}
    </div>
  );
}
