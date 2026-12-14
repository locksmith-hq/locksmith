import { useEffect, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import type { McpServer } from "@locksmith/control-plane-client";
import { viewer } from "./data";
import { send } from "./live";
import { needsFix, serverIssues, STATUS_LABEL } from "./pages/mcp-servers-data";

const BASE = "#/access/mcp-servers";

/**
 * The home screen's warning about MCP servers that need a fix, for the owners and admins who can make it. It lists
 * each server with its status and first problem, and leaves once every server works again. Sample data has none.
 */
export function McpAttention() {
  const admin = viewer()?.role === "Owner" || viewer()?.role === "Admin";
  const [broken, setBroken] = useState<McpServer[]>([]);
  useEffect(() => {
    if (!admin) return;
    let live = true;
    send((r) => r.listMcpServers()).then(
      (all) => live && setBroken((all ?? []).filter((s) => s.enabled && needsFix(s))),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [admin]);
  if (!admin || broken.length === 0) return null;
  const one = broken.length === 1 ? broken[0]! : null;
  return (
    <Alert variant="destructive" className="mb-6" aria-label="MCP servers that need a fix">
      <AlertTitle>{one ? `${one.display_name} needs a fix` : `${broken.length} MCP servers need a fix`}</AlertTitle>
      <AlertDescription>
        <p>Agents get none of their tools until they're fixed. Each one is active again as soon as it is.</p>
        <ul className="mt-2 grid w-full gap-2">
          {broken.slice(0, 5).map((s) => {
            const issue = serverIssues(s)[0];
            return (
              <li key={s.id} className="flex flex-wrap items-center justify-between gap-3">
                <span>
                  <span className="font-medium">{s.display_name}</span>
                  <span className="text-muted-foreground">
                    {" "}
                    · {STATUS_LABEL[s.status][0]}
                    {issue ? `. ${issue.text}` : ""}
                  </span>
                </span>
                <Button asChild variant="outline" size="sm">
                  <a href={`${BASE}/${s.id}/${issue?.fix === "check" ? "tools" : "settings"}`}>
                    {issue?.fixLabel ?? "Open"}
                  </a>
                </Button>
              </li>
            );
          })}
        </ul>
        {broken.length > 5 && (
          <p className="mt-2">
            <a href={BASE} className="underline underline-offset-2">
              See all {broken.length}
            </a>
          </p>
        )}
      </AlertDescription>
    </Alert>
  );
}
