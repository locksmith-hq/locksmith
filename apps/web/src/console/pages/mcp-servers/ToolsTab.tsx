// A server's tools, and reviewing them.
import type { McpServer, McpServerTool, McpToolRisk } from "@locksmith/control-plane-client";
import { call, personName, secs, setsRules } from "./api";
import { Fragment, useState } from "react";
import {
  OPERATIONS,
  changedSinceReview,
  changesSinceReview,
  hintsAbove,
  holdsChanges,
  lastChange,
  operationLabel,
  operationOf,
  skillName,
  skillNotices,
  toolNotices,
  toolsInReviewOrder,
} from "../mcp-servers-data";
import { Empty, Head, ago, plural, warn } from "../../kit";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { Dropdown, Option } from "../../../Dropdown";
import { OperationName, ToolReview } from "../McpToolReview";
import { Pill } from "@locksmith-hq/ui/pill";
import { Button } from "@locksmith-hq/ui/button";

/** What the Tools and Skills tabs say: a skill is reviewed like a tool, but read only and never held. */
const KINDS = {
  tool: {
    title: "Tools",
    column: "Tool",
    one: "tool",
    empty: "No tools seen yet. They appear the first time an agent lists this server's tools through Locksmith.",
    held: "calls held",
    running: "calls running",
  },
  skill: {
    title: "Skills",
    column: "Skill",
    one: "skill",
    empty:
      "No skills seen yet. They appear the first time an agent lists this server's skills through Locksmith. A skill is instructions and files an agent reads, so a rule allows or hides it by the name skill.<name>.",
    held: "hidden from agents",
    running: "hidden from agents",
  },
} as const;

export function ToolsTab({
  server,
  tools,
  setTools,
  say,
  kind = "tool",
}: {
  server: McpServer;
  tools: McpServerTool[];
  setTools: (f: (t: McpServerTool[]) => McpServerTool[]) => void;
  say: (note: string) => void;
  kind?: keyof typeof KINDS;
}) {
  const admin = setsRules();
  const words = KINDS[kind];
  // The changed tool whose review is open.
  const [opened, setOpened] = useState<string | null>(null);
  const notices = kind === "skill" ? skillNotices(tools, admin) : toolNotices(tools, admin, server.when_tool_changes);
  const openTool = tools.find((t) => t.name === opened && changedSinceReview(t));
  const changeText = (t: McpServerTool) =>
    `Changed ${ago(secs(lastChange(t)!))}, ${holdsChanges(server.when_tool_changes, t) ? words.held : words.running}`;
  const reviewedText = (t: McpServerTool) =>
    t.reviewed_at ? `${personName(t.reviewed_by)}, ${ago(secs(t.reviewed_at))}` : null;
  const review = (t: McpServerTool, risk: McpToolRisk) =>
    call((r) => r.reviewMcpTool(server.id, t.name, risk)).then(
      (next) => {
        setTools((l) => l.map((x) => (x.name === t.name ? next : x)));
        setOpened(null);
        say(
          risk === "unreviewed"
            ? `${skillName(t)} is back to not reviewed`
            : `${skillName(t)} is now a ${operationLabel(risk).toLowerCase()} ${kind}`,
        );
      },
      (e: Error) => warn(e.message),
    );
  return (
    <>
      <Head title={words.title} />
      {/* One notice for everything waiting on a review, its reasons as lines, rather than a stack of boxes. */}
      {notices.length > 0 && (
        <Alert className="mb-4">
          <AlertTitle>
            {plural(tools.filter((t) => t.risk === "unreviewed" || changedSinceReview(t)).length, words.one)} to review
          </AlertTitle>
          <AlertDescription>
            <ul className="m-0 grid list-disc gap-1 pl-4">
              {notices.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      )}
      {tools.length === 0 ? (
        <Empty icon="s_terminal">{words.empty}</Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{words.column}</TableHead>
                <TableHead>Description</TableHead>
                <TableHead>Operation</TableHead>
                <TableHead>Review</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {toolsInReviewOrder(tools).map((t) => {
                const operation = operationOf(t);
                const above = t.risk === "unreviewed" ? null : hintsAbove(t);
                const changed = changesSinceReview(t).length > 0;
                return (
                  <TableRow key={t.name} data-unreviewed={t.risk === "unreviewed" || undefined}>
                    <TableCell>
                      <span className="grid gap-0.5 sm:min-w-48">
                        <span className="mono strong">
                          {/* A long name wraps after an underscore, not in the middle of a word. */}
                          {skillName(t)
                            .split(/(?<=_)/)
                            .map((part, i) => (
                              <Fragment key={i}>
                                {i > 0 && <wbr />}
                                {part}
                              </Fragment>
                            ))}
                        </span>
                        {t.title && <span className="text-xs text-muted-foreground">{t.title}</span>}
                      </span>
                    </TableCell>
                    <TableCell className="min-w-64">
                      {/* The server's own words about the tool: shown as plain text, never as markup. */}
                      {t.description ? (
                        <ClampedText lines={2} className="max-w-prose text-muted-foreground">
                          {t.description}
                        </ClampedText>
                      ) : (
                        <span className="text-muted-foreground">No description</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <span className="grid justify-items-start gap-1">
                        {/* A changed tool is decided in its review, beside what changed. */}
                        {admin && !changed ? (
                          <Dropdown
                            size="sm"
                            className="w-34"
                            aria-label={`Operation of ${skillName(t)}`}
                            placeholder="Not set"
                            value={operation ?? ""}
                            onChange={(v) => void review(t, v as McpToolRisk)}
                          >
                            {OPERATIONS.map((o) => (
                              <Option key={o.id} value={o.id}>
                                <OperationName operation={o.id} />
                              </Option>
                            ))}
                            {t.risk !== "unreviewed" && <Option value="unreviewed">Clear review</Option>}
                          </Dropdown>
                        ) : operation ? (
                          <span className={admin ? "sm:pl-3" : undefined}>
                            <OperationName operation={operation} />
                          </span>
                        ) : (
                          <span className={admin ? "text-muted-foreground sm:pl-3" : "text-muted-foreground"}>
                            Not set
                          </span>
                        )}
                        {above && (
                          <span
                            className={`text-xs text-muted-foreground ${admin ? "sm:pl-3" : ""}`}
                            title="The server's own hints are more dangerous than the reviewed operation"
                          >
                            Server says {operationLabel(above)}
                          </span>
                        )}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {changed || t.risk === "unreviewed" ? (
                        <span className="flex flex-wrap items-center justify-between gap-2 sm:min-w-62">
                          <span className="grid justify-items-start gap-1">
                            <Pill tone="warning">{t.risk === "unreviewed" ? "Not reviewed" : "Needs review"}</Pill>
                            {changed && <span className="text-xs">{changeText(t)}</span>}
                          </span>
                          {changed ? (
                            <Button
                              size="sm"
                              variant="outline"
                              aria-label={`${admin ? "Review" : "See"} the change to ${skillName(t)}`}
                              onClick={() => setOpened(t.name)}
                            >
                              {admin ? "Review" : "See change"}
                            </Button>
                          ) : (
                            admin &&
                            operation && (
                              <Button
                                size="sm"
                                variant="outline"
                                aria-label={`Confirm ${skillName(t)} as ${operationLabel(operation)}`}
                                onClick={() => void review(t, operation)}
                              >
                                Confirm
                              </Button>
                            )
                          )}
                        </span>
                      ) : (
                        (reviewedText(t) ?? "—")
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {openTool && (
        <ToolReview
          key={openTool.name}
          server={server}
          tool={openTool}
          status={changeText(openTool)}
          reviewed={reviewedText(openTool)}
          admin={admin}
          onConfirm={(operation) => void review(openTool, operation)}
          onClear={() => void review(openTool, "unreviewed")}
          onClose={() => setOpened(null)}
        />
      )}
    </>
  );
}
