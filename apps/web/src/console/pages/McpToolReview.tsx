// Smith MCP > a server > Tools: how a tool's operation, a change since its review and a conflict with the server's own
// hints are shown. The table says it in one quiet line; the window it opens shows what changed and takes the decision.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { McpServer, McpServerTool } from "@locksmith/control-plane-client";
import { diffWordsWithSpace } from "diff";
import { ArrowRight, PencilLine, Search, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { ServerLogo } from "./mcp-logo";
import {
  changesSinceReview,
  hintChanges,
  hintsAbove,
  OPERATIONS,
  operationLabel,
  operationOf,
  type Operation,
  skillName,
} from "./mcp-servers-data";

const OPERATION_ICONS = {
  read: { icon: Search, tone: "text-muted-foreground" },
  write: { icon: PencilLine, tone: "text-warning" },
  destructive: { icon: Trash2, tone: "text-destructive" },
} as const;

/** An operation's name after its icon, so queries, mutations and deletes tell apart at a glance. */
export function OperationName({ operation }: { operation: Operation }) {
  const { icon: Mark, tone } = OPERATION_ICONS[operation];
  return (
    <span className="inline-flex items-center gap-2">
      <Mark aria-hidden className={`size-3.5 shrink-0 ${tone}`} data-operation={operation} />
      {operationLabel(operation)}
    </span>
  );
}

export function OperationBadge({ operation }: { operation: Operation }) {
  return (
    <Badge variant={operation === "destructive" ? "destructive" : operation === "write" ? "secondary" : "outline"}>
      <OperationName operation={operation} />
    </Badge>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="grid gap-2">
      <h3 className="text-sm font-medium">{title}</h3>
      {children}
    </section>
  );
}

const BOX = "rounded-lg border border-border bg-background px-3 py-2.5 leading-relaxed";
const REMOVED = "rounded-sm bg-(--destructive-weak) text-(--destructive-text)";
const ADDED = "rounded-sm bg-(--success-weak) text-(--success-text) no-underline";

const REVERTED = "Changed, then changed back to what was reviewed.";

/** The new text with the words that went struck out and the words that came marked. The server's words: plain text. */
function DescriptionChange({ before, now }: { before: string | null; now: string | null }) {
  // Not known (recorded before the console kept it) is not the same as empty.
  if (before === null)
    return (
      <>
        <p className={BOX}>{now ?? "No description"}</p>
        <p className="text-xs text-muted-foreground">The earlier description was not recorded.</p>
      </>
    );
  if (before === (now ?? ""))
    return (
      <>
        <p className={BOX}>{now || "No description"}</p>
        <p className="text-xs text-muted-foreground">{REVERTED}</p>
      </>
    );
  const parts = diffWordsWithSpace(before, now ?? "");
  const kept = parts.reduce((n, p) => (p.added || p.removed ? n : n + p.value.length), 0);
  // Two texts with little in common read better one after the other than word by word.
  if (kept < Math.min(before.length, (now ?? "").length) / 2)
    return (
      <div className={`grid gap-2 ${BOX}`}>
        <del className={`${REMOVED} px-1`}>{before}</del>
        <ins className={`${ADDED} px-1`}>{now || "No description"}</ins>
      </div>
    );
  return (
    <p className={BOX}>
      {parts.map((p, i) =>
        p.removed ? (
          <del key={i} className={REMOVED}>
            {p.value}
          </del>
        ) : p.added ? (
          <ins key={i} className={ADDED}>
            {p.value}
          </ins>
        ) : (
          <span key={i}>{p.value}</span>
        ),
      )}
    </p>
  );
}

function Lines({ rows }: { rows: { name: string; mono?: boolean; value: ReactNode }[] }) {
  return (
    <ul className="m-0 grid list-none divide-y divide-border rounded-lg border border-border bg-background p-0">
      {rows.map((r, i) => (
        // One parameter can have several lines, so its name is no key.
        <li key={i} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-3 py-2">
          <span className={r.mono ? "mono text-xs [overflow-wrap:anywhere]" : undefined}>{r.name}</span>
          <span className="flex items-center gap-2 text-muted-foreground">{r.value}</span>
        </li>
      ))}
    </ul>
  );
}

/** The parameter and what happened to it, from the API's `path: now required` line. */
const parameterLine = (line: string) => {
  const cut = line.lastIndexOf(": ");
  // A line that names no parameter is a sentence of its own.
  if (cut < 0) return { name: line.charAt(0).toUpperCase() + line.slice(1), value: null };
  const what = line.slice(cut + 2);
  return { name: line.slice(0, cut), mono: true, value: what.charAt(0).toUpperCase() + what.slice(1) };
};

/** A changed tool: the conflict with the server's hints if there is one, what changed, and the one decision to take. */
export function ToolReview({
  server,
  tool: t,
  status,
  reviewed,
  admin,
  onConfirm,
  onClear,
  onClose,
}: {
  server: McpServer;
  tool: McpServerTool;
  /** When it changed and what that does to its calls. */
  status: string;
  /** Who reviewed it last and when; null when nobody did. */
  reviewed: string | null;
  admin: boolean;
  onConfirm: (operation: Operation) => void;
  /** Takes the review back without approving the change first. */
  onClear: () => void;
  onClose: () => void;
}) {
  const [picked, setPicked] = useState<Operation | null>(operationOf(t));
  const changes = changesSinceReview(t);
  const hints = hintChanges(t);
  const above = hintsAbove(t);
  const current = operationOf(t);
  return (
    <Modal wide onClose={onClose}>
      <ModalHeader
        icon={<ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={20} />}
      >
        <ModalTitle className="mono">{skillName(t)}</ModalTitle>
        <ModalDescription>{status}</ModalDescription>
      </ModalHeader>
      <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6 pb-2">
        {changes.includes("description") && (
          <Section title="Description">
            <DescriptionChange before={t.previous_description} now={t.description} />
          </Section>
        )}
        {changes.includes("schema") && (
          <Section title="Parameters">
            {t.schema_changes.length === 0 ? (
              <p className={BOX}>Changed in a way that may refuse calls</p>
            ) : (
              <Lines rows={t.schema_changes.map(parameterLine)} />
            )}
          </Section>
        )}
        {changes.includes("hints") && (
          <Section title="Server hints">
            {hints.length === 0 ? (
              <p className={BOX}>{REVERTED}</p>
            ) : (
              <Lines
                rows={hints.map((h) => ({
                  name: h.label,
                  value: (
                    <>
                      {h.before}
                      <ArrowRight aria-label="to" className="size-3.5" />
                      <span className="font-medium text-foreground">{h.now}</span>
                    </>
                  ),
                }))}
              />
            )}
          </Section>
        )}
        <Section title="Operation">
          {admin ? (
            <ToggleGroup
              type="single"
              variant="outline"
              aria-label="Operation"
              value={picked ?? ""}
              onValueChange={(v) => v && setPicked(v as Operation)}
            >
              {OPERATIONS.map((o) => (
                <ToggleGroupItem key={o.id} value={o.id}>
                  <OperationName operation={o.id} />
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          ) : current ? (
            <OperationName operation={current} />
          ) : (
            <span className="text-muted-foreground">Not set</span>
          )}
          {above && current && (
            <p className="text-muted-foreground">
              Reviewed as {operationLabel(current)}, but the server marks it as{" "}
              <span className="font-medium text-foreground">{operationLabel(above)}</span>.
            </p>
          )}
          <p className="text-xs text-muted-foreground">
            {reviewed ? `Last reviewed by ${reviewed}` : "Nobody has reviewed this yet"}
          </p>
        </Section>
      </ModalBody>
      <ModalFooter className="flex-wrap">
        {admin && t.risk !== "unreviewed" && (
          <Button variant="ghost" type="button" className="mr-auto" onClick={onClear}>
            Clear review
          </Button>
        )}
        <Button variant="outline" type="button" onClick={onClose}>
          Close
        </Button>
        {admin && (
          <Button type="button" disabled={!picked} onClick={() => picked && onConfirm(picked)}>
            {picked ? `Confirm as ${operationLabel(picked)}` : "Confirm"}
          </Button>
        )}
      </ModalFooter>
    </Modal>
  );
}
