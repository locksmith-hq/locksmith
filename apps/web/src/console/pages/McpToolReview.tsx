// Smith MCP > a server > Tools: how a tool's operation, a change since its review and a conflict with the server's own
// hints are shown. The table says it in one quiet line; the window it opens shows what changed and takes the decision.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { McpServer, McpServerTool } from "@locksmith/control-plane-client";
import { diffWordsWithSpace } from "diff";
import { ArrowRight, Asterisk, CircleDashed, Dot, Minus, PencilLine, Plus, Search, Trash2 } from "lucide-react";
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

const MARKS = {
  added: { icon: Plus, label: "Added", tone: "text-(--success-text)" },
  removed: { icon: Minus, label: "Removed", tone: "text-(--destructive-text)" },
  changed: { icon: Dot, label: "Changed", tone: "text-muted-foreground" },
} as const;
type Change = keyof typeof MARKS;

/** A green plus for what came, a red minus for what went. */
function ChangeMark({ change }: { change: Change }) {
  const { icon: Mark, label, tone } = MARKS[change];
  return <Mark role="img" aria-label={label} strokeWidth={2.5} className={`size-3.5 shrink-0 ${tone}`} />;
}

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
        <div className="flex items-baseline gap-2">
          <ChangeMark change="removed" />
          <del className={`${REMOVED} px-1`}>{before}</del>
        </div>
        <div className="flex items-baseline gap-2">
          <ChangeMark change="added" />
          <ins className={`${ADDED} px-1`}>{now || "No description"}</ins>
        </div>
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

type Row = { name: string; mono?: boolean; change?: Change; detail?: string; value: ReactNode };

function Lines({ rows }: { rows: Row[] }) {
  return (
    <ul className="m-0 grid list-none divide-y divide-border rounded-lg border border-border bg-background p-0">
      {rows.map((r, i) => (
        // Rows never move while the window is open, and two shortened names can be the same.
        <li key={i} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-3 py-2">
          <span className="flex min-w-0 items-center gap-2">
            {r.change && <ChangeMark change={r.change} />}
            <span className={r.mono ? "mono text-xs [overflow-wrap:anywhere]" : undefined}>{r.name}</span>
            {r.detail && <span className="text-xs text-muted-foreground">{r.detail}</span>}
          </span>
          <span className="ml-auto flex items-center gap-2 text-muted-foreground">{r.value}</span>
        </li>
      ))}
    </ul>
  );
}

/** Whether a call must send the parameter: an amber star, or a quiet dashed ring when it may be left out. */
function Requirement({ required }: { required: boolean }) {
  const Mark = required ? Asterisk : CircleDashed;
  return (
    <span className={`inline-flex items-center gap-1 ${required ? "text-(--warning-text)" : "text-muted-foreground"}`}>
      <Mark aria-hidden className="size-3.5 shrink-0" />
      {required ? "Required" : "Optional"}
    </span>
  );
}

const sentence = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);

/** One changed parameter: came, went or changed, what else is different, and whether a call must send it. */
function parameterRow(c: McpServerTool["parameter_changes"][number]): Row {
  const details = c.details.map(sentence).join(", ");
  // A change to the parameters as a whole is a sentence of its own.
  if (c.name === null) return { name: details, change: "changed", value: null };
  const flipped = c.change === "changed" && c.required !== c.was_required;
  const required = c.required ?? c.was_required;
  return {
    name: c.name,
    mono: true,
    change: c.change,
    // A change that is neither stricter nor about being required only accepts more.
    detail: details || (c.change === "changed" && !flipped ? "Accepts more than before" : undefined),
    value: (
      <>
        {flipped && (
          <>
            <Requirement required={c.was_required === true} />
            <ArrowRight aria-label="to" className="size-3.5" />
          </>
        )}
        {required !== null && <Requirement required={required} />}
      </>
    ),
  };
}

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
            {t.parameter_changes.length === 0 ? (
              <p className={BOX}>{REVERTED}</p>
            ) : (
              <Lines rows={t.parameter_changes.map(parameterRow)} />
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
