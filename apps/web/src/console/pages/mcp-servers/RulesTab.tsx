// A server's rules and its defaults.
import type {
  McpDefaultAccess,
  McpDefaultEffect,
  McpRule,
  McpServer,
  McpServerTool,
} from "@locksmith/control-plane-client";
import { GateBadge, useLocked } from "../../plans";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import {
  CALLER_KINDS,
  DEFAULT_EFFECTS,
  PLAN_FEATURE,
  REVIEWED_RISKS,
  defaultsSummary,
  expired,
  problemOf,
  ruleLabel,
  rulesBySubject,
  sameDefaults,
  subjectInText,
  subjectLabel,
  toolsLabel,
} from "../mcp-servers-data";
import { Dropdown, Option } from "../../../Dropdown";
import { DefaultBadge, EffectBadge } from "./status";
import { type FormEvent, useEffect, useState } from "react";
import { PreviewPanel, RuleModal, usePreview } from "./RuleModal";
import { call, personName, secs, setsRules, subjectName } from "./api";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Empty, Head, Icon, SectionHead, ago, warn } from "../../kit";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Pill } from "@locksmith-hq/ui/pill";
import { pickedDate } from "../../time";
import { RowActions } from "@locksmith-hq/ui/row-actions";

/** The defaults as a small grid: kinds of agent down, tool risks across. */
export function DefaultsGrid({
  value,
  onChange,
  flush,
}: {
  value: McpDefaultAccess;
  onChange?: (v: McpDefaultAccess) => void;
  /** Inside a card: no box of its own, a line above, and the first and last columns in line with the card's text. */
  flush?: boolean;
}) {
  const approvalLocked = useLocked("mcpRequests");
  return (
    <div
      className={
        flush
          ? "overflow-x-auto border-t border-border [&_[data-slot=table-container]]:rounded-none [&_[data-slot=table-container]]:border-0 [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4 [&_tr:last-child_td]:border-b-0"
          : "table-wrap"
      }
    >
      <Table aria-label="Default access">
        <TableHeader>
          <TableRow>
            <TableHead>Agents</TableHead>
            {REVIEWED_RISKS.map((r) => (
              <TableHead key={r.id}>{r.label}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {CALLER_KINDS.map((k) => (
            <TableRow key={k.id}>
              <TableCell>
                <div className="font-medium">{k.label}</div>
                {!onChange && <div className="small text-muted-foreground">{k.about}</div>}
              </TableCell>
              {REVIEWED_RISKS.map((r) => (
                <TableCell key={r.id}>
                  {onChange ? (
                    <Dropdown
                      aria-label={`${k.label}, ${r.label.toLowerCase()}`}
                      value={value[k.id][r.id]}
                      onChange={(e) =>
                        onChange({ ...value, [k.id]: { ...value[k.id], [r.id]: e as McpDefaultEffect } })
                      }
                    >
                      {DEFAULT_EFFECTS.map((d) => (
                        // A plan without approvals keeps the choice in view, but it cannot be picked and refused later.
                        <Option key={d.id} value={d.id} disabled={d.id === "approve" && approvalLocked}>
                          {d.label}
                          {d.id === "approve" && <GateBadge feature="mcpRequests" />}
                        </Option>
                      ))}
                    </Dropdown>
                  ) : (
                    <DefaultBadge effect={value[k.id][r.id]} />
                  )}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

/** Change the defaults: a centered form that shows, before saving, which agents gain or lose which tools. */
function DefaultsModal({
  server,
  onDone,
  onClose,
}: {
  server: McpServer;
  onDone: (s: McpServer) => void;
  onClose: () => void;
}) {
  const [value, setValue] = useState<McpDefaultAccess>(server.default_access);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const changed = !sameDefaults(value, server.default_access);
  const { preview, failed: previewFailed } = usePreview(server.id, changed ? { default_access: value } : null);
  const save = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFailed("");
    call((r) => r.updateMcpServer(server.id, { default_access: value })).then(
      (s) => {
        setBusy(false);
        onDone(s);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(problemOf(err) === PLAN_FEATURE ? "Needs approval is part of the Enterprise plan." : err.message);
      },
    );
  };
  return (
    <Modal wide onClose={onClose} label="Default access">
      <form className="contents" onSubmit={save} aria-label="Default access" noValidate>
        <ModalHeader>
          <ModalTitle>Default access</ModalTitle>
          <ModalDescription>
            What agents get on a reviewed tool of {server.display_name} that no exception covers. Exceptions keep their
            answer whatever you pick here.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <DefaultsGrid value={value} onChange={setValue} />
          <p className="small m-0 text-muted-foreground">
            Tools nobody reviewed stay hidden until someone reviews them, whatever the defaults say.
          </p>
          {changed && <PreviewPanel preview={preview} failed={previewFailed} />}
          {failed && (
            <Alert variant="destructive">
              <AlertDescription>{failed}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || !changed}>
            Save defaults
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function RulesTab({
  server,
  setServer,
  tools,
  rules,
  setRules,
  say,
}: {
  server: McpServer;
  setServer: (s: McpServer) => void;
  tools: McpServerTool[];
  rules: McpRule[];
  setRules: (f: (r: McpRule[]) => McpRule[]) => void;
  say: (note: string) => void;
}) {
  const admin = setsRules();
  const [adding, setAdding] = useState(false);
  const [editingDefaults, setEditingDefaults] = useState(false);
  const [removing, setRemoving] = useState<McpRule | null>(null);
  // Which exceptions change nothing today: worth a look, never removed by themselves. Owners and admins only.
  const [idle, setIdle] = useState<string[]>([]);
  const ruleKey = rules.map((r) => r.id).join(",");
  const defaultsKey = JSON.stringify(server.default_access);
  useEffect(() => {
    if (!admin || !ruleKey) {
      setIdle([]);
      return;
    }
    let live = true;
    call((r) => r.previewMcpAccess(server.id, {})).then(
      (p) => live && setIdle(p.unchanged_by ?? []),
      () => live && setIdle([]),
    );
    return () => {
      live = false;
    };
  }, [admin, server.id, ruleKey, defaultsKey]);
  const remove = (r: McpRule) =>
    call((x) => x.deleteMcpRule(server.id, r.id)).then(
      () => {
        setRules((l) => l.filter((x) => x.id !== r.id));
        say("Exception deleted. Locksmith applies it within seconds.");
      },
      (e: Error) => {
        warn(e.message);
        throw e;
      },
    );
  const sorted = rulesBySubject(rules).flatMap((g) => g.rules);
  return (
    <>
      <Head title="Access" />
      <Card className="mb-8 overflow-hidden pb-0">
        <CardHeader>
          <CardTitle>Default access</CardTitle>
          <CardDescription>
            For any reviewed tool no exception covers. Changing it never changes an exception.
          </CardDescription>
          {admin && (
            <CardAction>
              <Button type="button" variant="outline" size="sm" onClick={() => setEditingDefaults(true)}>
                Change defaults
              </Button>
            </CardAction>
          )}
        </CardHeader>
        {/* The grid runs to the card's edges under its header, not as a second bordered box inside the card. */}
        <CardContent className="px-0 pb-0">
          <DefaultsGrid flush value={server.default_access} />
        </CardContent>
      </Card>
      {editingDefaults && (
        <DefaultsModal
          server={server}
          onClose={() => setEditingDefaults(false)}
          onDone={(s) => {
            setEditingDefaults(false);
            setServer(s);
            say(`Defaults saved. ${defaultsSummary(s.default_access)}`);
          }}
        />
      )}
      <SectionHead>
        <h2>Exceptions</h2>
        <span className="n">{rules.length}</span>
        <Button type="button" size="sm" className="ml-auto" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add an exception
        </Button>
      </SectionHead>
      {adding && (
        <RuleModal
          server={server}
          tools={tools}
          onClose={() => setAdding(false)}
          onDone={(r) => {
            setAdding(false);
            setRules((l) => [...l, r]);
            say(`${ruleLabel(r)} for ${subjectInText(r, subjectName)}`);
          }}
        />
      )}
      <ConfirmDialog
        danger
        open={!!removing}
        onClose={() => setRemoving(null)}
        onConfirm={() => (removing ? remove(removing) : undefined)}
        title="Delete this exception?"
        confirmLabel="Delete"
      >
        {removing ? `${ruleLabel(removing)}, for ${subjectInText(removing, subjectName)}.` : ""} Those agents go back to
        the default access within seconds, unless another exception covers them.
      </ConfirmDialog>
      {rules.length === 0 ? (
        <Empty icon="shield">No exceptions. Every agent follows the default access.</Empty>
      ) : (
        <div className="table-wrap">
          <Table aria-label="Exceptions">
            <TableHeader>
              <TableRow>
                <TableHead>For</TableHead>
                <TableHead>Access</TableHead>
                <TableHead>Tools</TableHead>
                <TableHead>Until</TableHead>
                <TableHead>Why</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sorted.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="font-medium">
                    {subjectLabel({ subject_kind: r.subject_kind, subject_id: r.subject_id }, subjectName)}
                  </TableCell>
                  <TableCell>
                    <span className="flex flex-wrap items-center gap-1.5">
                      <EffectBadge effect={r.effect} />
                      {r.effect === "deny" && r.guardrail && (
                        <Pill tone="danger" title="Wins over every other rule">
                          Always
                        </Pill>
                      )}
                      {/* A guardrail that changes nothing today still guards against a later change to the defaults. */}
                      {idle.includes(r.id) && !(r.effect === "deny" && r.guardrail) && (
                        <Pill title="Agents get the same without it: the defaults or a broader exception already give it">
                          Changes nothing
                        </Pill>
                      )}
                    </span>
                  </TableCell>
                  <TableCell>{toolsLabel(r)}</TableCell>
                  <TableCell className="whitespace-nowrap">
                    {expired(r) ? (
                      <Pill tone="danger">Expired</Pill>
                    ) : r.expires_at ? (
                      pickedDate(r.expires_at)
                    ) : (
                      <span className="text-muted-foreground">No end</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <div>
                      {r.request_id ? (
                        <a href={`#/approvals/${r.request_id}`}>Access request</a>
                      ) : (
                        (r.reason ?? <span className="text-muted-foreground">No reason given</span>)
                      )}
                    </div>
                    <div className="small text-muted-foreground">
                      {personName(r.created_by)}, {ago(secs(r.created_at))}
                    </div>
                  </TableCell>
                  <TableCell className="w-10 text-right">
                    <RowActions
                      name={ruleLabel(r)}
                      actions={[{ label: "Delete", danger: true, run: () => setRemoving(r) }]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
