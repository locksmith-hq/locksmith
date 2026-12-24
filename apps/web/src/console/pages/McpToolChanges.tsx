// What a server does when one of its tools changes: hold agents' calls until someone reviews the tool again, or keep
// running them, by kind of change, with exceptions for some agents. On the server's Settings tab, for owners and admins.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@locksmith-hq/ui/item";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { McpChangeException, McpChangePolicy, McpServer } from "@locksmith/control-plane-client";
import { useState, type FormEvent } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { agents, members, projects } from "../kit";
import { groupNames } from "../live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { GateBadge, Locked, useLocked } from "../plans";
import {
  CHANGE_KINDS,
  ON_CHANGE,
  PLAN_FEATURE,
  SUBJECTS,
  policyWith,
  policyWithout,
  problemOf,
  sameSubject,
  subjectInText,
  subjectLabel,
  type ChangeKind,
  type OnChange,
  type SubjectKind,
} from "./mcp-servers-data";

/** Picks the agent, user, project or group an exception is for, by the name the console shows. */
export function SubjectDropdown({
  kind,
  value,
  onChange,
}: {
  kind: SubjectKind;
  value: string;
  onChange: (key: string) => void;
}) {
  const one = (label: string, items: [key: string, text: string][]) => (
    <Dropdown aria-label={label} placeholder={`Pick ${article(label)}`} value={value} onChange={onChange}>
      {items.map(([key, text]) => (
        <Option key={key} value={key}>
          {text}
        </Option>
      ))}
    </Dropdown>
  );
  if (kind === "agent")
    return one(
      "Agent",
      agents.map((a) => [a.name, a.name]),
    );
  if (kind === "user")
    return one(
      "User",
      members.filter((m) => m.email).map((m) => [m.email, `${m.name} (${m.email})`]),
    );
  if (kind === "project")
    return one(
      "Project",
      projects.map((p) => [p.id, p.id]),
    );
  if (kind === "group")
    return one(
      "Group",
      groupNames().map((g) => [g, g]),
    );
  return null;
}
const article = (label: string) => `${label === "Agent" ? "an" : "a"} ${label.toLowerCase()}`;

const onChangeLabel = (v: OnChange) => ON_CHANGE.find((o) => o.id === v)?.label ?? v;
const FOR = SUBJECTS.filter((s) => s.id !== "everyone");
const saveError = (e: Error) =>
  problemOf(e) === PLAN_FEATURE ? "Exceptions for a group are part of the Team plan." : e.message;

type Names = {
  /** The API's id for what a dropdown picked. */
  subjectId: (kind: SubjectKind, key: string) => string;
  /** The name the console shows for the API's id. */
  subjectName: (kind: SubjectKind, id: string) => string;
};

function ActionDropdown({
  value,
  onChange,
  ...rest
}: {
  value: OnChange;
  onChange: (v: OnChange) => void;
  id?: string;
  disabled?: boolean;
  "aria-label"?: string;
}) {
  return (
    <Dropdown {...rest} value={value} onChange={(v) => onChange(v as OnChange)}>
      {ON_CHANGE.map((o) => (
        <Option key={o.id} value={o.id}>
          {o.label}
        </Option>
      ))}
    </Dropdown>
  );
}

/** Add an exception, or change what one does. */
function ChangeExceptionModal({
  policy,
  old,
  save,
  onClose,
  subjectId,
  subjectName,
}: Names & {
  policy: McpChangePolicy;
  old?: McpChangeException;
  save: (p: McpChangePolicy) => Promise<unknown>;
  onClose: () => void;
}) {
  const groupsLocked = useLocked("groups");
  const [kind, setKind] = useState<SubjectKind>(old?.subject_kind ?? "agent");
  const [key, setKey] = useState("");
  // An exception that repeats the server's own setting does nothing: it starts as the opposite.
  const other = (v: OnChange): OnChange => (v === "hold" ? "run" : "hold");
  const [does, setDoes] = useState<Record<ChangeKind, OnChange>>(
    old ?? { description: other(policy.description), schema: other(policy.schema), hints: other(policy.hints) },
  );
  const [error, setError] = useState("");
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(false);
  const named = FOR.find((s) => s.id === kind)?.named ?? false;
  const blocked = !old && kind === "group" && groupsLocked;
  const title = old ? "Change exception" : "Add a change exception";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!old && named && !key) return setError("Choose who the exception is for.");
    const next: McpChangeException = {
      subject_kind: kind,
      subject_id: old ? old.subject_id : named ? subjectId(kind, key) : null,
      description: does.description,
      schema: does.schema,
      hints: does.hints,
    };
    if (!old && policy.exceptions.some((x) => sameSubject(x, next)))
      return setError("There is already an exception for them.");
    setBusy(true);
    setFailed("");
    save(policyWith(policy, next)).then(onClose, (err: Error) => {
      setBusy(false);
      setFailed(saveError(err));
    });
  };
  return (
    <Modal onClose={onClose} label={title}>
      <form className="contents" onSubmit={submit} aria-label={title} noValidate>
        <ModalHeader>
          <ModalTitle>{title}</ModalTitle>
          <ModalDescription>
            What happens to these agents' calls when a tool changes. The most specific exception decides.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-5">
          {old ? (
            <p className="m-0 font-medium">{subjectLabel(old, subjectName)}</p>
          ) : (
            <Field data-invalid={!!error || undefined}>
              <FieldLabel required htmlFor="change-for">
                For
              </FieldLabel>
              <Dropdown
                aria-required
                id="change-for"
                value={kind}
                onChange={(v) => {
                  setKind(v as SubjectKind);
                  setKey("");
                  setError("");
                }}
              >
                {FOR.map((s) => (
                  <Option key={s.id} value={s.id}>
                    {s.label}
                    {s.id === "group" && <GateBadge feature="groups" />}
                  </Option>
                ))}
              </Dropdown>
              {!blocked && (
                <SubjectDropdown
                  kind={kind}
                  value={key}
                  onChange={(k) => {
                    setKey(k);
                    setError("");
                  }}
                />
              )}
              {error && <FieldError>{error}</FieldError>}
            </Field>
          )}
          {blocked ? (
            <Locked feature="groups" size="compact" />
          ) : (
            CHANGE_KINDS.map((k) => (
              <Field key={k.id}>
                <FieldLabel htmlFor={`change-${k.id}`}>{k.label}</FieldLabel>
                <ActionDropdown
                  id={`change-${k.id}`}
                  value={does[k.id]}
                  onChange={(v) => setDoes((d) => ({ ...d, [k.id]: v }))}
                />
                <FieldDescription>{k.about}</FieldDescription>
              </Field>
            ))
          )}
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
          <Button type="submit" disabled={busy || blocked}>
            {old ? "Save exception" : "Add exception"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** The card on the Settings tab. Each choice is saved as it is made. */
export function ToolChangesCard({
  server,
  save,
  say,
  ...names
}: Names & {
  server: McpServer;
  /** Stores the settings whole, and shows the server as the API answers it. */
  save: (p: McpChangePolicy) => Promise<unknown>;
  say: (note: string) => void;
}) {
  const policy = server.when_tool_changes;
  const approvalLocked = useLocked("mcpRequests");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const [open, setOpen] = useState<"new" | McpChangeException | null>(null);
  const store = (p: McpChangePolicy, note: string) => {
    setBusy(true);
    setFailed("");
    save(p)
      .then(
        () => say(note),
        (e: Error) => setFailed(saveError(e)),
      )
      .finally(() => setBusy(false));
  };
  return (
    <Card
      variant="panel"
      className="mb-6 max-w-2xl gap-0 overflow-hidden p-0"
      role="region"
      aria-labelledby="mcp-tool-changes"
    >
      <div className="p-6 pb-2">
        <h2 id="mcp-tool-changes" className="m-0 text-[15px] font-semibold">
          When a tool changes
        </h2>
        <p className="m-0 mt-1 text-sm text-muted-foreground">
          {approvalLocked
            ? "Held means hidden from agents until someone reviews the tool again."
            : "Held calls wait for approval until someone reviews the tool again."}{" "}
          Owners' and admins' agents are held too. A changed skill always waits for a review.
        </p>
      </div>
      <div className="px-6">
        {CHANGE_KINDS.map((k) => (
          <Item key={k.id} className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
            <ItemContent>
              <ItemTitle>{k.label}</ItemTitle>
              <ItemDescription className="line-clamp-none">{k.about}</ItemDescription>
            </ItemContent>
            <ItemActions>
              <ActionDropdown
                aria-label={`${k.label}: what happens`}
                disabled={busy}
                value={policy[k.id]}
                onChange={(v) =>
                  store(
                    { ...policy, [k.id]: v },
                    `${k.label}: ${onChangeLabel(v).toLowerCase()} on ${server.display_name}`,
                  )
                }
              />
            </ItemActions>
          </Item>
        ))}
      </div>
      {failed && (
        <Alert variant="destructive" className="mx-6 mb-4 w-auto">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      <div className="flex items-center gap-2 border-t border-border px-6 py-3">
        <h3 className="m-0! text-sm font-medium">Exceptions</h3>
        {policy.exceptions.length === 0 && (
          <span className="text-sm text-muted-foreground">None. Every agent gets the same.</span>
        )}
        <Button type="button" variant="outline" size="sm" className="ml-auto" onClick={() => setOpen("new")}>
          Add a change exception
        </Button>
      </div>
      {policy.exceptions.length > 0 && (
        <div className="overflow-x-auto border-t border-border [&_[data-slot=table-container]]:rounded-none [&_[data-slot=table-container]]:border-0 [&_td:first-child]:pl-6 [&_th:first-child]:pl-6 [&_tr:last-child_td]:border-b-0">
          <Table aria-label="Change exceptions">
            <TableHeader>
              <TableRow>
                <TableHead>For</TableHead>
                <TableHead>Description</TableHead>
                <TableHead>Schema</TableHead>
                <TableHead>Hints</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {policy.exceptions.map((e) => {
                const who = subjectLabel(e, names.subjectName);
                return (
                  <TableRow key={`${e.subject_kind}:${e.subject_id ?? ""}`}>
                    <TableCell className="font-medium">{who}</TableCell>
                    {CHANGE_KINDS.map((k) => (
                      <TableCell key={k.id}>
                        <Badge variant={e[k.id] === "hold" ? "secondary" : "outline"}>{onChangeLabel(e[k.id])}</Badge>
                      </TableCell>
                    ))}
                    <TableCell className="w-10 text-right">
                      <RowActions
                        name={who}
                        actions={[
                          { label: "Change", run: () => setOpen(e) },
                          {
                            label: "Delete",
                            danger: true,
                            run: () =>
                              store(
                                policyWithout(policy, e),
                                `Exception deleted for ${subjectInText(e, names.subjectName)}`,
                              ),
                          },
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
      {open && (
        <ChangeExceptionModal
          {...names}
          policy={policy}
          old={open === "new" ? undefined : open}
          save={(p) => save(p).then(() => say(open === "new" ? "Exception added" : "Exception saved"))}
          onClose={() => setOpen(null)}
        />
      )}
    </Card>
  );
}
