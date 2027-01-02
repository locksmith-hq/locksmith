// Adding a rule, and seeing what it changes before it is saved.
import { Icon, agents } from "../../kit";
import type {
  McpAccessPreview,
  McpAccessPreviewRequest,
  McpRule,
  McpServer,
  McpServerTool,
} from "@locksmith/control-plane-client";
import { call, setsRules, subjectId } from "./api";
import { GateBadge, Locked, useLocked } from "../../plans";
import { useEffect, useState } from "react";
import {
  EFFECTS,
  KIND_CHOICES,
  PLAN_FEATURE,
  SUBJECTS,
  blankRule,
  grantMaxLabel,
  localDay,
  newRuleBody,
  previewSummary,
  problemOf,
  ruleProblems,
  type Effect,
  type RuleForm,
  type RuleRisk,
  type SubjectKind,
  type ToolsKind,
} from "../mcp-servers-data";
import { paid } from "../../paid";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { DocsLink } from "../../docs";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { Dropdown, Option } from "../../../Dropdown";
import { SubjectDropdown } from "../McpToolChanges";
import { Input } from "@locksmith-hq/ui/input";
import { Button } from "@locksmith-hq/ui/button";
import { FormSteps } from "../../FormSteps";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { DecisionBadge, RiskBadge } from "./status";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { TextField } from "../../TextField";
import { Spinner } from "@locksmith-hq/ui/spinner";

/** Whether the named agent works for a person (so an exception on it only narrows what the person gets). */
const agentIsPersons = (name: string) => {
  const a = agents.find((x) => x.name === name);
  return !!a?.profile && (a.profile.type !== "agent_identity" || !!a.profile.person);
};

/** The add-rule panel. Non-admins see the rules they may add: for a project, or narrowing an agent. */
export function RuleModal({
  server,
  tools,
  onDone,
  onClose,
}: {
  server: McpServer;
  tools: McpServerTool[];
  onDone: (r: McpRule) => void;
  onClose: () => void;
}) {
  const admin = setsRules();
  const groupsLocked = useLocked("groups");
  const approvalLocked = useLocked("mcpRequests");
  const [f, setF] = useState<RuleForm>(() => ({ ...blankRule(), ...(admin ? {} : { effect: "deny" as Effect }) }));
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const [planLocked, setPlanLocked] = useState(false);
  const set = (p: Partial<RuleForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? ruleProblems(f) : {};
  const kinds = admin ? SUBJECTS : SUBJECTS.filter((s) => s.id === "agent" || s.id === "project");
  // A member narrows their own agent (deny or approve); a project admin's project rules stop at the server's ceiling.
  const effects = !admin && f.subjectKind === "agent" ? EFFECTS.filter((e) => e.id !== "allow") : EFFECTS;
  const groupBlocked = f.subjectKind === "group" && (groupsLocked || planLocked);
  // A build with group rules (see ../paid.ts) brings its own form for a group subject; without it the group is locked.
  const GroupRule = paid.pages["mcp/group-rule"];
  const groupForm = f.subjectKind === "group" && !groupBlocked && !!GroupRule;
  const tomorrow = localDay(new Date(Date.now() + 86400_000));
  const previewable = Object.keys(ruleProblems(f)).length === 0;
  const { preview, failed: previewFailed } = usePreview(
    server.id,
    admin && previewable && !groupForm ? { add_rule: newRuleBody(f, subjectId) } : null,
  );

  const pickKind = (subjectKind: SubjectKind) => {
    setPlanLocked(false);
    set({
      subjectKind,
      subjectId: "",
      ...(!admin && subjectKind === "agent" && f.effect === "allow" ? { effect: "deny" as Effect } : {}),
    });
  };
  const passes =
    (...names: (keyof ReturnType<typeof ruleProblems>)[]) =>
    () => {
      const now = ruleProblems(f);
      const ok = !names.some((k) => now[k]);
      setTried(!ok);
      return ok;
    };
  const submit = () => {
    setBusy(true);
    setFailed("");
    call((r) => r.createMcpRule(server.id, newRuleBody(f, subjectId))).then(
      (rule) => {
        setBusy(false);
        onDone(rule);
      },
      (err: Error) => {
        setBusy(false);
        // A group rule locks its own field; any other plan refusal (Needs approval) says why in the form.
        if (problemOf(err) === PLAN_FEATURE && f.subjectKind === "group") setPlanLocked(true);
        else setFailed(err.message);
      },
    );
  };

  const header = (
    <>
      <ModalTitle>Add an exception</ModalTitle>
      <ModalDescription>
        Give some agents something other than the default access to {server.display_name}'s tools. The most specific
        exception decides, and it keeps its answer when the defaults change.
      </ModalDescription>
      <DocsLink topic="mcp" />
    </>
  );
  const subject = (
    <Field data-invalid={!!errs.subject || undefined}>
      <FieldLabel required htmlFor="rule-subject-kind">
        For
      </FieldLabel>
      <Dropdown aria-required id="rule-subject-kind" value={f.subjectKind} onChange={(v) => pickKind(v as SubjectKind)}>
        {kinds.map((k) => (
          <Option key={k.id} value={k.id}>
            {k.label}
            {k.id === "group" && <GateBadge feature="groups" />}
          </Option>
        ))}
      </Dropdown>
      {f.subjectKind !== "group" && (
        <SubjectDropdown kind={f.subjectKind} value={f.subjectId} onChange={(subjectId) => set({ subjectId })} />
      )}
      {f.subjectKind === "group" && !groupBlocked && !groupForm && (
        <Input
          aria-label="Group id"
          className="mono"
          value={f.subjectId}
          placeholder="Group id"
          onChange={(e) => set({ subjectId: e.target.value })}
        />
      )}
      {errs.subject ? (
        <FieldError>{errs.subject}</FieldError>
      ) : (
        f.subjectKind === "project" &&
        !admin && (
          <FieldDescription>
            For your project's agents, at most: {grantMaxLabel(server.project_grant_max).toLowerCase()}.
          </FieldDescription>
        )
      )}
    </Field>
  );

  return (
    <Modal wide onClose={onClose} label="Add an exception">
      {groupForm && GroupRule ? (
        // The group form submits itself, and a form may not hold another.
        <div className="contents" role="group" aria-label="Add an exception">
          <ModalHeader>{header}</ModalHeader>
          <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6 pb-2">
            {subject}
            <GroupRule serverId={server.id} onAdded={onDone} />
          </ModalBody>
          <ModalFooter>
            <ModalClose asChild>
              <Button variant="outline" type="button">
                Cancel
              </Button>
            </ModalClose>
          </ModalFooter>
        </div>
      ) : (
        <FormSteps
          label="Add an exception"
          header={header}
          submit="Add exception"
          busy={busy}
          disabled={groupBlocked}
          error={failed}
          onSubmit={submit}
          steps={
            groupBlocked
              ? [
                  {
                    name: "Scope",
                    body: (
                      <>
                        {subject}
                        <Locked feature="groups" size="compact" />
                      </>
                    ),
                  },
                ]
              : [
                  {
                    name: "Scope",
                    check: passes("subject", "tools"),
                    body: (
                      <>
                        {subject}
                        <FieldSet>
                          <FieldLegend variant="label">Tools</FieldLegend>
                          <ToggleGroup
                            type="single"
                            variant="outline"
                            size="sm"
                            value={f.tools}
                            onValueChange={(v) => v && set({ tools: v as ToolsKind })}
                            aria-label="Which tools"
                          >
                            <ToggleGroupItem value="risk">By kind</ToggleGroupItem>
                            <ToggleGroupItem value="named">Specific tools</ToggleGroupItem>
                            <ToggleGroupItem value="all">All tools</ToggleGroupItem>
                          </ToggleGroup>
                          {f.tools === "risk" && (
                            <Field>
                              <Dropdown
                                aria-label="Kind of tools"
                                value={f.riskMax}
                                onChange={(v) => set({ riskMax: v as RuleRisk })}
                              >
                                {KIND_CHOICES.map((r) => (
                                  <Option key={r.id} value={r.id}>
                                    {r.label}
                                  </Option>
                                ))}
                              </Dropdown>
                              <FieldDescription>
                                A tool's kind starts from the server's own read-only and destructive hints, and a
                                reviewer confirms it. Tools nobody reviewed are never covered.
                              </FieldDescription>
                            </Field>
                          )}
                          {f.tools === "named" &&
                            (tools.length === 0 ? (
                              <FieldDescription>
                                No tools seen yet: they appear once an agent lists them.
                              </FieldDescription>
                            ) : (
                              <Field data-invalid={!!errs.tools || undefined}>
                                <ul
                                  className="grid max-h-60 gap-2 overflow-auto rounded-md border p-3"
                                  aria-label="Tools"
                                >
                                  {[...tools]
                                    .sort((a, b) => a.name.localeCompare(b.name))
                                    .map((t) => {
                                      const on = f.toolNames.includes(t.name);
                                      return (
                                        <li key={t.name} className="flex items-center gap-2">
                                          <Checkbox
                                            id={`rule-tool-${t.name}`}
                                            checked={on}
                                            onCheckedChange={(c) =>
                                              set({
                                                toolNames: c
                                                  ? [...f.toolNames, t.name]
                                                  : f.toolNames.filter((n) => n !== t.name),
                                              })
                                            }
                                          />
                                          <label htmlFor={`rule-tool-${t.name}`} className="mono text-sm">
                                            {t.name}
                                          </label>
                                          <span className="ml-auto">
                                            <RiskBadge risk={t.risk} />
                                          </span>
                                        </li>
                                      );
                                    })}
                                </ul>
                                {errs.tools && <FieldError>{errs.tools}</FieldError>}
                              </Field>
                            ))}
                          {f.tools === "all" && (
                            <FieldDescription>
                              Every tool, reviewed or not, and any the server adds later.
                            </FieldDescription>
                          )}
                        </FieldSet>
                      </>
                    ),
                  },
                  {
                    name: "Effect",
                    check: passes("expires"),
                    body: (
                      <>
                        <FieldSet>
                          <FieldLegend variant="label">Effect</FieldLegend>
                          <ToggleGroup
                            type="single"
                            variant="outline"
                            size="sm"
                            value={f.effect}
                            onValueChange={(v) => v && set({ effect: v as Effect })}
                            aria-label="Effect"
                          >
                            {effects.map((e) => (
                              <ToggleGroupItem key={e.id} value={e.id} disabled={e.id === "approve" && approvalLocked}>
                                {e.label}
                                {e.id === "approve" && <GateBadge feature="mcpRequests" />}
                              </ToggleGroupItem>
                            ))}
                          </ToggleGroup>
                          <FieldDescription>{EFFECTS.find((e) => e.id === f.effect)?.about}</FieldDescription>
                          {admin && f.effect === "deny" && (
                            <Field orientation="horizontal">
                              <Checkbox
                                id="rule-guardrail"
                                checked={f.guardrail}
                                onCheckedChange={(c) => set({ guardrail: c === true })}
                              />
                              <FieldLabel htmlFor="rule-guardrail" className="font-normal">
                                Always deny, even where a more specific exception allows
                              </FieldLabel>
                            </Field>
                          )}
                          {admin && f.effect === "deny" && !f.guardrail && (
                            <FieldDescription>
                              A more specific exception, for a user or an agent, can still allow some of these tools.
                            </FieldDescription>
                          )}
                        </FieldSet>
                        <DatePicker
                          label="Expires"
                          value={f.expires}
                          min={tomorrow}
                          presets={[7, 30, 90]}
                          error={errs.expires}
                          help="Leave empty to keep it until someone deletes it."
                          onChange={(expires) => set({ expires })}
                        />
                        <TextField
                          id="rule-reason"
                          label="Reason"
                          mono={false}
                          value={f.reason}
                          placeholder="Why this rule exists"
                          onChange={(reason) => set({ reason })}
                        />
                      </>
                    ),
                  },
                  ...(admin
                    ? [
                        {
                          name: "Review",
                          body: (
                            <PreviewPanel
                              preview={preview}
                              failed={previewFailed}
                              empty={
                                f.subjectKind === "agent" && f.effect === "allow" && agentIsPersons(f.subjectId)
                                  ? "This changes nothing: an exception for one user's agent can only narrow what its user gets. Make it for the user instead."
                                  : "This changes nothing today: agents already get the same."
                              }
                            />
                          ),
                        },
                      ]
                    : []),
                ]
          }
        />
      )}
    </Modal>
  );
}

/** What a change would do, worked out by the control plane a moment after the form settles. Null for no change. */
export function usePreview(serverId: string, change: McpAccessPreviewRequest | null) {
  const [preview, setPreview] = useState<McpAccessPreview | null>(null);
  const [failed, setFailed] = useState("");
  const key = change ? JSON.stringify(change) : "";
  useEffect(() => {
    setPreview(null);
    setFailed("");
    if (!key) return;
    let live = true;
    const t = setTimeout(() => {
      call((r) => r.previewMcpAccess(serverId, JSON.parse(key) as McpAccessPreviewRequest)).then(
        (p) => live && setPreview(p),
        (e: Error) => live && setFailed(e.message),
      );
    }, 250);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [serverId, key]);
  return { preview, failed };
}

/** The preview, in a sentence and the first few answers that move. */
export function PreviewPanel({
  preview,
  failed,
  empty,
}: {
  preview: McpAccessPreview | null;
  failed: string;
  /** What to say when nothing moves, if a plain "no change" would mislead. */
  empty?: string;
}) {
  const shown = preview?.changes.slice(0, 6) ?? [];
  return (
    <section
      aria-label="What changes"
      aria-live="polite"
      className="grid gap-2 rounded-lg border bg-muted/40 p-3 text-sm"
    >
      <div className="font-medium">What changes</div>
      {failed ? (
        <p className="m-0 text-muted-foreground">{failed}</p>
      ) : !preview ? (
        <p className="m-0 flex items-center gap-2 text-muted-foreground">
          <Spinner /> Checking every agent…
        </p>
      ) : (
        <>
          <p className="m-0">{preview.changes.length === 0 && empty ? empty : previewSummary(preview)}</p>
          {shown.length > 0 && (
            <ul className="m-0 grid max-h-32 list-none gap-1 overflow-y-auto p-0">
              {shown.map((c) => (
                <li key={`${c.agent_id}:${c.tool}`} className="flex flex-wrap items-center gap-2">
                  <span>{c.agent_name}</span>
                  <span className="mono text-xs text-muted-foreground">{c.tool}</span>
                  <span className="ml-auto flex items-center gap-1.5">
                    <DecisionBadge decision={c.before} />
                    <Icon name="arrow" />
                    <DecisionBadge decision={c.after} />
                  </span>
                </li>
              ))}
            </ul>
          )}
          {preview.changes.length > shown.length && (
            <p className="m-0 text-muted-foreground">And {preview.changes.length - shown.length} more.</p>
          )}
        </>
      )}
    </section>
  );
}
