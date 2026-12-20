// How long an agent stays signed in from an MCP client (owner decision 2026-12-15): owners and admins pick one of the
// standard periods, counted from the sign-in, and the user who signed it in is told a week before it ends. Agents enrolled
// with a registration secret (`smith login --agent`, agent identities) end by the agent identity credential length instead.
import { Card } from "@locksmith-hq/ui/card";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { AgentSignIn } from "@locksmith/control-plane-client";
import { useEffect, useState, type FormEvent } from "react";
import { DocsLink } from "./docs";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { send } from "./live";

/** What a workspace that has not chosen gets, and what sample data shows. */
const SAMPLE: AgentSignIn = {
  days: 90,
  presets: [30, 60, 90, 180, 365],
  default_days: 90,
  remind_days: 7,
  idle_days: 30,
  idle_presets: [14, 30, 60, 90],
  agent_identity_credential_days: 365,
  agent_identity_credential_presets: [90, 180, 365, 730],
};

/** Descriptions in the modal wrap plainly to the full width, so both paragraphs line up. */
const EVEN = "group-has-data-horizontal/field:text-wrap";

/** A length as users read it. */
const lengthLabel = (days: number) => `${days} days`;

export function AgentSignInCard({
  canManage,
  say,
  bare = false,
}: {
  canManage: boolean;
  say: (note: string) => void;
  /** Its row alone, inside a card the page already has (Agent Gateway > Policies, with the token length). */
  bare?: boolean;
}) {
  const [now, setNow] = useState<AgentSignIn>(SAMPLE);
  const [editing, setEditing] = useState(false);
  useEffect(() => {
    let live = true;
    send((r) => r.agentSignIn()).then(
      (a) => live && a && setNow(a),
      () => {},
    );
    return () => {
      live = false;
    };
  }, []);
  const body = (
    <>
      <SettingRow
        title="Agent sign-in length"
        badge={<DocsLink topic="connect" />}
        about={`When a user signs an agent in from an MCP client, it stays signed in for this long, counted from the sign-in. That user gets an email ${now.remind_days} days before it ends, and signs in again from the client. Agents set up with smith login --agent do not end.`}
      >
        <span className="flex items-center gap-3">
          <span className="text-sm font-medium" data-testid="agent-sign-in-days">
            {lengthLabel(now.days)}
          </span>
          {canManage && (
            <Button variant="outline" size="sm" type="button" onClick={() => setEditing(true)}>
              Change
            </Button>
          )}
        </span>
      </SettingRow>
      {!canManage && <p className="text-muted-foreground">Only owners and admins change the agent sign-in length.</p>}
      {editing && (
        <ChangeLength
          now={now}
          onClose={() => setEditing(false)}
          onSaved={(a) => {
            setNow(a);
            setEditing(false);
            say(`Agent sign-ins now last ${lengthLabel(a.days)}`);
          }}
        />
      )}
    </>
  );
  return bare ? (
    body
  ) : (
    <Card variant="panel" className="panel block" role="region" aria-label="Agent sign-in">
      {body}
    </Card>
  );
}

function ChangeLength({
  now,
  onClose,
  onSaved,
}: {
  now: AgentSignIn;
  onClose: () => void;
  onSaved: (a: AgentSignIn) => void;
}) {
  const [days, setDays] = useState(now.days);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    // The modal sits in a portal under the Settings form: its submit must not reach that form's save.
    e.stopPropagation();
    setBusy(true);
    setProblem("");
    send((r) => r.setAgentSignIn(days))
      .then(
        (a) => onSaved(a ?? { ...now, days }),
        (err: Error) => setProblem(err.message),
      )
      .finally(() => setBusy(false));
  };
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label="Change agent sign-in length" noValidate>
        <ModalHeader>
          <ModalTitle>Agent sign-in length</ModalTitle>
          <ModalDescription>How long an agent signed in from an MCP client stays signed in.</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
          <Field data-invalid={problem ? true : undefined}>
            <FieldLabel id="agent-sign-in-lasts">Lasts for</FieldLabel>
            <ToggleGroup
              type="single"
              value={String(days)}
              onValueChange={(v) => v && setDays(Number(v))}
              aria-labelledby="agent-sign-in-lasts"
              // Every length on one row, in equal columns: a wrapped last length reads as a separate choice.
              className="grid w-full"
              style={{ gridTemplateColumns: `repeat(${now.presets.length}, minmax(0, 1fr))` }}
            >
              {now.presets.map((d) => (
                <ToggleGroupItem key={d} value={String(d)} className="min-w-0 px-1">
                  {lengthLabel(d)}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            {/* Plain wrapping, not balanced lines: balanced paragraphs come out at different widths. */}
            <FieldDescription className={EVEN}>
              {lengthLabel(now.default_days)} is the default. Counted from each sign-in. A change applies to the next
              sign-in: agents signed in already keep their end.
            </FieldDescription>
            <FieldDescription className={EVEN}>
              An MCP server's own sign-in with its vendor ends on the vendor's schedule, separately from this. When a
              server keeps refusing its credential, owners and admins are told and renew it in the server's settings.
            </FieldDescription>
            {problem && (
              <p role="alert" className="text-destructive text-sm">
                {problem}
              </p>
            )}
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || days === now.days}>
            Save
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
