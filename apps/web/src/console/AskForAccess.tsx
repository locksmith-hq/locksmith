// The form that asks for access: secrets of one environment, or all of it, for a while and with a reason. Two steps, What
// and Why, on the Approvals page (AccessRequests.tsx). It offers only what the viewer already sees; what they do not see is not
// there for the API either.
import type { AccessRequest } from "@locksmith/control-plane-client";
import { Badge } from "@locksmith-hq/ui/badge";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { Search } from "lucide-react";
import { useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import { isProd, type Project, type Secret } from "./data";
import { FormSteps } from "./FormSteps";
import { plural } from "./kit";
import { environmentIdOf, projectIdOf, send } from "./live";
import { Modal, ModalDescription, ModalTitle } from "./Modal";

/** The most secrets one request names; more is the whole environment. */
const MAX_SECRETS = 10;

/** The lengths a form offers, in minutes. */
const LENGTHS = [60, 240, 480, 1440, 4320, 10_080, 43_200];
/** Production is given for a day at most. */
const DAY = 1440;

/** "1 hour", "3 days", "90 minutes". */
export function lasting(minutes: number): string {
  if (minutes % DAY === 0) return plural(minutes / DAY, "day");
  if (minutes % 60 === 0) return plural(minutes / 60, "hour");
  return plural(minutes, "minute");
}

/** The lengths to choose from: those up to `longest`, and `asked` itself. */
export const lengthsUpTo = (longest: number, asked?: number): number[] =>
  [...new Set([...LENGTHS, ...(asked ? [asked] : [])])].filter((m) => m <= longest).sort((a, b) => a - b);

export function LengthPicker({
  id,
  longest,
  asked,
  value,
  onChange,
}: {
  id: string;
  longest: number;
  asked?: number;
  value: number;
  onChange: (minutes: number) => void;
}) {
  return (
    <Dropdown id={id} aria-required value={String(value)} onChange={(v) => onChange(Number(v))}>
      {lengthsUpTo(longest, asked).map((m) => (
        <Option key={m} value={String(m)}>
          {lasting(m)}
        </Option>
      ))}
    </Dropdown>
  );
}

/** The longest an environment is given for: a day in production, 30 days elsewhere. */
export const longestIn = (production: boolean) => (production ? DAY : 43_200);

export function Reason({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="grid gap-1.5">
      <Label htmlFor="access-reason" required>
        Why
      </Label>
      <Textarea
        id="access-reason"
        required
        rows={3}
        maxLength={500}
        value={value}
        placeholder="What you need it for"
        onChange={(e) => {
          // Spaces alone are no reason.
          e.target.setCustomValidity(e.target.value.trim() ? "" : "Say why you need it.");
          onChange(e.target.value);
        }}
      />
    </div>
  );
}

/** One choice of two, as a card. */
function Choice({ id, value, title, about }: { id: string; value: string; title: string; about?: string }) {
  return (
    <FieldLabel htmlFor={id}>
      <Field orientation="horizontal">
        <FieldContent>
          <FieldTitle>{title}</FieldTitle>
          {about && <FieldDescription>{about}</FieldDescription>}
        </FieldContent>
        <RadioGroupItem value={value} id={id} />
      </Field>
    </FieldLabel>
  );
}

export function AskForAccess({
  projects,
  secrets,
  secret,
  onClose,
  onAsked,
}: {
  projects: Project[];
  secrets: Secret[];
  /** The id of the secret to start with (from its row). */
  secret?: string;
  onClose: () => void;
  /** The new request; nothing on sample data. */
  onAsked: (r: AccessRequest | undefined) => void;
}) {
  const start = secrets.find((s) => s.id === secret);
  const [project, setProject] = useState(start?.project ?? projects[0]?.id ?? "");
  const envs = projects.find((p) => p.id === project)?.envs ?? [];
  const [env, setEnv] = useState(start?.env ?? envs[0] ?? "");
  const [all, setAll] = useState(false);
  const [picked, setPicked] = useState<string[]>(start ? [start.id] : []);
  const [q, setQ] = useState("");
  const [change, setChange] = useState(false);
  const [minutes, setMinutes] = useState(DAY);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const here = secrets.filter((s) => s.project === project && s.env === env);
  const listed = here.filter((s) => s.name.toLowerCase().includes(q.trim().toLowerCase()));
  const longest = longestIn(isProd(project, env));
  const go = (p: string, e: string) => {
    setProject(p);
    setEnv(e);
    setPicked([]);
    setQ("");
    setMinutes((m) => Math.min(m, longestIn(isProd(p, e))));
  };
  const submit = () => {
    setBusy(true);
    setError(null);
    send((c) =>
      c.askForAccess({
        project_id: projectIdOf(project) ?? project,
        environment_id: environmentIdOf(project, env) ?? env,
        ...(all ? {} : { secret_ids: picked }),
        ...(change ? { can_change: true } : {}),
        minutes,
        reason: reason.trim(),
      }),
    ).then(onAsked, (e: Error) => {
      setError(e.message);
      setBusy(false);
    });
  };
  const missing = !all && picked.length === 0;
  return (
    <Modal wide onClose={onClose} unsaved={picked.length > 0 || reason.trim() !== ""} label="Ask for access">
      <FormSteps
        label="Ask for access"
        header={
          <>
            <ModalTitle>Ask for access</ModalTitle>
            <ModalDescription>
              An admin of the project or the workspace answers. The access ends by itself.
            </ModalDescription>
          </>
        }
        className="grid content-start gap-4"
        submit="Ask"
        busy={busy}
        busyLabel="Asking…"
        error={error}
        onSubmit={submit}
        steps={[
          {
            name: "What",
            check: () => env !== "" && !missing,
            body: (tried) => (
              <>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="grid gap-1.5">
                    <Label htmlFor="ask-project" required>
                      Project
                    </Label>
                    <Dropdown
                      id="ask-project"
                      aria-required
                      value={project}
                      onChange={(p) => go(p, projects.find((x) => x.id === p)?.envs[0] ?? "")}
                    >
                      {projects.map((p) => (
                        <Option key={p.id} value={p.id}>
                          {p.id}
                        </Option>
                      ))}
                    </Dropdown>
                  </div>
                  <div className="grid gap-1.5">
                    <Label htmlFor="ask-env" required>
                      Environment
                    </Label>
                    <Dropdown id="ask-env" aria-required value={env} onChange={(e) => go(project, e)}>
                      {envs.map((e) => (
                        <Option key={e} value={e}>
                          {e}
                        </Option>
                      ))}
                    </Dropdown>
                  </div>
                </div>
                <RadioGroup
                  aria-label="Which secrets"
                  className="grid gap-2 sm:grid-cols-2"
                  value={all ? "all" : "some"}
                  onValueChange={(v) => setAll(v === "all")}
                >
                  <Choice id="ask-some" value="some" title="Chosen secrets" about={`Up to ${MAX_SECRETS}`} />
                  <Choice id="ask-all" value="all" title="The whole environment" about="New secrets too" />
                </RadioGroup>
                {!all && (
                  <FieldSet className="min-w-0 gap-2" aria-invalid={(tried && missing) || undefined} tabIndex={-1}>
                    <FieldLegend variant="label">
                      Secrets
                      <RequiredMark />
                    </FieldLegend>
                    <InputGroup>
                      <InputGroupAddon>
                        <Search />
                      </InputGroupAddon>
                      <InputGroupInput
                        aria-label="Search secrets"
                        placeholder="Search secrets"
                        value={q}
                        onChange={(e) => setQ(e.target.value)}
                      />
                    </InputGroup>
                    <div className="grid max-h-40 content-start gap-1 overflow-y-auto rounded-md border border-border p-2">
                      {listed.length === 0 && (
                        <p className="m-0 px-1 text-[13px] text-muted-foreground">
                          {here.length ? "No secret matches." : "This environment has no secret you can see."}
                        </p>
                      )}
                      {listed.map((s) => (
                        <label key={s.id} className="flex items-center gap-2 px-1 py-1 text-sm">
                          <Checkbox
                            checked={picked.includes(s.id)}
                            disabled={!picked.includes(s.id) && picked.length >= MAX_SECRETS}
                            onCheckedChange={(on) =>
                              setPicked((xs) => (on === true ? [...xs, s.id] : xs.filter((x) => x !== s.id)))
                            }
                          />
                          <span className="truncate font-mono text-[13px]">{s.name}</span>
                          {s.restricted && <Badge variant="outline">Restricted</Badge>}
                        </label>
                      ))}
                    </div>
                    <p
                      className={`m-0 text-[13px] ${tried && missing ? "text-(--destructive-text)" : "text-muted-foreground"}`}
                      role={tried && missing ? "alert" : undefined}
                    >
                      {missing ? "Choose at least one secret." : `${plural(picked.length, "secret")} chosen.`}
                    </p>
                  </FieldSet>
                )}
              </>
            ),
          },
          {
            name: "Why",
            body: (
              <>
                <RadioGroup
                  aria-label="What you can do"
                  className="grid gap-2 sm:grid-cols-2"
                  value={change ? "change" : "use"}
                  onValueChange={(v) => setChange(v === "change")}
                >
                  <Choice id="ask-use" value="use" title="Use" about="You and your agents" />
                  <Choice id="ask-change" value="change" title="Use and change" about="You can save new versions too" />
                </RadioGroup>
                <div className="grid gap-1.5">
                  <Label htmlFor="ask-length" required>
                    For how long
                  </Label>
                  <LengthPicker id="ask-length" longest={longest} value={minutes} onChange={setMinutes} />
                  {longest === DAY && (
                    <p className="m-0 text-[13px] text-muted-foreground">Production is given for a day at most.</p>
                  )}
                </div>
                <Reason value={reason} onChange={setReason} />
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}
