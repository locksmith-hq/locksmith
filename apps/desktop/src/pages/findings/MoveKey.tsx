import { Fragment, useId, useState, type FormEvent } from "react";
import { Check, TriangleAlert } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldGroup, FieldLabel } from "@locksmith-hq/ui/field";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { Loader } from "@locksmith-hq/ui/loader";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { messageOf } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { readEnvironments, readProjects, readSecrets, type Environment, type Project } from "../secrets/reads";
import { kindOf, linesText, lookOf } from "./kind";
import { moveKey, refresh, scan, type Change, type Finding, type Outcome, type Report } from "./store";

/** The project named like the repository, or the only one; else the user chooses. */
function likelyProject(projects: Project[], repository: string | null) {
  const named = projects.find((p) => p.name === repository?.toLowerCase().replaceAll("_", "-"));
  return named ?? (projects.length === 1 ? projects[0] : undefined);
}

/** The environment a file like `.env.staging` names, else the first that is not production. */
function likelyEnvironment(environments: Environment[], file: string) {
  const named = environments.find((e) => file.split(/[/.]/).includes(e.name));
  return named ?? environments.find((e) => !e.production) ?? environments[0];
}

const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);

function Pick(p: { label: string; value: string; onPick: (id: string) => void; from: { id: string; name: string }[] }) {
  const id = useId();
  return (
    <Field>
      <FieldLabel htmlFor={id} required>
        {p.label}
      </FieldLabel>
      <Select value={p.value} onValueChange={p.onPick}>
        <SelectTrigger id={id} aria-required className="w-full">
          <SelectValue placeholder="Choose one" />
        </SelectTrigger>
        <SelectContent>
          {p.from.map((x) => (
            <SelectItem key={x.id} value={x.id}>
              {x.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  );
}

function FileChange({ change }: { change: Change }) {
  return (
    <div>
      <p className="mb-1.5 font-medium">Change to the file</p>
      <pre className="rounded-md bg-muted px-3 py-2 font-mono text-xs break-all whitespace-pre-wrap">
        {change.edits.map(({ before, after }, i) => (
          <Fragment key={i}>
            <del className="block no-underline">- {before}</del>
            {after !== null && <ins className="block no-underline">+ {after}</ins>}
          </Fragment>
        ))}
      </pre>
    </div>
  );
}

interface Done {
  outcome: Outcome;
  report: Report;
  name: string;
  /** "acme-api / development" */
  place: string;
}

const TITLE: Record<Outcome, string> = {
  moved: "Key moved",
  waits_for_approval: "Waiting for approval",
  still_in_file: "Remove the key from the file",
};

function Result({ done, file, onClose }: { done: Done; file: string; onClose: () => void }) {
  const { outcome, name, place } = done;
  const good = outcome === "moved";
  return (
    <>
      <DialogHeader icon={good ? <Check /> : <TriangleAlert />} iconTone={good ? "success" : "default"}>
        <DialogTitle>{TITLE[outcome]}</DialogTitle>
        <DialogDescription>
          {outcome === "moved" && `${name} is in ${place} and no longer in ${file}.`}
          {outcome === "waits_for_approval" &&
            `Another user has to approve ${name} in ${place} first. ${file} is unchanged: remove the key from it once ${name} is approved.`}
          {outcome === "still_in_file" &&
            `${name} is in ${place}, but ${file} could not be changed. Remove the key from it yourself.`}
        </DialogDescription>
      </DialogHeader>
      <p>
        Now replace the key at its provider: anything that could read the file may have copied it. Save the new one as a
        new version of {name} in the console.
      </p>
      <DialogFooter className="justify-end">
        <Button type="button" onClick={onClose}>
          Done
        </Button>
      </DialogFooter>
    </>
  );
}

function Form(p: { finding: Finding; change: Change; onDone: (d: Done) => void; onBusy: (busy: boolean) => void }) {
  const { finding, change, onDone, onBusy } = p;
  const { icon: Icon, color } = lookOf(finding.rule);
  const projects = useRead(readProjects, []);
  const [pickedProject, setProject] = useState("");
  const project =
    projects.data?.find((x) => x.id === pickedProject) ?? likelyProject(projects.data ?? [], finding.repository);
  return (
    <>
      <DialogHeader icon={<Icon className={color} />}>
        <DialogTitle>Move key to workspace</DialogTitle>
        <DialogDescription>
          {kindOf(finding.rule)} in {finding.file}, {linesText(finding.lines)}
        </DialogDescription>
      </DialogHeader>
      {projects.data?.length === 0 ? (
        <EmptyState size="compact" title="No projects yet">
          Create one in the console, or ask to be added to one. The key stays in the file until then.
        </EmptyState>
      ) : projects.data ? (
        <Fields
          // Another project starts its environments over.
          key={project?.id}
          finding={finding}
          change={change}
          projects={projects.data}
          project={project}
          onProject={setProject}
          onDone={onDone}
          onBusy={onBusy}
        />
      ) : projects.error ? (
        <Failed error={projects.error} />
      ) : (
        <Loader />
      )}
    </>
  );
}

function Fields(p: {
  finding: Finding;
  change: Change;
  projects: Project[];
  project?: Project;
  onProject: (id: string) => void;
  onDone: (d: Done) => void;
  onBusy: (busy: boolean) => void;
}) {
  const { finding, change, project } = p;
  const inProject = useRead(
    async () => (project ? Promise.all([readEnvironments(project.id), readSecrets()]) : undefined),
    [],
  );
  const [environments, secrets] = inProject.data ?? [[], []];
  const [picked, setPicked] = useState("");
  const [typed, setTyped] = useState(change.name);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const environment = environments.find((e) => e.id === picked) ?? likelyEnvironment(environments, finding.file);
  const name = keyName(typed);
  const taken = secrets.filter((s) => s.environment_id === environment?.id).map((s) => s.name);
  const ready = project && environment && name && !/^\d/.test(name) && !taken.includes(name);
  const error = failed || inProject.error;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setFailed("");
    setBusy(true);
    p.onBusy(true);
    try {
      const done = await moveKey(finding.id, project.id, environment.id, name);
      p.onDone({ ...done, name, place: `${project.name} / ${environment.name}` });
    } catch (x) {
      setFailed(messageOf(x));
      // Behind the window, the list shows the file as it is now.
      void scan(false);
    }
    setBusy(false);
    p.onBusy(false);
  };
  return (
    <form onSubmit={(e) => void submit(e)} className="contents">
      {error && <Failed error={error} />}
      <FieldGroup>
        <div className="grid grid-cols-2 gap-3">
          <Pick label="Project" value={project?.id ?? ""} onPick={p.onProject} from={p.projects} />
          <Pick label="Environment" value={environment?.id ?? ""} onPick={setPicked} from={environments} />
        </div>
        <KeyNameField
          value={typed}
          onValueChange={setTyped}
          environment={environment?.name ?? "this environment"}
          taken={taken}
        />
        <FileChange change={change} />
      </FieldGroup>
      <p className="text-muted-foreground">
        Your agents use the key through Locksmith. Programs that read it from this file stop working, and Locksmith
        never shows a saved value again.
      </p>
      <DialogFooter className="justify-end">
        <Button type="submit" disabled={!ready || busy}>
          {busy && <Spinner />}
          Move key
        </Button>
      </DialogFooter>
    </form>
  );
}

/** Moves one found key to the workspace, then says what is left to do. */
export function MoveKey({ finding, change, onClose }: { finding: Finding; change: Change; onClose: () => void }) {
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<Done>();
  const close = () => {
    if (busy) return;
    if (done) void refresh();
    onClose();
  };
  return (
    <Dialog open onOpenChange={(open) => !open && close()}>
      <DialogContent>
        {done ? (
          <Result done={done} file={finding.file} onClose={close} />
        ) : (
          <Form finding={finding} change={change} onDone={setDone} onBusy={setBusy} />
        )}
      </DialogContent>
    </Dialog>
  );
}
