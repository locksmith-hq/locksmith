// Import many secrets at once into one environment, from a pasted or uploaded .env, JSON or YAML file.
//
// The text is read in this browser only. Each value is then sealed here to the environment's key and written exactly
// as "Add secret" writes one (a new secret) or as "New version" does (an existing secret, only when the person turns
// on replacing). Values are dropped from the page as soon as the import ends or the panel closes.
import { useRef, useState } from "react";
import { DocsLink } from "./docs";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { FileUpload } from "@locksmith-hq/ui/file-upload";
import { ProgressRow } from "@locksmith-hq/ui/progress";
import { Switch } from "@locksmith-hq/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { toast } from "sonner";
import { MAX_IMPORT_BYTES, type Entry, type Row, parseSecrets, planImport } from "./importSecretsParse";
import * as seed from "./data";
import { sentForApproval } from "./kit";
import { send, waitsForApproval } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";

/** One secret the import wrote. `id` is undefined on sample data. */
interface Imported {
  name: string;
  id?: string;
  version: number;
  isNew: boolean;
}

export interface ImportSecretsProps {
  open: boolean;
  onClose: () => void;
  project: string;
  env: string;
  /** The environment's secrets now, by name. */
  existing: ReadonlyMap<string, { id: string; version: number; cloudRole?: boolean }>;
  onImported: (done: Imported[]) => void;
}

const LABEL: Record<string, string> = {
  new: "New",
  replace: "New version",
  exists: "Already exists",
  role: "Cloud role, has no value",
  empty: "No value",
  duplicate: "Repeated below",
};

export function ImportSecrets({ open, onClose, project, env, existing, onImported }: ImportSecretsProps) {
  const text = useRef<HTMLTextAreaElement>(null);
  // The parsed values live here, not in React state, and are cleared on every exit.
  const entries = useRef<Entry[]>([]);
  const [rows, setRows] = useState<Row[] | null>(null);
  const [problems, setProblems] = useState<string[]>([]);
  const [notes, setNotes] = useState<string[]>([]);
  const [replace, setReplace] = useState(false);
  const [error, setError] = useState<string>();
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);

  const reset = () => {
    entries.current = [];
    if (text.current) text.current.value = "";
    setRows(null);
    setProblems([]);
    setNotes([]);
    setReplace(false);
    setError(undefined);
    setProgress(null);
  };
  const close = () => {
    if (progress) return;
    reset();
    onClose();
  };

  const review = (source: string, fileName?: string) => {
    if (new Blob([source]).size > MAX_IMPORT_BYTES) {
      setError("That is more than 1 MB. Split it into smaller files.");
      return;
    }
    const parsed = parseSecrets(source, fileName);
    if (text.current) text.current.value = "";
    if (!parsed.entries.length) {
      setError(parsed.problems[0] ?? "Nothing to import: paste KEY=value lines, JSON or YAML.");
      return;
    }
    entries.current = parsed.entries;
    setError(undefined);
    setProblems(parsed.problems);
    setNotes(parsed.notes);
    setRows(planImport(parsed.entries, new Set(existing.keys())));
  };

  const fromFile = (files: File[]) => {
    const f = files[0];
    if (!f) return;
    f.text().then(
      (t) => review(t, f.name),
      () => setError("That file could not be read."),
    );
  };

  const outcome = (r: Row) => {
    if (r.status !== "exists") return r.status;
    // It takes no value, so there is nothing to replace.
    if (existing.get(r.name)?.cloudRole) return "role";
    return replace ? "replace" : "exists";
  };
  const todo = (rows ?? []).filter((r) => outcome(r) === "new" || outcome(r) === "replace");

  const run = async () => {
    if (!todo.length) return;
    const total = todo.length;
    setProgress({ done: 0, total });
    const done: Imported[] = [];
    const failed: string[] = [];
    // Kept until it is approved.
    const waiting: string[] = [];
    let tried = 0;
    for (const r of todo) {
      const value = entries.current[r.entry]?.value ?? "";
      const old = existing.get(r.name);
      try {
        if (old) {
          const v = await send((x) => x.newVersion(project, env, old.id, old.version, value));
          done.push({ name: r.name, id: old.id, version: v ?? old.version + 1, isNew: false });
        } else {
          const id = await send((x) => x.addSecret(project, env, r.name, value));
          done.push({ name: r.name, id, version: 1, isNew: true });
        }
      } catch (e) {
        if (waitsForApproval(e)) {
          waiting.push(r.name);
          // A new one is in the list already, with no value yet.
          const made = old
            ? undefined
            : seed.secrets.find((s) => s.project === project && s.env === env && s.name === r.name);
          if (made) done.push({ name: r.name, id: made.id, version: 0, isNew: true });
        } else failed.push(r.name);
      }
      setProgress({ done: ++tried, total });
    }
    onImported(done);
    reset();
    onClose();
    const saved = total - failed.length - waiting.length;
    if (failed.length)
      toast.error(`Imported ${saved} of ${total} into ${env}`, {
        description: `Not saved: ${failed.join(", ")}. Import them again to retry.${waiting.length ? ` ${waiting.length} sent for approval.` : ""}`,
      });
    else if (waiting.length)
      sentForApproval(
        waiting.length === 1 ? `${waiting[0]} changes in ${env}` : `${waiting.length} secrets change in ${env}`,
        project,
      );
    else toast.success(`Imported ${saved} ${saved === 1 ? "secret" : "secrets"} into ${env}`);
  };

  const counts = (rows ?? []).reduce<Record<string, number>>((a, r) => {
    const o = outcome(r);
    a[o] = (a[o] ?? 0) + 1;
    return a;
  }, {});
  const skipped = (counts.exists ?? 0) + (counts.role ?? 0) + (counts.empty ?? 0) + (counts.duplicate ?? 0);

  if (!open) return null;
  return (
    <Modal wide onClose={close}>
      <ModalHeader>
        <ModalTitle>Import secrets</ModalTitle>
        <ModalDescription>
          Into {env}. Values are read and encrypted in this browser; Locksmith's servers only receive ciphertext.
        </ModalDescription>
        <DocsLink topic="secrets" />
      </ModalHeader>
      <ModalBody className="grid content-start gap-5 pb-2">
        {!rows ? (
          <>
            <Field>
              <FieldLabel htmlFor="import-text">Paste</FieldLabel>
              <Textarea
                id="import-text"
                ref={text}
                rows={10}
                spellCheck={false}
                autoComplete="off"
                className="font-mono text-xs"
                placeholder={"DATABASE_URL=postgres://…\nAPI_KEY=…"}
              />
              <FieldDescription>.env lines, a JSON object or YAML.</FieldDescription>
            </Field>
            <FileUpload
              label="Or choose a file"
              hint=".env, .json, .yaml"
              accept=".env,.json,.yaml,.yml,.txt,text/plain,application/json"
              maxSize={MAX_IMPORT_BYTES}
              onFiles={fromFile}
            />
            {error && (
              <Alert variant="destructive">
                <AlertTitle>Nothing imported yet</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
          </>
        ) : (
          <>
            <p className="m-0 text-sm">
              {todo.length} to import{skipped ? `, ${skipped} skipped` : ""}.
            </p>
            {(counts.exists ?? 0) + (counts.replace ?? 0) > 0 && (
              <label className="flex items-center gap-3 text-sm">
                <Switch data-plain="" checked={replace} onCheckedChange={setReplace} disabled={!!progress} />
                Replace secrets that already exist (adds a new version)
              </label>
            )}
            {notes.length > 0 && (
              <Alert>
                <AlertTitle>Check before you import</AlertTitle>
                <AlertDescription>
                  <ul className="m-0 grid gap-1 pl-4">
                    {notes.slice(0, 20).map((n) => (
                      <li key={n}>{n}</li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            )}
            {problems.length > 0 && (
              <Alert>
                <AlertTitle>Some lines were skipped</AlertTitle>
                <AlertDescription>
                  <ul className="m-0 grid gap-1 pl-4">
                    {problems.slice(0, 20).map((p) => (
                      <li key={p}>{p}</li>
                    ))}
                  </ul>
                </AlertDescription>
              </Alert>
            )}
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Result</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r) => {
                  const o = outcome(r);
                  return (
                    <TableRow key={r.entry}>
                      <TableCell>
                        <span className="font-mono text-xs">{r.name || "(no name)"}</span>
                        {r.renamedFrom && (
                          <span className="block text-xs text-muted-foreground">from {r.renamedFrom}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge variant={o === "new" || o === "replace" ? "default" : "outline"}>{LABEL[o]}</Badge>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            {progress && (
              <ProgressRow
                label="Encrypting and saving"
                value={(progress.done / progress.total) * 100}
                detail={`${progress.done} of ${progress.total}`}
              />
            )}
          </>
        )}
      </ModalBody>
      <ModalFooter>
        {!rows ? (
          <>
            <Button type="button" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="button" onClick={() => review(text.current?.value ?? "")}>
              Review
            </Button>
          </>
        ) : (
          <>
            <Button type="button" variant="outline" onClick={reset} disabled={!!progress}>
              Start over
            </Button>
            <Button type="button" onClick={() => void run()} disabled={!todo.length || !!progress}>
              Import {todo.length} {todo.length === 1 ? "secret" : "secrets"}
            </Button>
          </>
        )}
      </ModalFooter>
    </Modal>
  );
}
