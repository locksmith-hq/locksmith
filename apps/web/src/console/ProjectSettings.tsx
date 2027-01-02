// A project's own settings.
import * as seed from "./data";
import type { Db } from "./state";
import { useState } from "react";
import { projectSlug } from "./Projects";
import { write } from "./live";
import { part } from "./page-key";
import { Head, warn } from "./kit";
import { Card } from "@locksmith-hq/ui/card";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Input } from "@locksmith-hq/ui/input";
import { cn } from "cn";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ProjectEnvironments } from "./ProjectTab";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";

export function ProjectSettings({ p, db }: { p: seed.Project; db: Db }) {
  const [deleting, setDeleting] = useState(false);
  const [name, setName] = useState(p.id);
  const [description, setDescription] = useState(p.description);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const next = projectSlug(name);
  // A project made before names were kept lower case ("Shop Api") keeps its name until someone edits the field: the
  // page neither offers nor saves a rename nobody asked for (self-host trial 8).
  const edited = name !== p.id;
  const renamed = edited && !!next && next !== p.id;
  const taken = renamed && seed.projects.some((x) => x.id === next);
  const changed = renamed || description.trim() !== p.description;
  const save = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!next || taken || !changed) return;
    const was = p.id;
    const about = description.trim();
    setBusy(true);
    setProblem(undefined);
    write(
      (r) =>
        r.saveProject(was, {
          ...(renamed ? { name: next } : {}),
          ...(about !== p.description ? { description: about } : {}),
        }),
      () => {
        setBusy(false);
        p.description = about;
        setDescription(about);
        if (renamed) {
          seed.renameProject(was, next);
          db.setSecrets((ss) => ss.map((x) => (x.project === was ? { ...x, project: next } : x)));
          setName(next);
          db.say(`Renamed ${was} to ${next}`);
          location.replace(`#/projects/${part(next)}/settings`);
        } else db.say(`Saved ${was}`);
      },
      (m) => {
        setBusy(false);
        setProblem(m);
      },
    );
  };
  const remove = () =>
    write(
      (r) => r.deleteProject(p.id),
      () => {
        seed.projects.splice(seed.projects.indexOf(p), 1);
        db.setSecrets((ss) => ss.filter((s) => s.project !== p.id));
        db.say(`Deleted ${p.id}`);
        location.hash = "#/secrets";
      },
      warn,
    );
  return (
    // As wide as the workspace's Settings page: a name field the width of the screen reads as a paragraph.
    <section className="max-w-[860px]">
      <Head title="Settings" />
      <Card variant="panel" className="panel form mb-4">
        <form className="contents" onSubmit={save}>
          <h2>Name and description</h2>
          <div className="mt-3 flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                <span>
                  Name
                  <RequiredMark />
                </span>
                <Input
                  name="name"
                  required
                  autoComplete="off"
                  maxLength={200}
                  value={name}
                  disabled={busy}
                  // UX review L6: an editable field on the panel's grey reads as disabled; give it the page's white.
                  className="bg-background dark:bg-background"
                  aria-invalid={taken || !next || undefined}
                  aria-describedby="project-name-hint"
                  onChange={(e) => setName(e.target.value)}
                />
              </Label>
              <span
                id="project-name-hint"
                className={cn(
                  "text-[13px] font-normal",
                  taken || !next ? "text-(--destructive-text)" : "text-muted-foreground",
                )}
              >
                {!next
                  ? "Enter a name."
                  : taken
                    ? `There is already a project named ${next}.`
                    : edited && next !== name.trim()
                      ? `It will be called ${next}.`
                      : "Lower case letters, numbers and dashes."}
              </span>
            </div>
            <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
              Description
              <Textarea
                name="description"
                rows={2}
                maxLength={4096}
                value={description}
                disabled={busy}
                placeholder="What this project is"
                onChange={(e) => setDescription(e.target.value)}
              />
            </Label>
            {problem && (
              <Alert variant="destructive">
                <AlertDescription>{problem}</AlertDescription>
              </Alert>
            )}
            <div className="flex justify-end">
              <Button variant="outline" type="submit" disabled={busy || !changed || !next || taken}>
                {busy ? <Spinner /> : null}
                Save
              </Button>
            </div>
          </div>
        </form>
      </Card>
      <ProjectPicture p={p} db={db} />
      <ProjectEnvironments p={p} embedded />
      <Card variant="panel" className="panel block">
        <h2>Delete project</h2>
        <p className="text-muted-foreground">
          Deletes every secret and grant in {p.id}. Agents lose access at once. This cannot be undone.
        </p>
        <div style={{ marginTop: 12 }}>
          <Button variant="destructive" type="button" onClick={() => setDeleting(true)}>
            Delete project
          </Button>
        </div>
        {/* The name is typed in the dialog, so nothing on the page itself can delete. */}
        <ConfirmDialog
          open={deleting}
          onClose={() => setDeleting(false)}
          title={`Delete ${p.id}?`}
          confirmLabel="Delete project"
          confirmText={p.id}
          danger
          onConfirm={remove}
        >
          Every secret and grant in it goes, and agents lose access at once. This cannot be undone.
        </ConfirmDialog>
      </Card>
    </section>
  );
}

/** A project's picture on its Settings page (project admins). */
function ProjectPicture({ p, db }: { p: seed.Project; db: Db }) {
  const [src, setSrc] = useState(p.avatar);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const put = (next: string | null) => {
    setBusy(true);
    write(
      (r) => r.setProjectAvatar(p.id, next),
      () => {
        setBusy(false);
        setProblem(undefined);
        setSrc(next ?? undefined);
        p.avatar = next ?? undefined;
        db.say(next ? `Updated the picture of ${p.id}` : `Removed the picture of ${p.id}`);
      },
      (m) => {
        setBusy(false);
        setProblem(m);
      },
    );
  };
  return (
    <Card variant="panel" className="panel form mb-4">
      <h2>Picture</h2>
      <p className="text-muted-foreground">Shown in the project switcher and the projects list.</p>
      <div style={{ marginTop: 12 }}>
        <AvatarUpload
          name={p.id}
          src={src}
          shape="square"
          busy={busy}
          error={problem}
          onChange={(url) => put(url)}
          onRemove={() => put(null)}
        />
      </div>
    </Card>
  );
}
