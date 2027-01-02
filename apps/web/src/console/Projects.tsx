// The list of projects, and making one.
import { useContext, useEffect, useState } from "react";
import { paid, type AccessPick } from "./paid";
import { GateBadge, PlanContext, offersUpgrade, planOf as limitsOf, useLocked } from "./plans";
import * as seed from "./data";
import { send } from "./live";
import { Head, Icon, warn } from "./kit";
import { toast } from "sonner";
import { part } from "./page-key";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { DocsLink } from "./docs";
import { Stepper } from "@locksmith-hq/ui/stepper";
import { AvatarUpload, PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Label, RequiredMark } from "@locksmith-hq/ui/label";
import { Input } from "@locksmith-hq/ui/input";
import { cn } from "cn";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import type { Acl, Db } from "./state";
import { opensPaid } from "./permissions";
import { PaidAction } from "./PaidAction";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { orgNoun } from "./runtimeSettings";
import { plural } from "./time";

/** A project's name as the API keeps it: lower case, letters, digits and dashes. */
export const projectSlug = (name: string) =>
  name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");

/**
 * "New project": a dialog with the project's name, what it is, and its picture. It starts with the workspace's default
 * environments; on success it opens the new project.
 */
function NewProjectDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [avatar, setAvatar] = useState<string>();
  const [picks, setPicks] = useState<AccessPick[]>([]);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const groupsLocked = useLocked("groups");
  const access = groupsLocked ? undefined : paid.projectAccess;
  // With project roles in the build, Access is a second step; without them it is one line under the details.
  const [chosenStep, setStep] = useState(0);
  const last = access ? 1 : 0;
  // A plan change can take Access away while it is open: then the details are the only step.
  const step = Math.min(chosenStep, last);
  const id = projectSlug(name);
  const taken = !!id && seed.projects.some((p) => p.id === id);
  const reset = () => {
    setName("");
    setDescription("");
    setAvatar(undefined);
    setPicks([]);
    setProblem(undefined);
    setBusy(false);
    setStep(0);
  };
  const create = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!id || taken) return;
    if (step < last) {
      setProblem(undefined);
      setStep(step + 1);
      return;
    }
    setBusy(true);
    setProblem(undefined);
    try {
      const envs = await send((r) => r.createProject(id, description.trim()));
      const made = Object.assign(seed.newProject(id, envs ?? seed.defaults.envs), {
        description: description.trim(),
      });
      seed.projects.push(made);
      // The picture goes once the project exists; a refused picture leaves the project made, without one.
      if (avatar)
        await send((r) => r.setProjectAvatar(id, avatar)).then(
          () => (made.avatar = avatar),
          (err: unknown) => warn(`Created ${id}, but its picture was not saved: ${(err as Error).message}`),
        );
      // Then its access; a refusal leaves the project made, and its Members page can finish the job.
      if (access && picks.length)
        await access
          .apply(id, picks)
          .catch((err: unknown) =>
            warn(`Created ${id}, but not everyone was added to it: ${(err as Error).message}. See its Members page.`),
          );
      toast.success(`Created ${id}`, {
        description: "It starts with the workspace's default environments.",
      });
      onOpenChange(false);
      reset();
      location.hash = `#/secrets/${part(id)}`;
    } catch (err) {
      setBusy(false);
      setProblem((err as Error).message);
    }
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (busy) return;
        onOpenChange(o);
        if (!o) reset();
      }}
    >
      <DialogContent className="sm:max-w-lg">
        <form className="contents" onSubmit={(e) => void create(e)}>
          <DialogHeader>
            <DialogTitle>New project</DialogTitle>
            <DialogDescription>
              A project holds the secrets of one codebase. It starts with the workspace's default environments.
            </DialogDescription>
            <DocsLink topic="projects" />
            {access && (
              <Stepper steps={["Details", "Access"]} current={step} label="New project steps" className="mt-3" />
            )}
          </DialogHeader>
          <div className="flex flex-col gap-4 py-2">
            {step === 0 && (
              <>
                <AvatarUpload
                  name={id || "New project"}
                  src={avatar}
                  shape="square"
                  hint="Shown in the project switcher and list."
                  onChange={setAvatar}
                  onRemove={() => setAvatar(undefined)}
                />
                <div className="flex flex-col gap-1.5">
                  <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                    <span>
                      Name
                      <RequiredMark />
                    </span>
                    <Input
                      name="name"
                      required
                      autoFocus
                      autoComplete="off"
                      placeholder="my-project"
                      maxLength={200}
                      value={name}
                      aria-invalid={taken || undefined}
                      aria-describedby="new-project-name"
                      onChange={(e) => setName(e.target.value)}
                    />
                  </Label>
                  <span
                    id="new-project-name"
                    className={cn(
                      "text-[13px] font-normal",
                      taken ? "text-(--destructive-text)" : "text-muted-foreground",
                    )}
                  >
                    {taken
                      ? `There is already a project named ${id}.`
                      : id && id !== name.trim()
                        ? `It will be called ${id}.`
                        : "Lower case letters, numbers and dashes."}
                  </span>
                </div>
                <Label className="flex flex-col items-stretch gap-1.5 text-[13px] leading-5 font-semibold text-foreground">
                  Description
                  <Textarea
                    name="description"
                    rows={3}
                    maxLength={4096}
                    placeholder="What this project is, for example: Public REST API and background workers"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </Label>
                {!access && (
                  <div className="flex flex-col gap-1.5 text-[13px] leading-5">
                    <span className="flex items-center gap-2 font-semibold text-foreground">
                      Access <GateBadge feature="groups" />
                    </span>
                    <span className="text-muted-foreground">
                      Everyone in the workspace has access.
                      {groupsLocked && " Upgrade for groups and project roles to choose who has access and their role."}
                    </span>
                  </div>
                )}
              </>
            )}
            {access && step === 1 && (
              <div className="text-[13px] leading-5">
                <access.Picker value={picks} onChange={setPicks} disabled={busy} />
              </div>
            )}
            {problem && (
              <Alert variant="destructive">
                <AlertDescription>{problem}</AlertDescription>
              </Alert>
            )}
          </div>
          <DialogFooter>
            {step === 0 ? (
              <Button type="button" variant="outline" disabled={busy} onClick={() => onOpenChange(false)}>
                Cancel
              </Button>
            ) : (
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => {
                  setProblem(undefined);
                  setStep(step - 1);
                }}
              >
                Back
              </Button>
            )}
            <Button type="submit" disabled={busy || !id || taken}>
              {busy ? <Spinner /> : null}
              {step < last ? "Next" : "Create project"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** The projects list: in Secret Management, and as the organization's own Projects page (`all`). */
export function Projects({
  db,
  acl,
  all = false,
  startNaming = false,
}: {
  db: Db;
  acl: Acl;
  all?: boolean;
  /** Opened from "New project" in the project switcher (#/projects/new): the name field is already open. */
  startNaming?: boolean;
}) {
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const plan = useContext(PlanContext);
  const projectCap = limitsOf(plan).projects;
  const projectsFull = projectCap !== null && seed.projects.length >= projectCap;
  const [naming, setNaming] = useState(false);
  useEffect(() => {
    if (startNaming && acl.can("projects.all") && !projectsFull) setNaming(true);
  }, [startNaming]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <section>
      <Head title={all ? "Projects" : "Secret Management"}>
        {/* Point-in-time recovery: the paid build lists the deleted projects and restores one (settings/recovery). */}
        {all && (opensPaid("settings/recovery", acl.viewer) ?? acl.can("projects.all")) && seed.live.on && (
          <PaidAction feature="recovery" label="Deleted projects" />
        )}
        {acl.can("projects.all") && (
          <Button
            type="button"
            onClick={() => setNaming(true)}
            disabled={projectsFull || naming}
            title={projectsFull ? `The ${plan} plan has ${projectCap} projects` : undefined}
          >
            <Icon name="plus" />
            New project
          </Button>
        )}
      </Head>
      <NewProjectDialog open={naming} onOpenChange={setNaming} />
      {projectsFull && acl.can("projects.all") && (
        <Alert>
          <AlertDescription>
            This workspace has {seed.projects.length} of the {projectCap} projects in the {plan} plan.
            {offersUpgrade() && (
              <>
                {" "}
                To add another,{" "}
                <a className="ls-link" href="#/upgrade">
                  see the plans
                </a>
                .
              </>
            )}
          </AlertDescription>
        </Alert>
      )}
      {mine.length === 0 &&
        (acl.can("projects.all") ? (
          <EmptyState
            title="No projects yet"
            action={
              naming ? undefined : (
                <Button type="button" onClick={() => setNaming(true)}>
                  <Icon name="plus" />
                  New project
                </Button>
              )
            }
          >
            A project holds the secrets of one codebase, split by environment.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask {orgNoun() === "workspace" ? "a workspace" : "an organization"} admin to add you to one.
          </EmptyState>
        ))}
      {mine.length > 0 && (
        <div className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {mine.map((p) => {
            const own = seed.counted(db.secrets).filter((s) => s.project === p.id);
            const withAccess = new Set(own.flatMap((s) => s.grants.map((g) => g.agent))).size;
            return (
              <a
                key={p.id}
                className="row proj-row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
                // The Projects list opens a project's page, for those who manage it; anyone else gets its secrets.
                href={all && acl.roleIn(p.id) === "Admin" ? `#/projects/${part(p.id)}` : `#/secrets/${part(p.id)}`}
              >
                <PictureAvatar name={p.id} src={p.avatar} shape="square" />
                <span>
                  <b>{p.id}</b>
                  <p>{p.description}</p>
                </span>
                <span className="meta">
                  <span>{plural(p.envs.length, "environment")}</span>
                  <span>{plural(own.length, "secret")}</span>
                  <span>{plural(withAccess, "agent")}</span>
                  <Icon name="arrow" />
                </span>
              </a>
            );
          })}
        </div>
      )}
    </section>
  );
}
