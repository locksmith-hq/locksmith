// A project's secrets, one environment at a time.
import { whenShown } from "./lazy";
import type { Acl, Db } from "./state";
import * as seed from "./data";
import type { Secret } from "./data";
import { Fragment, useEffect, useState } from "react";
import { SecretDetail, Version, type DetailStep } from "./SecretDetail";
import { AddCloudRole, CloudRoleSetup, useCloudRoles } from "./CloudRole";
import { send, waitsForApproval, warmSeal, write } from "./live";
import { decodePart, part } from "./page-key";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import {
  CompareEnvironments,
  ProjectAccess,
  ProjectEnvironments,
  ProjectMembers,
  ProjectProductionAccess,
  ProjectTab,
} from "./ProjectTab";
import { opensByGrantOnly } from "./permissions";
import { ShareSheet, Sharing } from "./Sharing";
import { Head, Icon, NOW, When, sentForApproval, warn } from "./kit";
import { ActivityLog } from "./Activity";
import { ProjectSettings } from "./ProjectSettings";
import { toast } from "sonner";
import { KeyNameField, keyName } from "@locksmith-hq/ui/key-name-field";
import { SecretValueField, takeSecretValue } from "./SecretValueField";
import { Input } from "@locksmith-hq/ui/input";
import { EnvironmentSwitcher } from "@locksmith-hq/ui/environment-switcher";
import { AddSshServer } from "./SshServer";
import { AddDatabase } from "./Database";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Badge } from "@locksmith-hq/ui/badge";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { SecretUsages } from "./secret-usages";

const ImportSecrets = whenShown(() => import("./ImportSecrets").then((m) => m.ImportSecrets), null);

export function Project({
  db,
  acl,
  id,
  tab,
  env: envParam,
  adding: addName,
}: {
  db: Db;
  acl: Acl;
  id: string;
  tab?: string;
  env?: string;
  /** The address asks for the Add secret form with this name filled in (`…/secrets/<env>/add/<name>`). */
  adding?: string;
}) {
  const p = seed.projects.find((x) => x.id === id);
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  // What the row's menu asked the open detail to start with; `n` remounts it when the same row is picked again.
  const [start, setStart] = useState<{ step?: DetailStep; n: number }>({
    n: 0,
  });
  // What the name field holds, so the form can say what the secret will be called before it is saved.
  const [typedName, setTypedName] = useState("");
  // A menu's step opens the row once: cleared after it mounts, so a row that a search hides and shows again opens closed
  // and does not take the focus from the search box.
  useEffect(() => {
    if (start.step) setStart((x) => ({ n: x.n }));
  }, [start.step]);
  const [importing, setImporting] = useState(false);
  const [addingRole, setAddingRole] = useState(false);
  const [addingServer, setAddingServer] = useState(false);
  const [addingDatabase, setAddingDatabase] = useState(false);
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<Secret | null>(null);
  const [sharing, setSharing] = useState<Secret | null>(null);
  const role = acl.roleIn(id);
  const canEdit = role !== "Viewer";
  // Adding a role of the company's cloud account is for those who manage the project, where the gateway can use one.
  const cloudRoles = useCloudRoles(role === "Admin");
  // Production on a real workspace (protect_production): its managers and the users given production access write
  // there; anyone else is refused by the API, so the console says so before they type a value. Null while unknown.
  const [prodOk, setProdOk] = useState<boolean | null>(null);
  useEffect(() => {
    if (!seed.live.on || acl.isAdmin || !p) return;
    let on = true;
    const me = [acl.viewer.email, acl.viewer.name];
    send((r) => r.productionAccess(id)).then(
      (a) => {
        const now = Date.now() / 1000;
        if (!on || !a) return;
        const live = a.items.filter((g) => g.expires === null || g.expires > now);
        // Access given to a group, or to a user the console cannot name, may be the viewer's: then the console
        // leaves the button on and lets the API decide.
        const unsure = live.some((g) => g.group || g.who.startsWith("user:"));
        setProdOk(a.canManage || live.some((g) => !g.group && me.includes(g.who)) ? true : unsure ? null : false);
      },
      () => on && setProdOk(null),
    );
    return () => {
      on = false;
    };
  }, [id, acl.isAdmin, acl.viewer.email]);
  const protecting = seed.policies.items.find((x) => x.policy === "protect_production")?.enabled ?? true;
  const locked = (e: string) => seed.live.on && protecting && !!p?.prod.includes(e) && prodOk === false;
  // The form opens once: its address gives way to the environment's own, so a reload or Back does not open it again.
  useEffect(() => {
    if (!addName || !envParam) return;
    const e = decodePart(envParam);
    if (p?.envs.includes(e) && canEdit && !locked(e)) {
      setTypedName(decodePart(addName));
      setAdding(true);
      warmSeal(id, e);
    }
    location.replace(`#/secrets/${part(id)}/secrets/${part(e)}`);
  }, [addName, envParam]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!p || !role)
    return (
      <EmptyState
        kind="no-access"
        title={`There is no project named ${id}, or you were not added to it`}
        action={
          <Button asChild variant="outline">
            <a href="#/secrets">Back to projects</a>
          </Button>
        }
      />
    );
  if (tab === "members") return <ProjectMembers acl={acl} id={id} />;
  if (tab === "environments") return <ProjectEnvironments p={p} />;
  if (tab === "production") return <ProjectProductionAccess p={p} />;
  if (tab === "compare" && !opensByGrantOnly(id))
    return (
      <CompareEnvironments
        key={id}
        p={p}
        secrets={db.secrets}
        canAdd={(e) => canEdit && !locked(e)}
        canManage={role === "Admin"}
      />
    );
  if (tab && !["secrets", "access", "activity", "settings", "sharing"].includes(tab))
    return <ProjectTab key={`${id}/${tab}`} db={db} project={id} tab={tab} sub={envParam} />;
  // Sharing a saved secret is for those who manage the project; anyone in it may share a new value.
  if (tab === "sharing")
    return (
      <Sharing
        key={id}
        project={id}
        secrets={role === "Admin" ? db.secrets.filter((s) => s.project === id && !s.cloudRole) : []}
      />
    );
  if (tab === "access") return <ProjectAccess db={db} id={id} />;
  if (tab === "activity")
    return (
      <section>
        <Head title="Activity" />
        <ActivityLog area="secrets" scope={[id]} />
      </section>
    );
  if (tab === "settings") return <ProjectSettings p={p} db={db} />;
  // A secret lives in an environment: a project with none has nowhere to put one yet.
  if (p.envs.length === 0)
    return (
      <EmptyState
        title={`${id} has no environments yet`}
        action={
          <Button asChild>
            <a href={`#/projects/${part(id)}/settings`}>Add an environment</a>
          </Button>
        }
      >
        A secret lives in an environment, such as development or production. Add one to start.
      </EmptyState>
    );
  // With none named, the project opens where work starts: its first environment that is not production, unless only
  // others hold secrets. Production is opened on purpose.
  const asked = envParam && decodePart(envParam);
  const env = asked && p.envs.includes(asked) ? asked : openingEnv(p, db.secrets);
  const prodLocked = locked(env);
  const rows = db.secrets.filter(
    (s) => s.project === id && s.env === env && s.name.toLowerCase().includes(q.toLowerCase()),
  );
  const patch = (sid: string, f: (s: Secret) => Secret) =>
    db.setSecrets((ss) => ss.map((s) => (s.id === sid ? f(s) : s)));
  // Restricting a secret (PK-3) is for those who manage the project; the API refuses anyone else and says why.
  const canRestrict = role === "Admin";
  const restrict = (s: Secret) =>
    write(
      (r) => r.restrict(s.id, s.project, s.env, !s.restricted),
      () => {
        patch(s.id, (x) => ({ ...x, restricted: !s.restricted }));
        toast.success(s.restricted ? `${s.name} is open to the project again` : `Restricted ${s.name}`, {
          description: s.restricted
            ? "The project's developers and their agents use it again."
            : "Only workspace owners and admins, project admins and users given it on the Grants page reach it.",
        });
      },
      warn,
    );
  // The row leaves the table as soon as the API confirms; the dialog's button spins until then and stays open on a failure.
  const remove = (s: Secret) =>
    send((r) => r.deleteSecret(s.project, s.env, s.id)).then(
      () => {
        db.setSecrets((ss) => ss.filter((x) => x.id !== s.id));
        if (open === s.id) setOpen(null);
        toast.success(`Deleted ${s.name}`, {
          description: `It is gone from ${s.env}.`,
        });
      },
      (e: Error) => {
        if (waitsForApproval(e)) {
          sentForApproval(`${s.name} is deleted`, s.project);
          return;
        }
        toast.error(`${s.name} was not deleted`, { description: e.message });
        throw e;
      },
    );
  // Opens a row on a step its menu picked; with no step, a click toggles the row.
  const show = (sid: string, step?: DetailStep) => {
    setStart((x) => ({ step, n: x.n + 1 }));
    setOpen(step || open !== sid ? sid : null);
  };

  const names = db.secrets.filter((s) => s.project === id && s.env === env).map((s) => s.name);
  const newName = keyName(typedName);
  const badName = !newName || /^\d/.test(newName) || names.includes(newName);
  const add = (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (saving) return;
    const form = e.currentTarget;
    const name = newName;
    // The value is read once, sent once, and the field is cleared now: the console never keeps what was typed.
    // The name stays, so a failed save only needs the value pasted again.
    // A name already taken is said beside the name, and leaves the value where it is.
    if (badName) return;
    const value = takeSecretValue(form);
    if (!value) return;
    // Sealing loads WebAssembly and the API may be waking up: say so at once, then turn the same toast into the result.
    setSaving(true);
    const busy = toast.loading(`Encrypting and saving ${name}…`);
    send((r) => r.addSecret(id, env, name, value)).then(
      (newId) => {
        db.setSecrets((ss) => [
          {
            id: newId ?? `sec_new_${ss.length}`,
            project: id,
            env,
            name,
            version: 1,
            updated: NOW,
            lastUsed: null,
            grants: [],
          },
          ...ss,
        ]);
        toast.success(`Saved ${name}`, {
          id: busy,
          description: `Encrypted in ${env}. Let an agent use it from Agent Gateway.`,
        });
        setSaving(false);
        setAdding(false);
      },
      (err: Error) => {
        if (waitsForApproval(err)) {
          // Its name is there already, with no value yet.
          const made = seed.secrets.find((s) => s.project === id && s.env === env && s.name === name);
          if (made) db.setSecrets((ss) => [made, ...ss.filter((x) => x.id !== made.id)]);
          sentForApproval(`${name} gets its value`, id, busy);
          setSaving(false);
          setAdding(false);
          return;
        }
        toast.error(`${name} was not saved`, {
          id: busy,
          description: err.message,
        });
        setSaving(false);
        (form.elements.namedItem("value") as HTMLElement | null)?.focus();
      },
    );
  };

  /** Lists a secret another form just made, opens it, and says what to do next. */
  const showAdded = (
    name: string,
    newId: string | undefined,
    kind: Pick<Secret, "version" | "cloudRole">,
    description: string,
  ) => {
    const sid = newId ?? `sec_new_${db.secrets.length}`;
    const made = { id: sid, project: id, env, name, updated: NOW, lastUsed: null, ...kind };
    db.setSecrets((ss) => [{ ...made, grants: [] }, ...ss]);
    setQ("");
    setOpen(sid);
    toast.success(`Added ${name}`, { description });
  };

  return (
    <section>
      <Head
        title="Secrets"
        tools={
          <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-72 [&_[data-slot=input]]:pl-9 max-[860px]:flex-1 max-[860px]:basis-full max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find a secret</span>
            <Icon name="search" />
            <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
        }
      >
        <Button
          type="button"
          variant="outline"
          onClick={() => {
            setImporting(true);
            warmSeal(id, env);
          }}
          disabled={importing || !canEdit || prodLocked}
          title={
            role === "Viewer"
              ? "Viewers cannot import secrets"
              : prodLocked
                ? `${env} is a production environment. The workspace owner or the project's admin can give you production access.`
                : undefined
          }
        >
          <Icon name="upload" />
          Import
        </Button>
        {cloudRoles && (
          <Button
            type="button"
            variant="outline"
            onClick={() => setAddingRole(true)}
            disabled={addingRole || prodLocked}
          >
            <Icon name="aws" />
            Add cloud role
          </Button>
        )}
        {role === "Admin" && acl.can("bindings.manage") && (
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setAddingDatabase(true);
              warmSeal(id, env);
            }}
            disabled={addingDatabase || prodLocked}
          >
            <Icon name="db" />
            Add database
          </Button>
        )}
        {role === "Admin" && acl.can("bindings.manage") && (
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setAddingServer(true);
              warmSeal(id, env);
            }}
            disabled={addingServer || prodLocked}
          >
            <Icon name="server" />
            Add SSH server
          </Button>
        )}
        <Button
          type="button"
          onClick={() => {
            setAdding(true);
            setTypedName("");
            warmSeal(id, env);
          }}
          disabled={adding || !canEdit || prodLocked}
          title={
            role === "Viewer"
              ? "Viewers cannot add secrets"
              : prodLocked
                ? `${env} is a production environment. The workspace owner or the project's admin can give you production access.`
                : undefined
          }
        >
          <Icon name="plus" />
          Add secret
        </Button>
      </Head>
      <EnvironmentSwitcher
        className="mb-4"
        project={id}
        environments={p.envs.map((name) => ({
          name,
          secrets: db.secrets.filter((s) => s.project === id && s.env === name).length,
          production: p.prod.includes(name),
        }))}
        value={env}
        onValueChange={(v) => {
          location.hash = `#/secrets/${part(id)}/secrets/${part(v)}`;
          setOpen(null);
        }}
      />
      {/* A disabled button shows no tooltip, so the reason is written out. */}
      {(role === "Viewer" || prodLocked) && (
        <p className="small mb-3 text-muted-foreground" role="note">
          {role === "Viewer"
            ? "You can view this project's secrets but not add or import them: viewers only read."
            : `${env} is a production environment, so adding and importing need production access. The workspace owner or the project's admin can give it to you.`}
        </p>
      )}

      <ImportSecrets
        open={importing}
        onClose={() => setImporting(false)}
        project={id}
        env={env}
        existing={
          new Map(
            db.secrets
              .filter((s) => s.project === id && s.env === env)
              .map((s) => [s.name, { id: s.id, version: s.version, cloudRole: s.cloudRole }]),
          )
        }
        onImported={(done) =>
          db.setSecrets((ss) => {
            const next = ss.map((s) => {
              const d = done.find((x) => !x.isNew && x.id === s.id);
              return d ? { ...s, version: d.version, updated: NOW } : s;
            });
            const added = done
              .filter((x) => x.isNew)
              .map((x, n) => ({
                id: x.id ?? `sec_new_${ss.length + n}`,
                project: id,
                env,
                name: x.name,
                version: x.version,
                updated: NOW,
                lastUsed: null,
                grants: [],
              }));
            return [...added, ...next];
          })
        }
      />
      {addingRole && (
        <AddCloudRole
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingRole(false)}
          onAdded={(name, newId) => {
            setAddingRole(false);
            showAdded(name, newId, { version: 0, cloudRole: true }, "Now set up your cloud to trust Locksmith.");
          }}
        />
      )}
      {addingServer && (
        <AddSshServer
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingServer(false)}
          onAdded={(name, newId, waits) => {
            setAddingServer(false);
            showAdded(
              name,
              newId,
              { version: waits ? 0 : 1 },
              waits ? "Its key waits for approval. Then give agents access to it." : "Now give agents access to it.",
            );
          }}
        />
      )}
      {addingDatabase && (
        <AddDatabase
          project={id}
          env={env}
          taken={names}
          onClose={() => setAddingDatabase(false)}
          onAdded={(name, newId, waits) => {
            setAddingDatabase(false);
            showAdded(
              name,
              newId,
              { version: waits ? 0 : 1 },
              waits
                ? "Its password waits for approval. Then give agents access to it."
                : "Now give agents access to it.",
            );
          }}
        />
      )}
      {adding && (
        <Modal onClose={() => !saving && setAdding(false)}>
          <form className="contents" onSubmit={add} aria-label="Add secret" aria-busy={saving}>
            <ModalHeader>
              <ModalTitle>Add a secret to {env}</ModalTitle>
              <ModalDescription>
                The value is encrypted in this browser before it is sent. After you save it, nobody can read it back
                here: not you, not an agent. It can only be replaced by a new version.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              {/* While it saves, the name can neither change nor count as taken by the secret being made. */}
              <KeyNameField
                inert={saving}
                value={typedName}
                onValueChange={setTypedName}
                environment={env}
                taken={saving ? [] : names}
                onNewVersion={(name) => {
                  const there = db.secrets.find((s) => s.project === id && s.env === env && s.name === name);
                  setAdding(false);
                  setQ("");
                  if (there) show(there.id, "rotate");
                }}
              />
              <SecretValueField busy={saving} />
            </ModalBody>
            <ModalFooter>
              <Button variant="ghost" type="button" disabled={saving} onClick={() => setAdding(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={saving || (typedName !== "" && badName)}>
                {saving && <Spinner />}
                {saving ? "Saving…" : "Save secret"}
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}

      {rows.length === 0 ? (
        q ? (
          <EmptyState kind="no-results" title={`No secret matches “${q}”`}>
            Nothing in {env} has that name.
          </EmptyState>
        ) : (
          <EmptyState title={`No secrets in ${env} yet`}>
            Add one, then let an agent use it from Agent Gateway.
          </EmptyState>
        )
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Version</TableHead>
                <TableHead>Updated</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((s) => (
                <Fragment key={s.id}>
                  <TableRow data-state={open === s.id ? "selected" : undefined}>
                    <TableCell>
                      <Button
                        variant="ghost"
                        type="button"
                        className="cell-btn"
                        aria-expanded={open === s.id}
                        onClick={() => show(s.id)}
                      >
                        <Icon name="arrow" />
                        {s.name}
                      </Button>
                      {s.restricted && (
                        <Badge variant="outline" className="ml-2" title="Only those given it reach it">
                          Restricted
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      {s.cloudRole ? <Badge variant="outline">Cloud role</Badge> : <Version n={s.version} />}
                    </TableCell>
                    <TableCell>
                      <When at={s.updated} />
                    </TableCell>
                    <TableCell className={s.lastUsed === null ? "text-muted-foreground" : undefined}>
                      <When at={s.lastUsed} />
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        name={s.name}
                        actions={[
                          {
                            label: open === s.id ? "Hide details" : "Details",
                            run: () => show(s.id),
                          },
                          ...(canEdit && !s.cloudRole
                            ? [
                                {
                                  label: "New version",
                                  run: () => show(s.id, "rotate"),
                                },
                              ]
                            : []),
                          ...(canRestrict
                            ? [
                                {
                                  label: s.restricted ? "Open to the project" : "Restrict",
                                  run: () => restrict(s),
                                },
                                {
                                  label: "Give access",
                                  run: () => (location.hash = "#/access/grants/~users"),
                                },
                                ...(s.cloudRole
                                  ? []
                                  : [
                                      {
                                        label: "Share by link",
                                        run: () => setSharing(s),
                                      },
                                    ]),
                              ]
                            : []),
                          // Whoever manages the project has it all already.
                          ...(canRestrict
                            ? []
                            : [
                                {
                                  label: "Ask for access",
                                  run: () => (location.hash = `#/approvals/ask/${part(s.id)}`),
                                },
                              ]),
                          ...(canEdit
                            ? [
                                {
                                  label: "Delete",
                                  run: () => setDeleting(s),
                                  danger: true,
                                },
                              ]
                            : []),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                  {open === s.id && (
                    <TableRow className="detail hover:bg-transparent">
                      <TableCell colSpan={5} className="p-0 whitespace-normal">
                        {s.cloudRole ? (
                          <div className="bg-muted/40 px-6 py-5">
                            <CloudRoleSetup s={s} />
                          </div>
                        ) : (
                          <SecretDetail
                            key={start.n}
                            s={s}
                            db={db}
                            canEdit={canEdit}
                            start={start.step}
                            patch={(f) => patch(s.id, f)}
                            onDelete={() => setDeleting(s)}
                            onShare={canRestrict ? () => setSharing(s) : undefined}
                          />
                        )}
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <ConfirmDialog
        danger
        open={deleting !== null}
        onClose={() => setDeleting(null)}
        onConfirm={() => (deleting ? remove(deleting) : undefined)}
        title={deleting ? `Delete ${deleting.name} from ${deleting.env}?` : ""}
        confirmLabel="Delete secret"
        confirmText={deleting?.name}
      >
        <div className="grid gap-3">
          {deleting && <SecretUsages project={deleting.project} env={deleting.env} secretId={deleting.id} />}
          <p>
            Every version is removed and any agent that uses it is refused from its next call. This cannot be undone
            here.
          </p>
        </div>
      </ConfirmDialog>
      {sharing && <ShareSheet open onClose={() => setSharing(null)} secrets={[]} secret={sharing} />}
    </section>
  );
}

/** The environment a project opens on when the address names none. */
function openingEnv(p: Pick<seed.Project, "id" | "envs" | "prod">, secrets: Pick<Secret, "project" | "env">[]) {
  const order = [...p.envs.filter((e) => !p.prod.includes(e)), ...p.envs.filter((e) => p.prod.includes(e))];
  return order.find((e) => secrets.some((s) => s.project === p.id && s.env === e)) ?? order[0]!;
}
