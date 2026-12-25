// Administration > Service accounts: the identities of CI jobs and servers. An account belongs to no platform: it has
// secret access (whose values it may read with `smith run --server`), API access, and any number of ways to sign in: OIDC
// trusts (which job may sign in as it) and API keys. The page shows names only: a value goes from the gateway to the job, sealed to
// the job's own key.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { CodeBlock, CodeBlockActions, CodeBlockContent, CodeBlockCopyButton } from "@locksmith-hq/ui/code-block";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Dropdown, Option } from "../Dropdown";
import { Copyable } from "./AwsRoleTrust";
import * as seed from "./data";
import { DocsLink } from "./docs";
import { FormSteps, type FormStep } from "./FormSteps";
import { Crumbs, Empty, Head, Icon, Switch, ago, inTime } from "./kit";
import { useLive } from "./live-updates";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { part } from "./page-key";
import { ServiceAccountAccess, ServiceAccountKeys } from "./ServiceAccountApi";
import { envsOf } from "./pages/lifecycleStore";
import {
  NO_TRUST,
  PLATFORMS,
  accounts,
  github,
  platformName,
  readsProduction,
  setupLines,
  trustProblems,
  trustedName,
  trustedOf,
  trustedPlace,
  type AccountAccess,
  type GiveAccountAccess,
  type Platform,
  type Repository,
  type ServiceAccount,
  type ServiceAccountTrust,
  type TrustFields,
} from "./service-accounts-data";

type Say = (note: string) => void;
const HOME = "#/service-accounts";
const hrefOf = (a: ServiceAccount) => `${HOME}/${part(a.id)}`;
const secs = (t: string) => Math.floor(Date.parse(t) / 1000);
const when = (t: string | null) => (t ? ago(secs(t)) : "Never");

export function ServiceAccounts({ id, secrets, say }: { id?: string; secrets: seed.Secret[]; say: Say }) {
  return id ? (
    <AccountPage key={id} id={decodeURIComponent(id)} secrets={secrets} say={say} />
  ) : (
    <AccountList secrets={secrets} say={say} />
  );
}

function Status({ account }: { account: ServiceAccount }) {
  return account.paused_at ? <Pill tone="warning">Paused</Pill> : <Pill>Active</Pill>;
}

const Failed = ({ children }: { children: ReactNode }) => (
  <Alert variant="destructive">
    <AlertDescription>{children}</AlertDescription>
  </Alert>
);

function AccountList({ secrets, say }: { secrets: seed.Secret[]; say: Say }) {
  const [all, setAll] = useState<ServiceAccount[]>();
  const [failed, setFailed] = useState("");
  const [creating, setCreating] = useState(false);
  const load = useCallback(
    () =>
      accounts.list().then(
        (list) => {
          setAll([...list]);
          setFailed("");
        },
        (e: Error) => setFailed(e.message),
      ),
    [],
  );
  useEffect(() => void load(), [load]);
  // Another admin may change these while the page is open.
  useLive("access", () => void load());
  const { menu, dialogs } = useAccountActions(say, () => void load());
  return (
    <section>
      <Head title="Service accounts">
        <Button type="button" onClick={() => setCreating(true)}>
          <Icon name="plus" />
          New service account
        </Button>
      </Head>
      {failed && <Failed>{failed}</Failed>}
      {all?.length === 0 && (
        <Empty icon="relay">
          <b>No service accounts.</b> Create one to let a CI job or a server use secrets, with no key stored in it.
        </Empty>
      )}
      {!!all?.length && (
        <Table aria-label="Service accounts">
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Last sign-in</TableHead>
              <TableHead>Created</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {all.map((a) => (
              <TableRow key={a.id}>
                <TableCell className="font-medium">
                  <a href={hrefOf(a)}>{a.name}</a>
                </TableCell>
                <TableCell>
                  <Status account={a} />
                </TableCell>
                <TableCell className="text-sm text-muted-foreground">{when(a.last_used_at)}</TableCell>
                <TableCell className="text-sm text-muted-foreground">{when(a.created_at)}</TableCell>
                <TableCell className="text-right">
                  <RowActions name={a.name} actions={menu(a)} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {creating && <NewAccount secrets={secrets} onClose={() => setCreating(false)} onMade={() => void load()} />}
      {dialogs}
    </section>
  );
}

/** Rename, pause and delete, the same on the list and on the account's page. */
function useAccountActions(say: Say, changed: () => void, deleted: () => void = changed) {
  const [renaming, setRenaming] = useState<ServiceAccount>();
  const [asking, setAsking] = useState<{ what: "pause" | "delete"; account: ServiceAccount }>();
  const act = (done: string, call: () => Promise<unknown>, then = changed) =>
    call().then(
      () => {
        say(done);
        then();
      },
      (e: Error) => say(e.message),
    );
  const menu = (a: ServiceAccount) => [
    { label: "Rename", run: () => setRenaming(a) },
    a.paused_at
      ? { label: "Resume", run: () => void act(`Resumed ${a.name}`, () => accounts.pause(a.id, false)) }
      : { label: "Pause", run: () => setAsking({ what: "pause", account: a }) },
    { label: "Delete", run: () => setAsking({ what: "delete", account: a }), danger: true },
  ];
  const a = asking?.account;
  const dialogs = (
    <>
      {renaming && (
        <Rename
          account={renaming}
          onClose={() => setRenaming(undefined)}
          onDone={(name) => {
            setRenaming(undefined);
            say(`Renamed to ${name}`);
            changed();
          }}
        />
      )}
      {a && asking.what === "pause" && (
        <ConfirmDialog
          open
          onClose={() => setAsking(undefined)}
          title={`Pause ${a.name}?`}
          confirmLabel="Pause"
          onConfirm={() => {
            setAsking(undefined);
            void act(`Paused ${a.name}`, () => accounts.pause(a.id, true));
          }}
        >
          Its jobs cannot sign in or read a secret until you resume it. Its trusts, API keys and access stay.
        </ConfirmDialog>
      )}
      {a && asking.what === "delete" && (
        <ConfirmDialog
          danger
          open
          onClose={() => setAsking(undefined)}
          title={`Delete ${a.name}?`}
          confirmLabel="Delete"
          onConfirm={() => {
            setAsking(undefined);
            void act(`Deleted ${a.name}`, () => accounts.remove(a.id), deleted);
          }}
        >
          Its trusts, API keys and secret access go with it, and whatever uses it fails from now on.
        </ConfirmDialog>
      )}
    </>
  );
  return { menu, dialogs };
}

function Rename({
  account,
  onClose,
  onDone,
}: {
  account: ServiceAccount;
  onClose: () => void;
  onDone: (name: string) => void;
}) {
  const [name, setName] = useState(account.name);
  const { busy, error, run } = useSave();
  return (
    <Modal onClose={onClose}>
      <FormSteps
        label="Rename service account"
        header={<ModalTitle>Rename {account.name}</ModalTitle>}
        steps={[{ name: "Name", body: <NameField value={name} onChange={setName} /> }]}
        submit="Rename"
        busy={busy}
        error={error}
        onSubmit={() =>
          run(async () => {
            await accounts.rename(account.id, name.trim());
            onDone(name.trim());
          })
        }
      />
    </Modal>
  );
}

/** One save at a time, with the reason the last one failed. */
function useSave() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const run = (save: () => Promise<void>) => {
    setBusy(true);
    setError("");
    save()
      .catch((e: Error) => setError(e.message))
      .finally(() => setBusy(false));
  };
  return { busy, error, run };
}

function NameField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <Field>
      <FieldLabel required htmlFor="service-account-name">
        Name
      </FieldLabel>
      <Input
        id="service-account-name"
        required
        pattern=".*\S.*"
        maxLength={200}
        autoComplete="off"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

/** The choice of no environment: a real one's name has no space at its start. */
const NONE = " none";

function TrustForm({
  fields,
  onChange,
  tried,
}: {
  fields: TrustFields;
  onChange: (f: TrustFields) => void;
  tried: boolean;
}) {
  const problems = tried ? trustProblems(fields) : {};
  const [repos, setRepos] = useState<Repository[]>([]);
  const [repo, setRepo] = useState<Repository>();
  const [environments, setEnvironments] = useState<string[]>([]);
  // Typed when no connection lists the repository, or none can be asked: a missing list never stops the form. A list
  // that comes while the user types never takes the place of what is typed, so the form always shows what it sends.
  const [typed, setTyped] = useState({ repository: false, environment: false });
  const picking = !typed.repository && repos.length > 0;
  useEffect(() => {
    let open = true;
    github.repositories().then(
      (all) => open && setRepos(all),
      () => {},
    );
    return () => {
      open = false;
    };
  }, []);
  useEffect(() => {
    let current = true;
    setEnvironments([]);
    if (repo)
      github.environments(repo).then(
        (all) => current && setEnvironments(all),
        () => {},
      );
    return () => {
      current = false;
    };
  }, [repo]);
  const text = (key: keyof TrustFields, label: string, more: { required?: boolean; hint?: ReactNode; eg?: string }) => (
    <Field data-invalid={problems[key] ? true : undefined}>
      <FieldLabel required={more.required ?? false} htmlFor={`trust-${key}`}>
        {label}
      </FieldLabel>
      <Input
        id={`trust-${key}`}
        aria-required={more.required}
        aria-invalid={problems[key] ? true : undefined}
        placeholder={more.eg}
        maxLength={255}
        autoComplete="off"
        spellCheck={false}
        value={fields[key]}
        onChange={(e) => {
          if (key === "repository" || key === "repositoryId") setTyped((t) => ({ ...t, repository: true }));
          if (key === "environment") setTyped((t) => ({ ...t, environment: true }));
          onChange({ ...fields, [key]: e.target.value });
        }}
      />
      {problems[key] ? (
        <FieldError>{problems[key]}</FieldError>
      ) : (
        more.hint && <FieldDescription>{more.hint}</FieldDescription>
      )}
    </Field>
  );
  const p = fields.platform;
  return (
    <>
      <Field data-invalid={problems.platform ? true : undefined}>
        <FieldLabel required>Platform</FieldLabel>
        <Dropdown
          aria-required
          aria-label="Platform"
          placeholder="Where the job runs"
          {...(p ? { value: p } : {})}
          onChange={(v) => {
            setRepo(undefined);
            setTyped({ repository: false, environment: false });
            onChange({ ...NO_TRUST, platform: v as Platform });
          }}
        >
          {PLATFORMS.map(([id, name]) => (
            <Option key={id} value={id}>
              {name}
            </Option>
          ))}
        </Dropdown>
        {problems.platform && <FieldError>{problems.platform}</FieldError>}
      </Field>
      {p === "github" && picking && (
        <Field data-invalid={problems.repository ? true : undefined}>
          <FieldLabel required>Repository</FieldLabel>
          <Dropdown
            aria-required
            aria-label="Repository"
            placeholder="Choose a repository"
            {...(repo ? { value: repo.id } : {})}
            onChange={(id) => {
              const chosen = repos.find((r) => r.id === id)!;
              setRepo(chosen);
              setTyped({ repository: false, environment: false });
              onChange({ ...fields, repository: chosen.name, repositoryId: chosen.id, environment: "" });
            }}
          >
            {repos.map((r) => (
              <Option key={r.id} value={r.id}>
                {r.name}
              </Option>
            ))}
          </Dropdown>
          {problems.repository && <FieldError>Choose a repository.</FieldError>}
          <FieldDescription>
            From your GitHub connections. Not listed?{" "}
            <Button
              type="button"
              variant="link"
              className="h-auto p-0"
              onClick={() => setTyped((t) => ({ ...t, repository: true }))}
            >
              Type it
            </Button>
          </FieldDescription>
        </Field>
      )}
      {p === "github" && !picking && (
        <>
          <div className="grid grid-cols-2 items-start gap-4">
            {text("repository", "Repository", { required: true, eg: "acme/shop" })}
            {text("repositoryId", "Repository ID", { required: true, eg: "712345678" })}
          </div>
          <FieldDescription className="-mt-3">
            Get the ID with <code>gh api repos/{fields.repository.trim() || "acme/shop"} --jq .id</code>
          </FieldDescription>
        </>
      )}
      {p === "gitlab" && (
        <div className="grid grid-cols-2 items-start gap-4">
          {text("projectId", "Project ID", { required: true, eg: "12345678" })}
          {text("issuer", "GitLab address", { eg: "https://gitlab.com" })}
        </div>
      )}
      {p === "hcp_terraform" && (
        <>
          <div className="grid grid-cols-2 items-start gap-4">
            {text("organizationId", "Organization ID", { required: true, eg: "org-a1B2c3" })}
            {text("workspaceId", "Workspace ID", { required: true, eg: "ws-a1B2c3" })}
          </div>
          <div className="grid grid-cols-2 items-start gap-4">
            <Field data-invalid={problems.runPhase ? true : undefined}>
              <FieldLabel required>Run phase</FieldLabel>
              <Dropdown
                aria-required
                aria-label="Run phase"
                placeholder="Plan or apply"
                {...(fields.runPhase ? { value: fields.runPhase } : {})}
                onChange={(runPhase) => onChange({ ...fields, runPhase })}
              >
                <Option value="plan">Plan</Option>
                <Option value="apply">Apply</Option>
              </Dropdown>
              {problems.runPhase ? (
                <FieldError>{problems.runPhase}</FieldError>
              ) : (
                <FieldDescription>Add a trust for each.</FieldDescription>
              )}
            </Field>
            {text("issuer", "Terraform address", { eg: "https://app.terraform.io" })}
          </div>
        </>
      )}
      {p === "oidc" && (
        <>
          {text("issuer", "Issuer", { required: true, eg: "https://oidc.example.com" })}
          {text("subject", "Subject", { required: true, hint: "The exact sub claim of the token." })}
        </>
      )}
      {(p === "github" || p === "gitlab") && (
        <div className="grid grid-cols-2 items-start gap-4">
          {p === "github" && picking && !typed.environment && environments.length > 0 ? (
            <Field data-invalid={problems.environment ? true : undefined}>
              <FieldLabel>GitHub environment</FieldLabel>
              <Dropdown
                aria-label="GitHub environment"
                value={fields.environment || NONE}
                onChange={(v) => onChange({ ...fields, environment: v === NONE ? "" : v })}
              >
                <Option value={NONE}>None</Option>
                {environments.map((e) => (
                  <Option key={e}>{e}</Option>
                ))}
              </Dropdown>
              {problems.environment ? (
                <FieldError>{problems.environment}</FieldError>
              ) : (
                <FieldDescription>Needed to read production secrets.</FieldDescription>
              )}
            </Field>
          ) : (
            text("environment", p === "github" ? "GitHub environment" : "GitLab environment", {
              eg: "production",
              hint: p === "github" ? "Needed to read production secrets." : undefined,
            })
          )}
          {text("branch", "Branch", {
            eg: "main",
            hint: p === "gitlab" ? "Must be protected in GitLab." : undefined,
          })}
        </div>
      )}
    </>
  );
}

/** The step's own rules, and nothing the browser checks. */
const trustStep = (fields: TrustFields, setFields: (f: TrustFields) => void): FormStep => ({
  name: "OIDC trust",
  check: () => Object.keys(trustProblems(fields)).length === 0,
  body: (tried) => <TrustForm fields={fields} onChange={setFields} tried={tried} />,
});

interface AccessFields {
  project: string;
  env: string;
  /** Empty for every secret of the environment. */
  secretId: string;
  includesRestricted: boolean;
  days: string;
}
const firstAccess = (): AccessFields => {
  const project = seed.projects[0]?.id ?? "";
  return { project, env: envsOf(project)[0] ?? "", secretId: "", includesRestricted: false, days: "" };
};
const giveOf = (f: AccessFields): GiveAccountAccess => ({
  project: f.project,
  env: f.env,
  secretId: f.secretId || null,
  includesRestricted: !f.secretId && f.includesRestricted,
  expiresAt: f.days ? new Date(Date.now() + Number(f.days) * 86_400_000).toISOString() : null,
});
const EVERY = "every";
const LONGEST = "longest";

function AccessForm({
  fields,
  onChange,
  secrets,
}: {
  fields: AccessFields;
  onChange: (f: AccessFields) => void;
  secrets: seed.Secret[];
}) {
  // A cloud role and a decoy have no value to read.
  const offered = secrets.filter(
    (s) => s.project === fields.project && s.env === fields.env && !s.cloudRole && !s.decoy,
  );
  return (
    <>
      <div className="grid grid-cols-2 items-start gap-4">
        <Field>
          <FieldLabel required>Project</FieldLabel>
          <Dropdown
            aria-required
            aria-label="Project"
            value={fields.project}
            onChange={(project) => onChange({ ...fields, project, env: envsOf(project)[0] ?? "", secretId: "" })}
          >
            {seed.projects.map((p) => (
              <Option key={p.id}>{p.id}</Option>
            ))}
          </Dropdown>
        </Field>
        <Field>
          <FieldLabel required>Environment</FieldLabel>
          <Dropdown
            aria-required
            aria-label="Environment"
            value={fields.env}
            onChange={(env) => onChange({ ...fields, env, secretId: "" })}
          >
            {envsOf(fields.project).map((e) => (
              <Option key={e}>{e}</Option>
            ))}
          </Dropdown>
        </Field>
      </div>
      <div className="grid grid-cols-2 items-start gap-4">
        <Field>
          <FieldLabel required>Secrets</FieldLabel>
          <Dropdown
            aria-required
            aria-label="Secrets"
            value={fields.secretId || EVERY}
            onChange={(v) => onChange({ ...fields, secretId: v === EVERY ? "" : v })}
          >
            <Option value={EVERY}>All secrets</Option>
            {offered.map((s) => (
              <Option key={s.id} value={s.id}>
                {s.name}
              </Option>
            ))}
          </Dropdown>
        </Field>
        <Field>
          <FieldLabel required>Ends after</FieldLabel>
          <Dropdown
            aria-required
            aria-label="Ends after"
            value={fields.days || LONGEST}
            onChange={(v) => onChange({ ...fields, days: v === LONGEST ? "" : v })}
          >
            <Option value="30">30 days</Option>
            <Option value="90">90 days</Option>
            <Option value={LONGEST}>6 months</Option>
          </Dropdown>
        </Field>
      </div>
      {!fields.secretId && (
        <div className="flex items-center justify-between gap-4">
          <div>
            <div className="text-sm font-medium">Include restricted secrets</div>
            <FieldDescription>
              Secrets added later are included too; restricted ones only with this on.
            </FieldDescription>
          </div>
          <Switch
            label="Include restricted secrets"
            keyed
            checked={fields.includesRestricted}
            onChange={(includesRestricted) => onChange({ ...fields, includesRestricted })}
          />
        </div>
      )}
    </>
  );
}

function NewAccount({ secrets, onClose, onMade }: { secrets: seed.Secret[]; onClose: () => void; onMade: () => void }) {
  const [name, setName] = useState("");
  const [access, setAccess] = useState(firstAccess);
  const { busy, error, run } = useSave();
  const create = async () => {
    const account = await accounts.create(name.trim());
    try {
      await accounts.give(account.id, giveOf(access));
      // How it signs in is the next thing to choose, on its own page.
      location.hash = hrefOf(account);
      onClose();
    } catch (e) {
      // All or nothing, so the next try starts from the form again and not beside a half-made account.
      const why = (e as Error).message;
      await accounts.remove(account.id).catch(() => {
        throw new Error(`${why} The account was created without its access: open it in the list to finish it.`);
      });
      throw e;
    } finally {
      onMade();
    }
  };
  return (
    <Modal onClose={onClose}>
      <FormSteps
        label="New service account"
        header={
          <>
            <ModalTitle>New service account</ModalTitle>
            <ModalDescription>
              An identity for a CI job, a server or any other program. Choose how it signs in once it is created.
            </ModalDescription>
            <DocsLink topic="service-accounts" />
          </>
        }
        steps={[
          {
            name: "Account",
            body: (
              <>
                <NameField value={name} onChange={setName} />
                <AccessForm fields={access} onChange={setAccess} secrets={secrets} />
              </>
            ),
          },
        ]}
        submit="Create service account"
        busy={busy}
        busyLabel="Creating…"
        error={error}
        onSubmit={() => run(create)}
      />
    </Modal>
  );
}

/** The lines a job needs. Nothing in them is a secret. */
function Setup({
  title,
  trust,
  where,
  onClose,
}: {
  title: string;
  trust: ServiceAccountTrust;
  where: { project: string; env: string } | undefined;
  onClose: () => void;
}) {
  const { language, text } = setupLines(trust, where);
  const terraform = trust.trusted.platform === "hcp_terraform";
  return (
    <Modal onClose={onClose} wide>
      <ModalHeader>
        <ModalTitle>{title}</ModalTitle>
        <ModalDescription>
          {terraform ? (
            <>
              Add this to the workspace's configuration, and set its environment variable{" "}
              <code>TFC_WORKLOAD_IDENTITY_AUDIENCE</code> to the audience below. What a run may change is this account's
              API access.
            </>
          ) : (
            <>
              Add this to the job, with your own command in place of <code>./deploy.sh</code>. Everything that command
              runs can read the secrets, so run an AI agent in a different job.
            </>
          )}
        </ModalDescription>
        <DocsLink topic="service-accounts" />
      </ModalHeader>
      <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-5">
        <CodeBlock size="sm">
          <CodeBlockContent language={language}>{text}</CodeBlockContent>
          <CodeBlockActions>
            <CodeBlockCopyButton value={text} />
          </CodeBlockActions>
        </CodeBlock>
        {(terraform || trust.trusted.platform === "oidc") && (
          <Copyable id="trust-audience" label="Audience of the token" value={trust.audience} />
        )}
      </ModalBody>
      <ModalFooter>
        <Button type="button" onClick={onClose}>
          Done
        </Button>
      </ModalFooter>
    </Modal>
  );
}

function AddTrust({
  account,
  onClose,
  onMade,
}: {
  account: ServiceAccount;
  onClose: () => void;
  onMade: (t: ServiceAccountTrust) => void;
}) {
  const [fields, setFields] = useState(NO_TRUST);
  const { busy, error, run } = useSave();
  return (
    <Modal onClose={onClose}>
      <FormSteps
        label="Add an OIDC trust"
        header={
          <>
            <ModalTitle>Add an OIDC trust</ModalTitle>
            <ModalDescription>The job it names can sign in as {account.name}.</ModalDescription>
            <DocsLink topic="service-accounts" />
          </>
        }
        steps={[trustStep(fields, setFields)]}
        submit="Add trust"
        busy={busy}
        error={error}
        onSubmit={() => run(async () => onMade(await accounts.addTrust(account.id, trustedOf(fields))))}
      />
    </Modal>
  );
}

function GiveAccess({
  account,
  secrets,
  onClose,
  onMade,
}: {
  account: ServiceAccount;
  secrets: seed.Secret[];
  onClose: () => void;
  onMade: () => void;
}) {
  const [fields, setFields] = useState(firstAccess);
  const { busy, error, run } = useSave();
  return (
    <Modal onClose={onClose}>
      <FormSteps
        label="Give secret access"
        header={
          <>
            <ModalTitle>Give secret access</ModalTitle>
            <ModalDescription>Jobs signed in as {account.name} can read these values.</ModalDescription>
            <DocsLink topic="service-accounts" />
          </>
        }
        steps={[{ name: "Secrets", body: <AccessForm fields={fields} onChange={setFields} secrets={secrets} /> }]}
        submit="Give access"
        busy={busy}
        error={error}
        onSubmit={() =>
          run(async () => {
            await accounts.give(account.id, giveOf(fields));
            onMade();
          })
        }
      />
    </Modal>
  );
}

function AccountPage({ id, secrets, say }: { id: string; secrets: seed.Secret[]; say: Say }) {
  const [got, setGot] = useState<{
    account: ServiceAccount | undefined;
    trusts: ServiceAccountTrust[];
    access: AccountAccess[];
  }>();
  const [failed, setFailed] = useState("");
  const [open, setOpen] = useState<"trust" | "access">();
  const [setup, setSetup] = useState<ServiceAccountTrust>();
  const [removing, setRemoving] = useState<{ title: string; text: string; run: () => Promise<unknown> }>();
  const load = useCallback(async () => {
    try {
      const account = (await accounts.list()).find((a) => a.id === id);
      const [trusts, access] = account ? await Promise.all([accounts.trusts(id), accounts.access(id)]) : [[], []];
      setGot({ account, trusts: [...trusts], access: [...access] });
      setFailed("");
    } catch (e) {
      setFailed((e as Error).message);
    }
  }, [id]);
  useEffect(() => void load(), [load]);
  // Another admin may change these while the page is open.
  useLive("access", () => void load());
  const { menu, dialogs } = useAccountActions(
    say,
    () => void load(),
    () => (location.hash = HOME),
  );
  const crumbs = (name: string) => <Crumbs trail={[["Service accounts", HOME], [name]]} />;
  if (!got) return failed ? <Failed>{failed}</Failed> : null;
  const { account, trusts, access } = got;
  if (!account)
    return (
      <section>
        {crumbs("Service account")}
        <EmptyState kind="no-results" title="This service account isn't here">
          It may have been deleted, or the link is wrong. <a href={HOME}>See service accounts</a>
        </EmptyState>
      </section>
    );
  const secretName = (g: AccountAccess) =>
    g.secretId === null ? "All secrets" : (secrets.find((s) => s.id === g.secretId)?.name ?? "A removed secret");
  const production = access.some((g) => g.active && seed.isProd(g.project, g.env));
  const actionsHead = (
    <TableHead className="text-right">
      <span className="sr-only">Actions</span>
    </TableHead>
  );
  return (
    <section>
      {crumbs(account.name)}
      <Head title={account.name} tools={<Status account={account} />}>
        <RowActions name={account.name} actions={menu(account)} />
      </Head>
      {failed && <Failed>{failed}</Failed>}
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="m-0 text-base font-semibold">Authentication</h2>
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("trust")}>
          <Icon name="plus" />
          Add OIDC trust
        </Button>
      </div>
      {trusts.length === 0 ? (
        <Empty icon="relay">
          <b>No OIDC trusts.</b> Add an OIDC trust for each job that uses this account, on GitHub, GitLab or any other
          platform.
        </Empty>
      ) : (
        <Table aria-label="OIDC trusts">
          <TableHeader>
            <TableRow>
              <TableHead>Platform</TableHead>
              <TableHead>Trusted</TableHead>
              <TableHead>Limited to</TableHead>
              <TableHead>Last sign-in</TableHead>
              {actionsHead}
            </TableRow>
          </TableHeader>
          <TableBody>
            {trusts.map((t) => (
              <TableRow key={t.id}>
                <TableCell>{platformName(t.trusted.platform)}</TableCell>
                <TableCell className="font-medium">{trustedName(t.trusted)}</TableCell>
                <TableCell>
                  {trustedPlace(t.trusted)}
                  {production && !readsProduction(t.trusted) && (
                    <div className="text-xs text-(--warning-text)">
                      Cannot read production secrets: the trust names no GitHub environment
                    </div>
                  )}
                </TableCell>
                <TableCell className="text-sm text-muted-foreground">{when(t.last_used_at)}</TableCell>
                <TableCell className="text-right">
                  <RowActions
                    name={trustedName(t.trusted)}
                    actions={[
                      // The run of a Terraform workspace has no command of ours to show.
                      ...(t.trusted.platform === "hcp_terraform"
                        ? []
                        : [{ label: "Show setup", run: () => setSetup(t) }]),
                      {
                        label: "Remove",
                        danger: true,
                        run: () =>
                          setRemoving({
                            title: `Remove the trust for ${trustedName(t.trusted)}?`,
                            text: "Its jobs can no longer sign in as this account.",
                            run: () => accounts.removeTrust(id, t.id),
                          }),
                      },
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <ServiceAccountKeys account={account} say={say} />
      <div className="mt-8 mb-3 flex items-center justify-between gap-3">
        <h2 className="m-0 text-base font-semibold">Secret access</h2>
        <Button type="button" variant="outline" size="sm" onClick={() => setOpen("access")}>
          <Icon name="plus" />
          Give access
        </Button>
      </div>
      {access.length === 0 ? (
        <Empty icon="key">
          <b>No secret access.</b> This account can read no value until you give it one.
        </Empty>
      ) : (
        <Table aria-label="Secret access">
          <TableHeader>
            <TableRow>
              <TableHead>Secrets</TableHead>
              <TableHead>Project</TableHead>
              <TableHead>Environment</TableHead>
              <TableHead>Restricted secrets</TableHead>
              <TableHead>Ends</TableHead>
              {actionsHead}
            </TableRow>
          </TableHeader>
          <TableBody>
            {access.map((g) => (
              <TableRow key={g.id}>
                <TableCell className="font-medium">{secretName(g)}</TableCell>
                <TableCell>{g.project}</TableCell>
                <TableCell>{g.env}</TableCell>
                <TableCell className="text-sm text-muted-foreground">
                  {g.secretId ? "" : g.includesRestricted ? "Included" : "Left out"}
                </TableCell>
                <TableCell className="text-sm text-muted-foreground">
                  {g.active ? inTime(secs(g.expiresAt)) : <Pill tone="warning">Expired</Pill>}
                </TableCell>
                <TableCell className="text-right">
                  <RowActions
                    name={`${secretName(g)} in ${g.project} ${g.env}`}
                    actions={[
                      {
                        label: "Remove",
                        danger: true,
                        run: () =>
                          setRemoving({
                            title: `Remove access to ${g.project} ${g.env}?`,
                            text: "Jobs signed in as this account can no longer read it. A job that already did keeps what it read.",
                            run: () => accounts.removeAccess(id, g.id),
                          }),
                      },
                    ]}
                  />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <ServiceAccountAccess account={account} say={say} />
      {open === "trust" && (
        <AddTrust
          account={account}
          onClose={() => setOpen(undefined)}
          onMade={(t) => {
            setOpen(undefined);
            setSetup(t);
            void load();
          }}
        />
      )}
      {open === "access" && (
        <GiveAccess
          account={account}
          secrets={secrets}
          onClose={() => setOpen(undefined)}
          onMade={() => {
            setOpen(undefined);
            say("Access given");
            void load();
          }}
        />
      )}
      {setup && (
        <Setup
          title={`Set up ${trustedName(setup.trusted)}`}
          trust={setup}
          where={access.find((g) => g.active)}
          onClose={() => setSetup(undefined)}
        />
      )}
      {removing && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(undefined)}
          title={removing.title}
          confirmLabel="Remove"
          onConfirm={() => {
            const { run } = removing;
            setRemoving(undefined);
            run().then(
              () => {
                say("Removed");
                void load();
              },
              (e: Error) => say(e.message),
            );
          }}
        >
          {removing.text}
        </ConfirmDialog>
      )}
      {dialogs}
    </section>
  );
}
