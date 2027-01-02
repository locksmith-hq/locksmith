// Administration > Service accounts: the identities of CI jobs and servers. An account belongs to no platform: it has
// secret access (whose values it may read with `smith run --server`), API access, and any number of ways to sign in: OIDC
// trusts (which job may sign in as it) and API keys. The page shows names only: a value goes from the gateway to the job, sealed to
// the job's own key.
import {
  accounts,
  platformName,
  readsProduction,
  trustedName,
  trustedPlace,
  type AccountAccess,
  type ServiceAccount,
  type ServiceAccountTrust,
} from "./service-accounts-data";
import { AddTrust, GiveAccess, HOME, NameField, NewAccount, Setup, type Say, useSave } from "./ServiceAccountForms";
import { part } from "./page-key";
import { Crumbs, Empty, Head, Icon, ago, inTime } from "./kit";
import * as seed from "./data";
import { Pill } from "@locksmith-hq/ui/pill";
import { type ReactNode, useCallback, useEffect, useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { useLive } from "./live-updates";
import { Button } from "@locksmith-hq/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Modal, ModalTitle } from "./Modal";
import { FormSteps } from "./FormSteps";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { ServiceAccountAccess, ServiceAccountKeys } from "./ServiceAccountApi";

export const hrefOf = (a: ServiceAccount) => `${HOME}/${part(a.id)}`;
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
