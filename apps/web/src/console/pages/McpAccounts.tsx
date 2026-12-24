// The Accounts tab of an MCP server whose users sign in with OAuth: the viewer's own accounts there, never another
// user's. Their agents use the default account unless another is picked for one of them.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { McpAccount, McpAccountList, McpServer } from "@locksmith/control-plane-client";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { Empty, Head, Icon, SectionHead, ago, warn } from "../kit";
import type { remote } from "../live";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { ServerLogo } from "./mcp-logo";
import { ChooseRepositories, McpSignIn } from "./McpSignIn";

type AccountsApi = Pick<
  typeof remote,
  | "startMcpSignIn"
  | "listMcpAccounts"
  | "startMcpAccountSignIn"
  | "updateMcpAccount"
  | "deleteMcpAccount"
  | "setMcpAgentAccount"
>;
type Call = <T>(f: (r: AccountsApi) => Promise<T>) => Promise<T>;
/** The choice that follows the default account. (The kit's Select takes no empty value.) */
const DEFAULT = "default";
type MySignIn = NonNullable<McpServer["my_sign_in"]>;

const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

/** As the API says it: the default account's standing, since the user's agents use that one. */
const standing = (l: McpAccountList): MySignIn => l.items.find((a) => a.is_default)?.status ?? "not_connected";

/** The accounts' calls on sample data. A sign-in there is over at once, so its account is made as it starts. */
export function sampleAccounts(rows: () => { accounts: Record<string, McpAccountList> }): AccountsApi {
  const of = (id: string) => (rows().accounts[id] ??= { items: [], agents: [] });
  const none = () => Promise.reject(new Error("A sign-in needs a live workspace."));
  return {
    startMcpSignIn: none,
    startMcpAccountSignIn: none,
    listMcpAccounts: async (id) => structuredClone(of(id)),
    updateMcpAccount: async (id, account, p) => {
      const l = of(id);
      const a = l.items.find((x) => x.id === account);
      if (!a) return Promise.reject(new Error("That account is gone."));
      if (p.is_default) for (const x of l.items) x.is_default = x === a;
      if (p.name) a.name = p.name;
      return { ...a };
    },
    deleteMcpAccount: async (id, account) => {
      const l = of(id);
      l.items = l.items.filter((a) => a.id !== account);
      if (l.items[0] && !l.items.some((a) => a.is_default)) l.items[0].is_default = true;
      for (const g of l.agents) if (g.account_id === account) g.account_id = null;
    },
    setMcpAgentAccount: async (id, agent, account) => {
      const g = of(id).agents.find((x) => x.agent_id === agent);
      if (g) g.account_id = account;
    },
  };
}

/** What the open dialog is for: a new account, or signing in again with or renaming one. */
type Asked = { kind: "add" } | { kind: "again" | "rename"; account: McpAccount };

function NameField({
  value,
  onChange,
  required,
}: {
  value: string;
  onChange: (v: string) => void;
  required?: boolean;
}) {
  return (
    <Field>
      <FieldLabel required={required} htmlFor="mcp-account-name">
        Name
      </FieldLabel>
      <Input
        id="mcp-account-name"
        aria-required={required}
        value={value}
        maxLength={60}
        placeholder="Work"
        autoComplete="off"
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  );
}

function SignInModal({
  server,
  account,
  call,
  onDone,
  onClose,
}: {
  server: McpServer;
  /** Sign in again with this account; none adds one. */
  account?: McpAccount;
  call: Call;
  onDone: () => void;
  onClose: () => void;
}) {
  const [name, setName] = useState("");
  /** Signed in with Locksmith's app: where its user picks the repositories, the last step. */
  const [installUrl, setInstallUrl] = useState("");
  if (installUrl)
    return (
      <Modal onClose={onClose}>
        <ModalHeader
          icon={<ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={18} />}
        >
          <ModalTitle>Signed in to {server.display_name}</ModalTitle>
        </ModalHeader>
        <ModalBody>
          <ChooseRepositories url={installUrl} />
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button type="button">Done</Button>
          </ModalClose>
        </ModalFooter>
      </Modal>
    );
  return (
    <Modal onClose={onClose}>
      <ModalHeader
        icon={<ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={18} />}
      >
        <ModalTitle>{account ? `Sign in again to ${account.name}` : `Add a ${server.display_name} account`}</ModalTitle>
        <ModalDescription>
          {account
            ? "Pick the same account in the window that opens."
            : `Pick the account in the window that opens. If ${server.display_name} signs you in to another one, sign out of it there first.`}
        </ModalDescription>
      </ModalHeader>
      <ModalBody className="grid gap-5">
        {!account && <NameField value={name} onChange={setName} />}
        <McpSignIn
          name={server.display_name}
          done={false}
          start={() =>
            call((r) =>
              r.startMcpAccountSignIn(
                server.id,
                account ? { account_id: account.id } : name.trim() ? { name: name.trim() } : {},
              ),
            )
          }
          onDone={(flow) => {
            // Signing in again keeps the repositories already chosen.
            if (!account && flow.install_url) setInstallUrl(flow.install_url);
            else onClose();
            onDone();
          }}
        />
      </ModalBody>
    </Modal>
  );
}

function RenameModal({
  account,
  save,
  onClose,
}: {
  account: McpAccount;
  save: (name: string) => Promise<void>;
  onClose: () => void;
}) {
  const [name, setName] = useState(account.name);
  const [busy, setBusy] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    void save(name.trim()).finally(() => setBusy(false));
  };
  return (
    <Modal onClose={onClose}>
      <form className="contents" onSubmit={submit} aria-label="Rename account">
        <ModalHeader>
          <ModalTitle>Rename {account.name}</ModalTitle>
        </ModalHeader>
        <ModalBody>
          <NameField required value={name} onChange={setName} />
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button type="button" variant="outline">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" disabled={busy || !name.trim() || name.trim() === account.name}>
            Save
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function AccountsTab({
  server,
  call,
  say,
  onChange,
}: {
  server: McpServer;
  call: Call;
  say: (note: string) => void;
  /** How the viewer now stands with the server. */
  onChange: (s: MySignIn) => void;
}) {
  const [list, setList] = useState<McpAccountList | null>(null);
  const [failed, setFailed] = useState("");
  const [asked, setAsked] = useState<Asked | null>(null);
  const [leaving, setLeaving] = useState<McpAccount | null>(null);
  const load = useCallback(
    () =>
      call((r) => r.listMcpAccounts(server.id)).then(
        (l) => {
          setList(l);
          setFailed("");
          return l;
        },
        (e: Error) => setFailed(e.message),
      ),
    [call, server.id],
  );
  useEffect(() => void load(), [load]);
  /** After a change: what the API says now, here and on the page's header. */
  const refresh = () =>
    load().then((l) => {
      if (l && server.my_sign_in !== "no_access") onChange(standing(l));
    });
  /** One change, then the list again. Rejects never: a refusal is shown. */
  const change = (f: (r: AccountsApi) => Promise<unknown>, note: string) =>
    call(f).then(
      () => {
        setAsked(null);
        say(note);
        return refresh();
      },
      (e: Error) => warn(e.message),
    );
  const items = list?.items ?? [];
  const byDefault = items.find((a) => a.is_default);
  const noAccess = server.my_sign_in === "no_access";

  return (
    <>
      <Head title="Accounts">
        {list && !noAccess && (
          <Button type="button" onClick={() => setAsked({ kind: "add" })}>
            <Icon name="plus" />
            Add account
          </Button>
        )}
      </Head>
      {failed ? (
        <p role="alert" className="text-sm text-destructive">
          {failed}
        </p>
      ) : !list ? (
        <Loader />
      ) : items.length === 0 ? (
        <Empty icon="token">
          {noAccess
            ? `No access rule lets your agents use ${server.display_name}. Ask a workspace admin.`
            : `No account yet. Your agents use ${server.display_name} with the account you sign in to.`}
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table aria-label="Your accounts">
            <TableHeader>
              <TableRow>
                <TableHead>Account</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Signed in</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {items.map((a) => (
                <TableRow key={a.id}>
                  <TableCell>
                    <span className="flex items-center gap-2">
                      <span className="strong">{a.name}</span>
                      {a.is_default && <Badge variant="secondary">Default</Badge>}
                    </span>
                  </TableCell>
                  <TableCell>
                    {a.status === "connected" ? (
                      <Pill tone="live">Connected</Pill>
                    ) : (
                      <span className="flex items-center gap-2">
                        <Pill tone="warning">Sign-in needed</Pill>
                        {!noAccess && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => setAsked({ kind: "again", account: a })}
                          >
                            Sign in again
                          </Button>
                        )}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="small text-muted-foreground">{ago(secs(a.signed_in_at))}</TableCell>
                  <TableCell className="num w-10">
                    <RowActions
                      name={a.name}
                      actions={[
                        ...(a.is_default
                          ? []
                          : [
                              {
                                label: "Make default",
                                run: () =>
                                  void change(
                                    (r) => r.updateMcpAccount(server.id, a.id, { is_default: true }),
                                    `${a.name} is the default account`,
                                  ),
                              },
                            ]),
                        { label: "Rename", run: () => setAsked({ kind: "rename", account: a }) },
                        ...(a.install_url?.startsWith("https://")
                          ? [
                              {
                                label: "Choose repositories",
                                run: () => void window.open(a.install_url!, "_blank", "noopener,noreferrer"),
                              },
                            ]
                          : []),
                        ...(a.status === "connected" && !noAccess
                          ? [{ label: "Sign in again", run: () => setAsked({ kind: "again", account: a }) }]
                          : []),
                        { label: "Disconnect", danger: true, run: () => setLeaving(a) },
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      {list && items.length > 1 && list.agents.length > 0 && (
        <section className="mt-8" aria-label="Your agents">
          <SectionHead>
            <h2>Your agents</h2>
          </SectionHead>
          <div className="table-wrap">
            <Table aria-label="Your agents">
              <TableHeader>
                <TableRow>
                  <TableHead>Agent</TableHead>
                  <TableHead>Account</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.agents.map((g) => (
                  <TableRow key={g.agent_id}>
                    <TableCell className="strong">{g.name}</TableCell>
                    <TableCell className="w-72">
                      <Dropdown
                        aria-label={`Account for ${g.name}`}
                        value={g.account_id ?? DEFAULT}
                        onChange={(v) =>
                          void change(
                            (r) => r.setMcpAgentAccount(server.id, g.agent_id, v === DEFAULT ? null : v),
                            `${g.name} uses ${items.find((a) => a.id === v)?.name ?? "the default account"}`,
                          )
                        }
                      >
                        <Option value={DEFAULT}>Default{byDefault ? ` (${byDefault.name})` : ""}</Option>
                        {items.map((a) => (
                          <Option key={a.id} value={a.id}>
                            {a.name}
                          </Option>
                        ))}
                      </Dropdown>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </section>
      )}
      {(asked?.kind === "add" || asked?.kind === "again") && (
        <SignInModal
          server={server}
          account={asked.kind === "again" ? asked.account : undefined}
          call={call}
          onClose={() => setAsked(null)}
          onDone={() => {
            say(`Signed in to ${server.display_name}`);
            void refresh();
          }}
        />
      )}
      {asked?.kind === "rename" && (
        <RenameModal
          account={asked.account}
          onClose={() => setAsked(null)}
          save={(name) =>
            change((r) => r.updateMcpAccount(server.id, asked.account.id, { name }), `Renamed to ${name}`)
          }
        />
      )}
      <ConfirmDialog
        danger
        open={leaving !== null}
        onClose={() => setLeaving(null)}
        onConfirm={() =>
          leaving ? change((r) => r.deleteMcpAccount(server.id, leaving.id), `Disconnected ${leaving.name}`) : undefined
        }
        title={`Disconnect ${leaving?.name ?? ""}?`}
        confirmLabel="Disconnect"
      >
        {items.length > 1
          ? "Agents that used it use your default account instead."
          : `Your agents lose ${server.display_name}'s tools until you sign in again.`}
      </ConfirmDialog>
    </>
  );
}
