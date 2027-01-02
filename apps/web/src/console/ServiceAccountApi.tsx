/**
 * What a service account may do in the API (`ServiceAccountAccess`) and the API keys it signs in with
 * (`ServiceAccountKeys`), as two sections of the account's page. The access is the account's: all its keys
 * have it, and so does a job that signs in through one of its OIDC trusts.
 */
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { useCallback, useEffect, useId, useState, type ReactNode } from "react";
import { Failed, More } from "./ApiKeys";
import { accessOf, accessText, Expires, KeyMade, KeyTable, Levels, messageOf, Places, placesText } from "./ApiKeyParts";
import { FormSteps } from "./FormSteps";
import { Empty, Icon, warn } from "./kit";
import {
  type ApiKeyRules,
  type ApiKeyView,
  createServiceAccountKey,
  isLive,
  projectIdOf,
  projectNameOf,
  type ServiceAccountAccessView,
  serviceAccountAccess,
  serviceAccountKeys,
  setServiceAccountAccess,
} from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { cidrProblem } from "./NewAgent";
import { withFreshCode } from "./stepUp";

/** A service account's keys last a year at most, whatever the workspace's limit for users' keys is. */
const RULES: ApiKeyRules = {
  enabled: true,
  max_days: 365,
  max_days_presets: [30, 60, 90, 180, 365],
  max_per_user: 10,
  outlasting: [],
};
const SAMPLE_ACCESS: ServiceAccountAccessView = {
  access: { projects: "view", secrets: "change" },
  all_projects: true,
  project_ids: [],
  production: false,
  manage_agents: false,
};
const NO_ACCESS: ServiceAccountAccessView = { ...SAMPLE_ACCESS, access: {}, all_projects: false };
/** Sample data: the first sample account has a key and access, any other one is new. */
const SAMPLE_ACCOUNT = "svc_shop";
const fromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
const sampleKeys = (): ApiKeyView[] => [
  {
    id: "key_sample_account",
    service_account_id: SAMPLE_ACCOUNT,
    name: "Release server",
    prefix: "lssk_",
    last4: "x7Qa",
    access: SAMPLE_ACCESS.access,
    all_projects: true,
    project_ids: [],
    allowed_cidrs: ["203.0.113.0/24"],
    state: "active",
    created_at: fromNow(-18),
    expires_at: fromNow(347),
    last_used_at: fromNow(-0.1),
  },
];
interface Account {
  id: string;
  name: string;
}

/** One section of the page: its heading, its one action and what it shows. */
function Section({ title, action, children }: { title: string; action: ReactNode; children: ReactNode }) {
  const id = useId();
  return (
    <section className="mt-8" aria-labelledby={id}>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 id={id} className="m-0 text-base font-semibold">
          {title}
        </h2>
        {action}
      </div>
      {children}
    </section>
  );
}

/** The API access of `account`, with the form that changes it. */
export function ServiceAccountAccess({ account, say }: { account: Account; say: (note: string) => void }) {
  const live = isLive();
  const [access, setAccess] = useState<ServiceAccountAccessView | null>(
    live ? null : account.id === SAMPLE_ACCOUNT ? SAMPLE_ACCESS : NO_ACCESS,
  );
  const [failed, setFailed] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const load = useCallback(() => {
    if (!live) return;
    setFailed(null);
    serviceAccountAccess(account.id).then(setAccess, (e: unknown) => setFailed(messageOf(e)));
  }, [live, account.id]);
  useEffect(load, [load]);
  const none = access !== null && Object.keys(access.access).length === 0;
  return (
    <Section
      title="API access"
      action={
        access && (
          <Button variant="outline" size="sm" type="button" onClick={() => setEditing(true)}>
            Change access
          </Button>
        )
      }
    >
      {failed !== null ? (
        <Failed what="access" why={failed} retry={load} />
      ) : access === null ? (
        <Spinner />
      ) : none ? (
        <Empty icon="shield">
          <b>No API access.</b> Its API keys and signed-in jobs can manage nothing until you give it access.
        </Empty>
      ) : (
        <>
          <div>{accessText(access)}</div>
          <div className="text-muted-foreground text-xs">
            {placesText(access)}
            {access.production ? ", production included" : ", without changes in production"}
            {access.manage_agents && ". Manages agents and gives access"}
          </div>
        </>
      )}
      {editing && access && (
        <ChangeAccess
          account={account}
          had={access}
          onClose={(now) => {
            setEditing(false);
            if (!now) return;
            setAccess(now);
            say(`The access of ${account.name} is changed`);
          }}
        />
      )}
    </Section>
  );
}

function ChangeAccess({
  account,
  had,
  onClose,
}: {
  account: Account;
  had: ServiceAccountAccessView;
  onClose: (now: ServiceAccountAccessView | null) => void;
}) {
  // A new account has no access and no projects: the form starts it with all of them. One that has access and no
  // projects was limited to projects that are now deleted, so its admin chooses again.
  const isNew = Object.keys(had.access).length === 0 && had.project_ids.length === 0;
  const [everywhere, setEverywhere] = useState(had.all_projects || isNew);
  const [chosen, setChosen] = useState(() => had.project_ids.flatMap((id) => projectNameOf(id) ?? []));
  // Projects this console does not know, such as one made since it loaded, stay: leaving them out would take them
  // away unseen.
  const unseen = had.project_ids.filter((id) => projectNameOf(id) === undefined);
  const [production, setProduction] = useState(had.production);
  const [levels, setLevels] = useState(had.access);
  const [manages, setManages] = useState(had.manage_agents);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const access = accessOf(levels, everywhere);
  const mayManage = everywhere && access.agent_access === "change";
  const somewhere = everywhere || chosen.length + unseen.length > 0;
  const save = async () => {
    setBusy(true);
    setError(null);
    const next: ServiceAccountAccessView = {
      access,
      all_projects: everywhere,
      project_ids: everywhere ? [] : [...unseen, ...chosen.flatMap((p) => projectIdOf(p) ?? [])],
      production,
      manage_agents: mayManage && manages,
    };
    try {
      onClose(isLive() ? await withFreshCode(() => setServiceAccountAccess(account.id, next)) : next);
      return;
    } catch (e) {
      setError(messageOf(e));
    }
    setBusy(false);
  };
  return (
    <Modal onClose={() => !busy && onClose(null)} wide>
      <FormSteps
        editing
        label="Change API access"
        header={
          <>
            <ModalTitle>API access of {account.name}</ModalTitle>
            <ModalDescription>
              Its API keys and signed-in jobs have this access from their next request. To let it read a secret's value,
              give it secrets on its page.
            </ModalDescription>
          </>
        }
        submit="Save access"
        busy={busy}
        busyLabel="Saving…"
        error={error}
        onSubmit={() => void save()}
        steps={[
          {
            name: "Projects",
            check: () => somewhere,
            body: (tried) => (
              <>
                <Places
                  everywhere={everywhere}
                  setEverywhere={setEverywhere}
                  chosen={chosen}
                  setChosen={setChosen}
                  missing={tried && !somewhere}
                  all={["All projects", "Every project of the workspace, new ones included."]}
                />
                <Field>
                  <label className="flex items-center gap-2 text-sm">
                    <Checkbox checked={production} onCheckedChange={(on) => setProduction(on === true)} />
                    Change production and restricted secrets
                  </label>
                  <FieldDescription>Where a change needs approval, it waits until a user approves it.</FieldDescription>
                </Field>
              </>
            ),
          },
          {
            name: "Access",
            check: () => true,
            body: () => (
              <>
                <Levels
                  label="What the service account may do"
                  everywhere={everywhere}
                  levels={levels}
                  setLevels={setLevels}
                />
                {mayManage && (
                  <Field>
                    <label className="flex items-center gap-2 text-sm">
                      <Checkbox checked={manages} onCheckedChange={(on) => setManages(on === true)} />
                      Manage agents and give access
                    </label>
                    <FieldDescription>Agent identities only, never the agents your users connected.</FieldDescription>
                  </Field>
                )}
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}

/** The API keys of `account`. */
export function ServiceAccountKeys({ account, say }: { account: Account; say: (note: string) => void }) {
  const live = isLive();
  const [items, setItems] = useState<ApiKeyView[] | null>(
    live ? null : account.id === SAMPLE_ACCOUNT ? sampleKeys() : [],
  );
  const [next, setNext] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [making, setMaking] = useState(false);
  const load = useCallback(() => {
    if (!live) return;
    setFailed(null);
    serviceAccountKeys(account.id, null).then(
      (page) => {
        setItems(page.items);
        setNext(page.next);
      },
      (e: unknown) => setFailed(messageOf(e)),
    );
  }, [live, account.id]);
  useEffect(load, [load]);
  const more = () => {
    serviceAccountKeys(account.id, next).then(
      (page) => {
        setItems((had) => [...(had ?? []), ...page.items]);
        setNext(page.next);
      },
      (e: unknown) => warn(messageOf(e)),
    );
  };
  return (
    <Section
      title="API keys"
      action={
        <Button variant="outline" size="sm" type="button" onClick={() => setMaking(true)}>
          <Icon name="plus" />
          New API key
        </Button>
      }
    >
      {failed !== null ? (
        <Failed why={failed} retry={load} />
      ) : items?.length === 0 ? (
        <Empty icon="key">
          <b>No API keys.</b> Create one for a server or a CI service that cannot use an OIDC trust.
        </Empty>
      ) : (
        <>
          <KeyTable
            whose="account"
            items={items}
            rules={RULES}
            onRevoked={(id) =>
              setItems((had) => (had ?? []).map((k) => (k.id === id ? { ...k, state: "revoked" } : k)))
            }
            onReplaced={load}
            say={say}
            empty={null}
          />
          <More next={next} more={more} />
        </>
      )}
      {making && (
        <NewKey
          account={account}
          onClose={(made) => {
            setMaking(false);
            if (made) load();
          }}
        />
      )}
    </Section>
  );
}

function NewKey({ account, onClose }: { account: Account; onClose: (made: boolean) => void }) {
  const [name, setName] = useState("");
  const [days, setDays] = useState(RULES.max_days);
  const [cidrs, setCidrs] = useState<string[]>([]);
  const [production, setProduction] = useState(false);
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const id = useId();
  const trimmed = name.trim();
  if (secret !== null) return <KeyMade name={trimmed} secret={secret} reads onClose={() => onClose(true)} />;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setTried(true);
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    const input = { name: trimmed, allowed_cidrs: cidrs, expires_in_days: days, reads_production: production };
    try {
      setSecret(
        isLive()
          ? (await withFreshCode(() => createServiceAccountKey(account.id, input))).key
          : "lssk_sample_not_a_real_key",
      );
    } catch (err) {
      setError(messageOf(err));
    }
    setBusy(false);
  };
  const nameless = tried && !trimmed;
  return (
    <Modal onClose={() => !busy && onClose(false)}>
      <form className="contents" aria-label="New service account API key" noValidate onSubmit={(e) => void submit(e)}>
        <ModalHeader>
          <ModalTitle>New API key for {account.name}</ModalTitle>
          <ModalDescription>
            It has the API access of the service account and reads the secrets given to it.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <Field data-invalid={nameless}>
            <FieldLabel required htmlFor={id}>
              Name
            </FieldLabel>
            <Input
              id={id}
              value={name}
              autoFocus
              aria-required
              maxLength={100}
              autoComplete="off"
              placeholder="Deploy pipeline"
              aria-invalid={nameless}
              onChange={(e) => setName(e.target.value)}
            />
            {nameless && <FieldError>Give the key a name.</FieldError>}
          </Field>
          <Expires days={days} onChange={setDays} rules={RULES} />
          <TagsInput
            label="IP allow-list"
            value={cidrs}
            onChange={setCidrs}
            mono
            placeholder="203.0.113.0/24"
            validate={(v) => (cidrs.length >= 20 ? "At most 20 addresses or ranges." : cidrProblem(v))}
            help="The key works only from these addresses or ranges. Leave empty to allow any."
          />
          <Field>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={production} onCheckedChange={(on) => setProduction(on === true)} />
              Read production secrets
            </label>
            <FieldDescription>
              A copied key works anywhere, so set the IP allow-list too. An OIDC trust is safer where the platform has
              one.
            </FieldDescription>
          </Field>
          {error && <FieldError>{error}</FieldError>}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" disabled={busy} onClick={() => onClose(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "Creating…" : "Create key"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
