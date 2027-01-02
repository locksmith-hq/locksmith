/**
 * API keys of users: a user's own on User settings (`MyApiKeys`), and everyone's with the workspace's rules on
 * Administration > API keys (`WorkspaceApiKeys`). A key's text is in the answer that makes it and nowhere else, so it is
 * shown once, in a window that only "I have copied it" closes. The keys of a service account are in
 * `ServiceAccountApi.tsx`, from the same parts.
 */
import {
  apiKeyRules,
  apiKeys,
  createApiKey,
  isLive,
  projectIdOf,
  replaceApiKey,
  setApiKeyRules,
  type ApiKeyRules,
  type ApiKeyRulesChange,
  type ApiKeyView,
} from "./live";
import { Expires, KeyMade, KeyTable, Levels, OVERLAP, Places, accessOf, ago, lasts, messageOf } from "./ApiKeyParts";
import { Pill } from "@locksmith-hq/ui/pill";
import { DAY, Head, Switch, warn } from "./kit";
import { useCallback, useEffect, useState } from "react";
import { withFreshCode } from "./stepUp";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { FormSteps } from "./FormSteps";
import { Input } from "@locksmith-hq/ui/input";
import { TagsInput } from "@locksmith-hq/ui/tags-input";
import { cidrProblem } from "./NewAgent";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Card } from "@locksmith-hq/ui/card";
import { KeyRound } from "lucide-react";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

const sample = (n: number, more: Partial<ApiKeyView>): ApiKeyView => ({
  id: `key_sample${n}`,
  user_id: "sample-tomer",
  name: "laptop scripts",
  prefix: "lsuk_",
  last4: "x7Qa",
  access: { projects: "view", secrets: "change" },
  all_projects: true,
  project_ids: [],
  allowed_cidrs: [],
  state: "active",
  created_at: ago(12),
  expires_at: ago(-78),
  last_used_at: ago(0.1),
  last_used_ip: "203.0.113.7",
  ...more,
});
/** Sample data, for the console without a control plane. */
const SAMPLE: ApiKeyView[] = [
  sample(1, {}),
  sample(2, {
    name: "terraform",
    last4: "m2Kd",
    access: { projects: "change", secrets: "view", audit_log: "view" },
    allowed_cidrs: ["203.0.113.0/24"],
    created_at: ago(85),
    expires_at: ago(-5),
    last_used_at: ago(2),
  }),
  sample(3, {
    name: "old report",
    last4: "9vTe",
    access: { audit_log: "view" },
    state: "expired",
    created_at: ago(120),
    expires_at: ago(30),
    last_used_at: undefined,
    last_used_ip: undefined,
  }),
];
const SAMPLE_RULES: ApiKeyRules = {
  enabled: true,
  max_days: 365,
  max_days_presets: [30, 60, 90, 180, 365],
  outlasting: [
    { max_days: 30, keys: 2 },
    { max_days: 60, keys: 2 },
  ],
  max_per_user: 10,
};

export function State({ k }: { k: ApiKeyView }) {
  if (k.state === "revoked") return <Pill>Revoked</Pill>;
  if (k.state === "expired") return <Pill>Expired</Pill>;
  return k.replaced_by ? <Pill tone="warning">Replaced</Pill> : <Pill tone="live">Active</Pill>;
}

const SAMPLE_KEY = "lsuk_sample_not_a_real_key";

export function ReplaceKey({
  k,
  rules,
  onClose,
}: {
  k: ApiKeyView;
  rules: ApiKeyRules;
  onClose: (replaced: boolean) => void;
}) {
  // As long as the old one had, until another day is picked.
  const had = Math.round((Date.parse(k.expires_at) - Date.parse(k.created_at)) / (DAY * 1000));
  const [days, setDays] = useState(Math.min(Math.max(had, 1), rules.max_days));
  const [hours, setHours] = useState(24);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  if (secret !== null) return <KeyMade name={k.name} secret={secret} onClose={() => onClose(true)} />;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setBusy(true);
    setError(null);
    try {
      setSecret(isLive() ? (await withFreshCode(() => replaceApiKey(k.id, hours, days))).key : SAMPLE_KEY);
    } catch (err) {
      setError(messageOf(err));
    }
    setBusy(false);
  };
  return (
    <Modal onClose={() => !busy && onClose(false)}>
      <form className="contents" aria-label="Replace API key" noValidate onSubmit={(e) => void submit(e)}>
        <ModalHeader>
          <ModalTitle>Replace {k.name}</ModalTitle>
          <ModalDescription>Makes a new key with the same access.</ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <Expires days={days} onChange={setDays} rules={rules} />
          <Field data-invalid={!!error}>
            <FieldLabel id="api-key-overlap">The old key works for</FieldLabel>
            <ToggleGroup
              type="single"
              value={String(hours)}
              onValueChange={(v) => v && setHours(Number(v))}
              aria-labelledby="api-key-overlap"
              className="w-full"
            >
              {OVERLAP.map(([h, label]) => (
                <ToggleGroupItem key={h} value={String(h)} className="flex-1 px-2">
                  {label}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
            {error ? (
              <FieldError>{error}</FieldError>
            ) : (
              <FieldDescription>Time to put the new key everywhere the old one is used.</FieldDescription>
            )}
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" disabled={busy} onClick={() => onClose(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "Replacing…" : "Replace key"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function NewApiKey({ rules, onClose }: { rules: ApiKeyRules; onClose: (made: boolean) => void }) {
  const [name, setName] = useState("");
  const [days, setDays] = useState(Math.min(90, rules.max_days));
  const [cidrs, setCidrs] = useState<string[]>([]);
  const [everywhere, setEverywhere] = useState(true);
  const [chosen, setChosen] = useState<string[]>([]);
  const [levels, setLevels] = useState<Record<string, string>>({ projects: "view", secrets: "view" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const trimmed = name.trim();
  if (secret !== null) return <KeyMade name={trimmed} secret={secret} onClose={() => onClose(true)} />;

  const access = accessOf(levels, everywhere);
  const someAccess = Object.keys(access).length > 0;
  const somewhere = everywhere || chosen.length > 0;
  const create = async () => {
    setBusy(true);
    setError(null);
    try {
      const made = isLive()
        ? await withFreshCode(() =>
            createApiKey({
              name: trimmed,
              access,
              all_projects: everywhere,
              project_ids: everywhere ? [] : chosen.flatMap((p) => projectIdOf(p) ?? []),
              allowed_cidrs: cidrs,
              expires_in_days: days,
            }),
          )
        : { key: SAMPLE_KEY };
      setSecret(made.key);
    } catch (e) {
      setError(messageOf(e));
    }
    setBusy(false);
  };
  return (
    <Modal onClose={() => !busy && onClose(false)} wide>
      <FormSteps
        label="New API key"
        header={
          <>
            <ModalTitle>New API key</ModalTitle>
            <ModalDescription>
              For your own scripts and tools. It acts as you, never does more than you may, and never reads a secret's
              value.
            </ModalDescription>
          </>
        }
        submit="Create key"
        busy={busy}
        busyLabel="Creating…"
        error={error}
        onSubmit={() => void create()}
        steps={[
          {
            name: "Details",
            check: () => !!trimmed,
            body: (tried) => (
              <>
                <Field data-invalid={tried && !trimmed}>
                  <FieldLabel required htmlFor="api-key-name">
                    Name
                  </FieldLabel>
                  <Input
                    id="api-key-name"
                    value={name}
                    autoFocus
                    aria-required
                    maxLength={100}
                    autoComplete="off"
                    placeholder="Backup script on my laptop"
                    aria-invalid={tried && !trimmed}
                    onChange={(e) => setName(e.target.value)}
                  />
                  {tried && !trimmed && <FieldError>Give the key a name.</FieldError>}
                </Field>
                <Expires days={days} onChange={setDays} rules={rules} />
                <TagsInput
                  label="IP allow-list"
                  value={cidrs}
                  onChange={setCidrs}
                  mono
                  placeholder="203.0.113.0/24"
                  validate={(v) => (cidrs.length >= 20 ? "At most 20 addresses or ranges." : cidrProblem(v))}
                  help="The key works only from these addresses or ranges. Leave empty to allow any."
                />
              </>
            ),
          },
          {
            name: "Projects",
            check: () => somewhere,
            body: (tried) => (
              <Places
                everywhere={everywhere}
                setEverywhere={setEverywhere}
                chosen={chosen}
                setChosen={setChosen}
                missing={tried && !somewhere}
                all={["All my projects", "Every project you can open, new ones included."]}
              />
            ),
          },
          {
            name: "Access",
            check: () => someAccess,
            body: (tried) => (
              <Levels
                label="What the key may do"
                everywhere={everywhere}
                levels={levels}
                setLevels={setLevels}
                missing={tried && !someAccess}
              />
            ),
          },
        ]}
      />
    </Modal>
  );
}

/** The list and the workspace's rules, read together; `absent` on an API older than this console. */
function useKeys(all: boolean) {
  const live = isLive();
  const [items, setItems] = useState<ApiKeyView[] | null>(live ? null : SAMPLE);
  const [rules, setRules] = useState<ApiKeyRules | null>(live ? null : SAMPLE_RULES);
  const [next, setNext] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [absent, setAbsent] = useState(false);
  const load = useCallback(() => {
    if (!live) return;
    setFailed(null);
    Promise.all([apiKeys(all, null), apiKeyRules()]).then(
      ([page, r]) => {
        setItems(page.items);
        setNext(page.next);
        setRules(r);
      },
      (e: unknown) => {
        if ((e as { status?: number }).status === 404) setAbsent(true);
        else setFailed(messageOf(e));
      },
    );
  }, [live, all]);
  useEffect(load, [load]);
  const more = () => {
    if (next === null) return;
    apiKeys(all, next).then(
      (page) => {
        setItems((had) => [...(had ?? []), ...page.items]);
        setNext(page.next);
      },
      (e: unknown) => warn(messageOf(e)),
    );
  };
  const revoked = (id: string) =>
    setItems((had) => (had ?? []).map((k) => (k.id === id ? { ...k, state: "revoked" } : k)));
  return { items, rules, setRules, next, more, failed, absent, load, revoked };
}

export const Failed = ({ what = "API keys", why, retry }: { what?: string; why: string; retry: () => void }) => (
  <EmptyState
    kind="error"
    size="compact"
    title={`The ${what} did not load`}
    action={
      <Button variant="outline" type="button" onClick={retry}>
        Try again
      </Button>
    }
  >
    {why}
  </EmptyState>
);
export const More = ({ next, more }: { next: string | null; more: () => void }) =>
  next !== null && (
    <Button variant="outline" size="sm" type="button" className="mt-3" onClick={more}>
      Show more
    </Button>
  );

/** User settings > API keys: the signed-in user's keys in the workspace on screen. */
export function MyApiKeys({ say }: { say: (note: string) => void }) {
  const { items, rules, next, more, failed, absent, load, revoked } = useKeys(false);
  const [making, setMaking] = useState(false);
  if (absent) return null;
  const off = rules !== null && !rules.enabled;
  return (
    <Card variant="panel" className="panel block mb-4" role="region" aria-labelledby="my-api-keys">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 id="my-api-keys">API keys</h2>
          <p className="text-muted-foreground">
            {off
              ? "API keys of users are turned off in this workspace. Yours do not work until an admin turns them on."
              : "For scripts and tools that call the Locksmith API as you, in this workspace."}
          </p>
        </div>
        {rules?.enabled && (
          <Button variant="outline" type="button" onClick={() => setMaking(true)}>
            New API key
          </Button>
        )}
      </div>
      <div className="mt-3">
        {failed !== null ? (
          <Failed why={failed} retry={load} />
        ) : (
          <>
            <KeyTable
              items={items}
              rules={rules}
              onRevoked={revoked}
              onReplaced={load}
              say={say}
              empty={<EmptyState kind="no-results" title="You have no API keys" />}
            />
            <More next={next} more={more} />
          </>
        )}
      </div>
      {making && rules && (
        <NewApiKey
          rules={rules}
          onClose={(made) => {
            setMaking(false);
            if (made) load();
          }}
        />
      )}
    </Card>
  );
}

/** What a shorter limit does to the keys that outlast it: the admin says, because ending them sooner can stop a script. */
function ShorterLimit({
  days,
  keys,
  busy,
  onSave,
  onClose,
}: {
  days: number;
  keys: number;
  busy: boolean;
  onSave: (shorten: boolean) => void;
  onClose: () => void;
}) {
  const [shorten, setShorten] = useState(false);
  return (
    <Modal onClose={() => !busy && onClose()}>
      <form
        className="contents"
        aria-label="Shorter expiry"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          onSave(shorten);
        }}
      >
        <ModalHeader>
          <ModalTitle>New keys last at most {lasts(days)}</ModalTitle>
          <ModalDescription>
            {keys === 1 ? "1 key lasts longer than that." : `${keys} keys last longer than that.`}
          </ModalDescription>
        </ModalHeader>
        <ModalBody>
          <Field>
            <FieldLabel id="api-key-existing">Existing keys</FieldLabel>
            <ToggleGroup
              type="single"
              value={shorten ? "shorten" : "keep"}
              onValueChange={(v) => v && setShorten(v === "shorten")}
              aria-labelledby="api-key-existing"
              className="w-full"
            >
              <ToggleGroupItem value="keep" className="flex-1">
                Keep their dates
              </ToggleGroupItem>
              <ToggleGroupItem value="shorten" className="flex-1">
                Shorten them
              </ToggleGroupItem>
            </ToggleGroup>
            <FieldDescription>
              {shorten
                ? `They end ${lasts(days)} after they were made, but no sooner than 7 days from now. Their users get an email.`
                : "They work until their own expiration date. A key that is replaced gets the new limit."}
            </FieldDescription>
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

/** Administration > API keys: every user's keys and the workspace's rules for them. */
export function WorkspaceApiKeys({ say }: { say: (note: string) => void }) {
  const { items, rules, setRules, next, more, failed, absent, load, revoked } = useKeys(true);
  const [stopping, setStopping] = useState(false);
  const [saving, setSaving] = useState(false);
  /** A shorter limit that waits for what to do with the keys that outlast it. */
  const [shorter, setShorter] = useState<{ days: number; keys: number } | null>(null);
  const limit = (days: number) => {
    const keys = rules?.outlasting.find((o) => o.max_days === days)?.keys ?? 0;
    if (rules && days < rules.max_days && keys > 0) setShorter({ days, keys });
    else void save({ max_days: days }, `New keys last at most ${lasts(days)}`);
  };
  const save = async (change: ApiKeyRulesChange, note: string) => {
    setStopping(false);
    setSaving(true);
    try {
      const now = isLive()
        ? await withFreshCode(() => setApiKeyRules(change))
        : { ...(rules ?? SAMPLE_RULES), ...change };
      setRules(now);
      setShorter(null);
      if (change.shorten_existing) load();
      say(note);
    } catch (e) {
      warn(messageOf(e));
    }
    setSaving(false);
  };
  return (
    <section>
      <Head title="API keys" />
      {absent ? (
        <EmptyState size="compact" icon={<KeyRound />} title="API keys are not on this server">
          Update the server to use them.
        </EmptyState>
      ) : failed !== null ? (
        <Failed why={failed} retry={load} />
      ) : (
        <>
          <Card variant="panel" className="panel block mb-4" role="region" aria-label="Rules for API keys">
            <SettingRow
              title="API keys of users"
              about="Users can make keys that call the Locksmith API as them. Off stops every key until it is on again."
            >
              <Switch
                label="Let users have API keys"
                checked={rules?.enabled ?? false}
                disabled={rules === null || saving}
                onChange={(on) => (on ? void save({ enabled: true }, "API keys are on") : setStopping(true))}
              />
            </SettingRow>
            <SettingRow title="Longest expiry" about="The longest a new key may last.">
              <Select
                value={rules ? String(rules.max_days) : ""}
                disabled={rules === null || saving}
                onValueChange={(v) => limit(Number(v))}
              >
                <SelectTrigger aria-label="Longest expiry" className="w-[130px]">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(rules?.max_days_presets ?? []).map((d) => (
                    <SelectItem key={d} value={String(d)}>
                      {lasts(d)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </SettingRow>
          </Card>
          <KeyTable
            whose="users"
            items={items}
            onRevoked={revoked}
            say={say}
            empty={
              <EmptyState size="compact" icon={<KeyRound />} title="No API keys yet">
                Users make their own under User settings.
              </EmptyState>
            }
          />
          <More next={next} more={more} />
        </>
      )}
      <ConfirmDialog
        danger
        open={stopping}
        onClose={() => setStopping(false)}
        onConfirm={() => save({ enabled: false }, "API keys are off")}
        title="Turn off API keys?"
        confirmLabel="Turn off"
      >
        Every user's key stops working immediately, and no new one can be made. Turning this on again brings back the
        keys that have not ended.
      </ConfirmDialog>
      {shorter && (
        <ShorterLimit
          {...shorter}
          busy={saving}
          onClose={() => setShorter(null)}
          onSave={(shorten) =>
            void save(
              { max_days: shorter.days, shorten_existing: shorten },
              `New keys last at most ${lasts(shorter.days)}`,
            )
          }
        />
      )}
    </section>
  );
}
