// The sample as the pages read and change it.
import { DAY, NOW, createStore, plural } from "../../kit";
import { CFG, CLIENTS, KEYS, KIND_ICON, LOG, type Client, type Entry, type Key, type Kind } from "./sample";
import { clientHref, type KeyStatus, type KeyView } from "../kms-view";
import { opLabel, type LogRow, type Op, type Spec } from "../kms-live-data";
import type { LogLinks } from "../kms-parts";

const useKeys = createStore(KEYS);
const useClients = createStore(CLIENTS);
const useLog = createStore(LOG);
const useCfg = createStore(CFG);

export const days = (n: number) => plural(n, "day");
const every = (n: number | null) => (n ? `Every ${days(n)}` : "Manual");
const statusOf = (k: Key): KeyStatus => (k.deleteAt ? "pending_deletion" : k.enabled ? "enabled" : "disabled");
/** What the shared lists and summary read of a key. */
export const viewOf = (k: Key): KeyView & { k: Key } => ({
  name: k.name,
  spec: k.spec,
  status: statusOf(k),
  due: k.every ? k.versions[0]!.created + k.every * DAY : null,
  k,
});
/** A sample log line as the shared log's row; a key's id is its name here. */
const rowOf = (x: Entry, i: number): LogRow =>
  x.kind === "op"
    ? {
        id: `s${i}`,
        at: x.at,
        by: "agent",
        who: x.client,
        action: opLabel(x.op!),
        op: x.op!,
        keyId: x.key,
        key: x.key,
        version: x.ver!,
        result: x.why ? "denied" : "ok",
        ...(x.why ? { why: x.why } : {}),
      }
    : { id: `s${i}`, at: x.at, by: "person", who: "You", action: x.text ?? "", keyId: x.key, key: x.key, result: "ok" };
export const keyHref = (n: string) => `#/app/keys/keys/${encodeURIComponent(n)}`;
export const cleanName = (s: string) =>
  s
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-");
export const keysOf = (c: Client) => Object.values(c.perms).filter((o) => o.length).length;

/** All shared data plus every action that changes it. Each action also writes the Activity log and shows a note. */
export function useKms(say: (n: string) => void) {
  const [keys, setKeys] = useKeys();
  const [clients, setClients] = useClients();
  const [log, setLog] = useLog();
  const [cfg, setCfg] = useCfg();
  const push = (x: Omit<Entry, "at">) => setLog((l) => [{ ...x, at: NOW }, ...l]);
  const admin = (text: string, key = "", about?: string) => {
    push({ kind: "admin", client: "You", text, key, about });
    say(text);
  };
  const patch = (name: string, f: (k: Key) => Key) => setKeys((ks) => ks.map((k) => (k.name === name ? f(k) : k)));
  const keyBy = (n: string) => keys.find((k) => k.name === n);
  const clientBy = (n: string) => clients.find((c) => c.name === n);
  const lastUsed = (match: (x: Entry) => boolean) => log.find((x) => x.kind === "op" && !x.why && match(x))?.at ?? null;
  const rows = log.map(rowOf);
  const links: LogLinks = {
    key: (r) => (r.key && keyBy(r.key) ? keyHref(r.key) : null),
    client: (who) => (clientBy(who) ? clientHref(who) : null),
  };
  return {
    keys,
    clients,
    log,
    rows,
    links,
    cfg,
    setCfg,
    keyBy,
    clientBy,
    admin,
    keyUsed: (k: Key) => lastUsed((x) => x.key === k.name),
    clientUsed: (c: Client) => lastUsed((x) => x.client === c.name),
    keyLink: (n: string) =>
      keyBy(n) ? (
        <a className="mono" href={keyHref(n)}>
          {n}
        </a>
      ) : (
        <span className="mono">{n}</span>
      ),
    rotate(k: Key) {
      const n = k.versions[0]!.n + 1;
      patch(k.name, (x) => ({ ...x, versions: [{ n, created: NOW }, ...x.versions] }));
      admin(`Rotated ${k.name} to version ${n}`, k.name);
    },
    setEnabled(k: Key, on: boolean) {
      patch(k.name, (x) => ({ ...x, enabled: on, deleteAt: on ? null : x.deleteAt }));
      admin(
        on ? (k.deleteAt ? `Enabled ${k.name} and cancelled its deletion` : `Enabled ${k.name}`) : `Disabled ${k.name}`,
        k.name,
      );
    },
    scheduleDelete(k: Key) {
      patch(k.name, (x) => ({ ...x, enabled: false, deleteAt: NOW + cfg.wait * DAY }));
      admin(`Scheduled ${k.name} for deletion in ${days(cfg.wait)}`, k.name);
    },
    cancelDelete(k: Key) {
      patch(k.name, (x) => ({ ...x, deleteAt: null }));
      admin(`Cancelled deletion of ${k.name}. It stays disabled until you enable it.`, k.name);
    },
    setEvery(k: Key, n: number | null) {
      patch(k.name, (x) => ({ ...x, every: n }));
      admin(`Changed rotation of ${k.name} to ${every(n).toLowerCase()}`, k.name);
    },
    createKey(name: string, spec: Spec, rot: number | null) {
      setKeys((ks) => [
        {
          id: `key_${(0x4e00 + ks.length * 37).toString(16)}`,
          name,
          spec,
          versions: [{ n: 1, created: NOW }],
          every: rot,
          enabled: true,
          deleteAt: null,
        },
        ...ks,
      ]);
      admin(`Created ${name}`, name);
    },
    setPerm(c: string, key: string, op: Op, on: boolean) {
      setClients((rs) =>
        rs.map((r) =>
          r.name !== c
            ? r
            : {
                ...r,
                perms: {
                  ...r.perms,
                  [key]: on
                    ? [...(r.perms[key] ?? []).filter((o) => o !== op), op]
                    : (r.perms[key] ?? []).filter((o) => o !== op),
                },
              },
        ),
      );
      admin(`${on ? "Allowed" : "Blocked"} ${op} on ${key} for ${c}`, key, c);
    },
    addClient(name: string, kind: Kind) {
      setClients((rs) => [...rs, { name, kind, about: "Added just now", icon: KIND_ICON[kind], perms: {} }]);
      admin(`Added client ${name}. It can use no keys yet.`, "", name);
    },
    removeClient(name: string) {
      setClients((rs) => rs.filter((r) => r.name !== name));
      admin(`Removed client ${name}`, "", name);
    },
  };
}
