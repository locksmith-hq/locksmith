// KMS (product id "keys"): the keys Locksmith holds, who may use them, what was done with them, and the rules around them.
// Keys, clients (with their permissions), the activity log and settings live in module-level stores, so every page agrees.
// This is the sample; its keys use only the key types the KMS really makes. With the control plane, ./kms-live.tsx.
// Both draw with the same pieces (./kms-parts.tsx) and filter and page the same way (./kms-view.ts).
import "../settings.css";
import "./kms.css";
import { Empty, Head, Icon, NOW, ago, type PageProps, type Pages } from "../kit";
import { cleanName, keyHref, useKms, viewOf } from "./kms/store";
import { useState } from "react";
import { DEFAULT_SPEC, SPECS, USAGE_LABEL, specInfo, type Spec } from "./kms-live-data";
import {
  KeyType,
  KeyUse,
  KmsStats,
  ListFilters,
  LogView,
  NoMatch,
  RotationCell,
  StatusPill,
  useListFilter,
  usePaging,
} from "./kms-parts";
import { dailyOps, filterKeys, keyFilters, keySummary, rotationOf } from "./kms-view";
import { KeyDetail } from "./kms/KeyDetail";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Button } from "@locksmith-hq/ui/button";
import { PLAN } from "./kms/sample";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../Dropdown";
import { isLive } from "../live";
import { LiveActivity, LiveKeys } from "./kms-live";
import { LiveSettings } from "./kms-live/Settings";
import { LiveClients } from "./kms-live/Clients";
import { Clients } from "./kms/Clients";
import { Settings } from "./kms/Settings";

/** Every key Locksmith holds: a summary, filters, and a page of keys with their type, rotation, use and status. */
function Keys({ say, sub }: PageProps) {
  const kms = useKms(say);
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const [spec, setSpec] = useState<Spec>(DEFAULT_SPEC);
  const close = () => {
    setAdding(false);
    setErr("");
  };
  const f = useListFilter();
  const all = [...kms.keys].sort((x, y) => x.name.localeCompare(y.name)).map(viewOf);
  const shown = filterKeys(all, f.q, f.picks, NOW);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "key");
  if (sub) return <KeyDetail name={decodeURIComponent(sub)} say={say} />;
  const create = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = cleanName(String(fd.get("name")));
    if (!name) return setErr("Give the key a name using letters, numbers or dashes.");
    if (kms.keyBy(name)) return setErr(`A key named ${name} already exists.`);
    kms.createKey(name, spec, kms.cfg.rotation || null);
    setAdding(false);
    setErr("");
    location.hash = keyHref(name);
  };
  const rows: DataTableRow[] = view.rows.map((x) => {
    const k = x.k;
    const used = kms.keyUsed(k);
    const late = rotationOf(x, NOW) === "overdue";
    return {
      id: k.id,
      bad: late,
      name: (
        <a className="mono kms-name" href={keyHref(k.name)}>
          {k.name}
        </a>
      ),
      type: <KeyType spec={k.spec} />,
      rotation: (
        <div className="kms-acts">
          <RotationCell version={k.versions[0]!.n} every={k.every} k={x} now={NOW} />
          {late && (
            <Button variant="outline" size="sm" type="button" onClick={() => kms.rotate(k)}>
              <Icon name="rotate" />
              Rotate now
            </Button>
          )}
        </div>
      ),
      use: (
        <KeyUse
          complete
          days={dailyOps(kms.rows, NOW, 14, k.name)}
          last={ago(used)}
          label={`Operations on ${k.name} per day, last 14 days`}
        />
      ),
      status: <StatusPill status={x.status} deleteAt={k.deleteAt} />,
    };
  });
  return (
    <section className="kms-page">
      <Head title="Keys">
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Create key
        </Button>
      </Head>
      <p className="kms-note">
        <Icon name="lock" />
        <span>
          <b>Key material never leaves Locksmith and cannot be exported.</b> Apps send data in and get the result back.
        </span>
      </p>
      <KmsStats
        summary={keySummary(all, NOW)}
        keysLimit={PLAN.keys}
        operations={PLAN.operations}
        operationsLimit={PLAN.operationsLimit}
        perDay={dailyOps(kms.rows, NOW, 14).map((d) => d.ok + d.refused)}
      />
      {adding && (
        <Modal onClose={close}>
          <form className="contents" onSubmit={create} aria-label="Create key">
            <ModalHeader>
              <ModalTitle>Create a key</ModalTitle>
              <ModalDescription>
                The key is made inside Locksmith. You will never see it. Next, allow a client to use it. The default
                rotation comes from Settings.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Field>
                <FieldLabel required htmlFor="kms-key-name">
                  Name
                </FieldLabel>
                <Input
                  id="kms-key-name"
                  name="name"
                  required
                  autoFocus
                  placeholder="order-data"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <Field>
                <FieldLabel required>Key type</FieldLabel>
                <Dropdown aria-required aria-label="Key type" value={spec} onChange={(x) => setSpec(x as Spec)}>
                  {SPECS.map((x) => (
                    <Option key={x.spec} value={x.spec}>
                      {x.name} · {USAGE_LABEL[x.usage]}
                    </Option>
                  ))}
                </Dropdown>
                <FieldDescription>{specInfo(spec).about}</FieldDescription>
              </Field>
              {err && (
                <p className="kms-warn" role="alert">
                  {err}
                </p>
              )}
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={close}>
                Cancel
              </Button>
              <Button type="submit">Create key</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <ListFilters state={f} filters={keyFilters(all, NOW)} label="Search keys" placeholder="Key name or type" />
      {kms.keys.length === 0 ? (
        <Empty icon="lock">No keys yet. Create one, then allow a client to use it.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="key" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Name" },
                { key: "type", label: "Type" },
                { key: "rotation", label: "Version and rotation" },
                { key: "use", label: "Use, 14 days" },
                { key: "status", label: "Status" },
              ]}
              rows={rows}
            />
          </div>
          {pager}
        </>
      )}
    </section>
  );
}

/** A log of key operations and console changes, filtered and a page at a time. */
function Activity({ say }: PageProps) {
  const kms = useKms(say);
  return (
    <section className="kms-page">
      <Head title="Activity" />
      <LogView rows={kms.rows} now={NOW} links={kms.links} empty={<Empty icon="doc">No key activity yet.</Empty>} />
    </section>
  );
}

// Connected to the control plane, each page reads and changes real keys (./kms-live.tsx); otherwise the sample above.
export const pages: Pages = {
  "keys/keys": (props) => (isLive() ? <LiveKeys {...props} /> : <Keys {...props} />),
  "keys/clients": (props) => (isLive() ? <LiveClients {...props} /> : <Clients {...props} />),
  "keys/activity": (props) => (isLive() ? <LiveActivity {...props} /> : <Activity {...props} />),
  "keys/settings": (props) => (isLive() ? <LiveSettings {...props} /> : <Settings {...props} />),
};
