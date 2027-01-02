// KMS on real data: keys, agents' access to them, the KMS activity log and the plan's KMS usage, from the control
// plane (see ../live.ts). The sample pages in ./kms.tsx keep running on example data; these replace them when the
// console is connected, with the same layout (./kms-parts.tsx). Clients here are the workspace's agents: the KMS gives
// keys to agents only.
//
// Lists filter and page in the browser (./kms-view.ts). The activity log reads the ledger 100 events at a time: the
// pages and filters cover what has been read, and "Show older activity" reads the next 100 from the API's cursor.
import "../settings.css";
import "./kms.css";
import { Empty, Head, Icon, NOW, plural, type PageProps } from "../kit";
import { useScope } from "../scope";
import { useEffect, useState } from "react";
import {
  Failed,
  NAME,
  Older,
  Refused,
  UsageNote,
  deleteAtOf,
  isForbidden,
  keyHref,
  logOf,
  rotationsWith,
  type LiveKey,
  useDefaults,
  useKmsLog,
  useUsage,
  useUses,
  viewOf,
} from "./kms-live/parts";
import { DEFAULT_SPEC, SPECS, USAGE_LABEL, specInfo } from "./kms-live-data";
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
import { dailyOps, filterKeys, keyFilters, keySummary } from "./kms-view";
import { send } from "../live";
import { LiveKeyDetail } from "./kms-live/KeyDetail";
import { projects } from "../data";
import { managesProject } from "../permissions";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Button } from "@locksmith-hq/ui/button";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../Dropdown";

/** Every key the viewer can read, in the project in scope or in every project: a summary, filters and pages. */
export function LiveKeys({ say, sub }: PageProps) {
  const scope = useScope().project;
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [denied, setDenied] = useState(false);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [spec, setSpec] = useState<string>(DEFAULT_SPEC);
  const close = () => {
    if (busy) return;
    setAdding(false);
    setErr("");
  };
  const usage = useUsage();
  const uses = useUses();
  const defaults = useDefaults();
  const f = useListFilter();
  const all = keys.map(viewOf);
  const shown = filterKeys(all, f.q, f.picks, NOW);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks, scope]), "key");

  useEffect(() => {
    if (sub) return;
    send((r) => r.listKmsKeys(scope)).then(
      (ks) => {
        setKeys(ks ?? []);
        setLoaded(true);
      },
      (e: unknown) => {
        if (isForbidden(e)) setDenied(true);
        else setFailed((e as Error).message);
        setLoaded(true);
      },
    );
  }, [scope, sub]);

  if (sub) return <LiveKeyDetail id={decodeURIComponent(sub)} say={say} />;
  if (denied)
    return (
      <Refused title="Keys">
        <b>You cannot see this project&apos;s keys.</b> Ask a project admin for access.
      </Refused>
    );

  // Only who manages a project makes keys in it, so the others are not offered.
  const projectNames = (scope ? [scope] : projects.map((p) => p.id)).filter(managesProject);
  const picked = specInfo(spec);
  const create = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = String(fd.get("name") ?? "").trim();
    const project = String(fd.get("project") ?? projectNames[0] ?? "");
    // 0 is "Manual only": sent as is, since a key made without a rotation takes the workspace's default. Before the
    // defaults are read the field is not shown, and the key takes the default.
    const picked = fd.get("rotation");
    const rotation = picked === null ? undefined : Number(picked) || 0;
    if (!NAME.test(name))
      return setErr("Use 1 to 100 letters, numbers, dots, dashes or underscores, starting with a letter or number.");
    if (!project) return setErr("Create a project first: every key belongs to one.");
    setBusy(true);
    setErr("");
    send((r) =>
      r.createKmsKey(project, { name, spec, ...(rotation === undefined ? {} : { rotation_days: rotation }) }),
    ).then(
      (k) => {
        setBusy(false);
        if (!k) return;
        setKeys((list) => [...list, k].sort((x, y) => x.name.localeCompare(y.name)));
        setAdding(false);
        say(`Created ${k.name}`);
        location.hash = keyHref(k.id);
      },
      (e: Error) => {
        setBusy(false);
        setErr(e.message);
      },
    );
  };
  const rows: DataTableRow[] = view.rows.map((x) => {
    const k = x.k;
    return {
      id: k.id,
      name: (
        <a className="mono kms-name" href={keyHref(k.id)}>
          {k.name}
        </a>
      ),
      project: k.project,
      type: <KeyType spec={k.spec} />,
      rotation: <RotationCell version={k.primary_version} every={k.rotation_days} k={x} now={NOW} />,
      use: (
        <KeyUse
          complete={uses.since <= NOW - 14 * 86_400}
          days={dailyOps(uses.rows, NOW, 14, k.id)}
          last={uses.lastUsed(k.id)}
          label={`Operations on ${k.name} per day, last 14 days`}
        />
      ),
      status: <StatusPill status={x.status} deleteAt={deleteAtOf(k)} />,
    };
  });
  return (
    <section className="kms-page">
      <Head title="Keys">
        {(projectNames.length > 0 || projects.length === 0) && (
          <Button type="button" disabled={projectNames.length === 0} onClick={() => setAdding(true)}>
            <Icon name="plus" />
            Create key
          </Button>
        )}
      </Head>
      <p className="kms-note">
        <Icon name="lock" />
        <span>
          <b>Key material never leaves Locksmith and cannot be exported.</b> Agents send data in and get the result
          back.
        </span>
      </p>
      <UsageNote usage={usage} />
      <Failed message={failed} />
      {loaded && (
        <KmsStats
          summary={keySummary(all, NOW)}
          keysLimit={usage?.keysLimit ?? null}
          operations={usage ? usage.operations : null}
          operationsLimit={usage?.operationsLimit ?? null}
          perDay={dailyOps(uses.rows, NOW, 14).map((d) => d.ok + d.refused)}
        />
      )}
      {adding && (
        <Modal onClose={close}>
          <form className="contents" onSubmit={create} aria-label="Create key">
            <ModalHeader>
              <ModalTitle>Create a key</ModalTitle>
              <ModalDescription>
                The key is made inside Locksmith. You will never see it. Next, give an agent access to it.
                {usage?.keysLimit != null &&
                  ` Your plan allows ${plural(usage.keysLimit, "key")}; you have ${usage.keys}.`}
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
                <FieldLabel required>Project</FieldLabel>
                <Dropdown aria-required name="project" aria-label="Project">
                  {projectNames.map((p) => (
                    <Option key={p}>{p}</Option>
                  ))}
                </Dropdown>
              </Field>
              <Field>
                <FieldLabel required>Key type</FieldLabel>
                <Dropdown aria-required aria-label="Key type" value={spec} onChange={setSpec}>
                  {SPECS.map((s) => (
                    <Option key={s.spec} value={s.spec}>
                      {s.name} · {USAGE_LABEL[s.usage]}
                    </Option>
                  ))}
                </Dropdown>
                <FieldDescription>{picked.about}</FieldDescription>
              </Field>
              <Field>
                <FieldLabel>Rotation</FieldLabel>
                {/* Shown once the defaults are read, so a pick made early is never replaced by them. */}
                {defaults ? (
                  <Dropdown name="rotation" aria-label="Rotation" defaultValue={String(defaults.rotation_days ?? 0)}>
                    {rotationsWith(defaults.rotation_days).map(([n, t]) => (
                      <Option key={n} value={String(n)}>
                        {t}
                      </Option>
                    ))}
                  </Dropdown>
                ) : (
                  <span className="set-fixed">The workspace&apos;s default</span>
                )}
              </Field>
              {err && (
                <p className="kms-warn" role="alert">
                  {err}
                </p>
              )}
            </ModalBody>
            <ModalFooter>
              <Button variant="outline" type="button" onClick={close} disabled={busy}>
                Cancel
              </Button>
              <Button type="submit" disabled={busy}>
                Create key
              </Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      {loaded && keys.length > 0 && (
        <ListFilters
          state={f}
          filters={keyFilters(all, NOW)}
          label="Search keys"
          placeholder="Key name, type or project"
        />
      )}
      {!loaded ? null : keys.length === 0 ? (
        <Empty icon="lock">No keys yet. Create one, then give an agent access to it.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="key" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable
              columns={[
                { key: "name", label: "Name" },
                ...(scope ? [] : [{ key: "project", label: "Project" }]),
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

/** The ledger's KMS events, newest first, filtered and a page at a time over what has been read. */
export function LiveActivity(_: PageProps) {
  const log = useKmsLog();
  const [keys, setKeys] = useState<LiveKey[]>([]);
  const scope = useScope().project;
  useEffect(() => {
    // Names only: a key the viewer cannot read shows by its id.
    send((r) => r.listKmsKeys(scope)).then(
      (ks) => setKeys(ks ?? []),
      () => setKeys([]),
    );
  }, [scope]);
  if (log.denied)
    return (
      <Refused title="Activity">
        <b>You cannot read the audit log.</b> Workspace owners and admins can.
      </Refused>
    );
  const { rows, links } = logOf(log.events, keys);
  return (
    <section className="kms-page">
      <Head title="Activity" />
      <Failed message={log.failed} />
      {log.loaded && (
        <LogView
          rows={rows}
          now={NOW}
          links={links}
          client="Agent"
          empty={<Empty icon="doc">No key activity yet.</Empty>}
          footer={<Older log={log} />}
        />
      )}
    </section>
  );
}
