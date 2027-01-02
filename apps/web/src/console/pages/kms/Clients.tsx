// Who uses keys, on sample data.
import { cleanName, keysOf, useKms } from "./store";
import { useState } from "react";
import { NotFound } from "./parts";
import { Crumbs, DAY, Empty, Head, Icon, NOW, When, ago, plural, type PageProps } from "../../kit";
import { AccessGrid, HazardPanel, ListFilters, NoMatch, type GridRow, useListFilter, usePaging } from "../kms-parts";
import { USAGE_LABEL, opLabel, orderOps, specInfo, specOps, type Op } from "../kms-live-data";
import { DISABLED, type Entry, type Kind } from "./sample";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";
import { Badge } from "@locksmith-hq/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { clientColumns, clientFilters, clientHref, filterClients } from "../kms-view";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../../Modal";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../../Dropdown";

/** One client: what it may do with each key, what it was refused and how to fix that, and removing it. */
function ClientDetail({ name, say }: { name: string; say: (n: string) => void }) {
  const kms = useKms(say);
  const [removing, setRemoving] = useState(false);
  const c = kms.clientBy(name);
  const back = "#/app/keys/clients";
  if (!c) return <NotFound what="client" list="Clients" href={back} name={name} />;
  const count = keysOf(c);
  const denied = kms.log.filter((x) => x.kind === "op" && x.client === c.name && x.why).slice(0, 8);
  const uses = kms.log.filter((x) => x.kind === "op" && x.client === c.name && !x.why && x.at > NOW - 14 * DAY).length;
  const live = kms.keys.filter((k) => !k.deleteAt);
  const grid: GridRow[] = live.map((k) => ({
    id: k.name,
    label: (
      <>
        {kms.keyLink(k.name)}
        {!k.enabled && <span className="text-muted-foreground"> (disabled)</span>}
      </>
    ),
    search: `${k.name} ${specInfo(k.spec).name}`,
    supports: specOps(k.spec),
    granted: c.perms[k.name] ?? [],
    naTitle: `${k.name} is for ${USAGE_LABEL[specInfo(k.spec).usage].toLowerCase()}`,
    aria: (o) => `${c.name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
  }));
  /** What would let this refused request through now, as a button, or a word when it already would pass. */
  const fix = (x: Entry) => {
    const k = kms.keyBy(x.key);
    if (!k || !x.op) return <span className="text-muted-foreground">Key no longer exists</span>;
    if (x.why === DISABLED)
      return k.deleteAt ? (
        <Button variant="outline" size="sm" type="button" onClick={() => kms.cancelDelete(k)}>
          Cancel deletion of {k.name}
        </Button>
      ) : !k.enabled ? (
        <Button variant="outline" size="sm" type="button" onClick={() => kms.setEnabled(k, true)}>
          Enable {k.name}
        </Button>
      ) : (
        <span className="text-muted-foreground">Fixed: key is enabled</span>
      );
    if (!specOps(k.spec).includes(x.op))
      return (
        <span className="text-muted-foreground">
          {k.name} cannot {opLabel(x.op).toLowerCase()}
        </span>
      );
    return c.perms[k.name]?.includes(x.op) ? (
      <span className="text-muted-foreground">Fixed: allowed</span>
    ) : (
      <Button variant="outline" size="sm" type="button" onClick={() => kms.setPerm(c.name, k.name, x.op!, true)}>
        Allow {opLabel(x.op).toLowerCase()} on {k.name}
      </Button>
    );
  };
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Clients", back], [c.name]]} />
        <Head title={c.name} />
      </div>
      <Card variant="panel" className="panel block kms-about">
        <h2>About</h2>
        {c.about && <p className="kms-about-text">{c.about}</p>}
        <Facts
          items={[
            { label: "Kind", value: <Badge variant="secondary">{c.kind}</Badge> },
            { label: "Keys it may use", value: count ? plural(count, "key") : "None" },
            { label: "Last used", value: ago(kms.clientUsed(c)) },
            { label: "Operations, 14 days", value: uses.toLocaleString() },
          ]}
        />
      </Card>
      <Card variant="panel" className="panel block">
        <h2>What it may do</h2>
        <p className="text-muted-foreground">Tick an operation to allow it. This is the same setting as on each key.</p>
        <AccessGrid
          rows={grid}
          cols={orderOps(live.flatMap((k) => specOps(k.spec)))}
          head="Key"
          caption={`Operations ${c.name} may do, per key`}
          noun="key"
          onToggle={(r, o, on) => kms.setPerm(c.name, r.id, o as Op, on)}
        />
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-refused">
        <h2 id="kms-refused">Refused requests</h2>
        {denied.length === 0 ? (
          <Empty icon="shield">No requests from {c.name} have been refused.</Empty>
        ) : (
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Request</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Fix</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {denied.map((x, i) => (
                  <TableRow key={`${x.at}-${i}`}>
                    <TableCell className="text-muted-foreground">
                      <When at={x.at} />
                    </TableCell>
                    <TableCell>
                      {opLabel(x.op!)} {kms.keyLink(x.key)}
                    </TableCell>
                    <TableCell>{x.why}</TableCell>
                    <TableCell>{fix(x)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </Card>
      <HazardPanel title="Remove">
        <SettingRow title="Remove client" about="Its permissions are deleted. Past activity stays in the log.">
          <Button
            variant="outline"
            size="sm"
            className="text-(--destructive-text)"
            type="button"
            onClick={() => setRemoving(true)}
          >
            Remove client
          </Button>
        </SettingRow>
      </HazardPanel>
      <ConfirmDialog
        danger
        open={removing}
        onClose={() => setRemoving(false)}
        onConfirm={() => {
          kms.removeClient(c.name);
          location.hash = back;
        }}
        title={`Remove ${c.name}?`}
        confirmLabel={`Remove ${c.name}`}
      >
        It stops working on {plural(count, "key")} right away. Its requests will be denied. Past activity stays in the
        log.
      </ConfirmDialog>
    </section>
  );
}

/** Who may do what: every client with its kind, how many keys it may use and when it last did. */
export function Clients({ say, sub }: PageProps) {
  const kms = useKms(say);
  const [adding, setAdding] = useState(false);
  const [err, setErr] = useState("");
  const close = () => {
    setAdding(false);
    setErr("");
  };
  const f = useListFilter();
  const all = kms.clients.map((c) => ({ name: c.name, kind: c.kind, keys: keysOf(c), about: c.about, c }));
  const shown = filterClients(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "client");
  if (sub) return <ClientDetail name={decodeURIComponent(sub)} say={say} />;
  const add = (ev: React.FormEvent<HTMLFormElement>) => {
    ev.preventDefault();
    const fd = new FormData(ev.currentTarget);
    const name = cleanName(String(fd.get("name")));
    if (!name) return setErr("Give the client a name using letters, numbers or dashes.");
    if (kms.clientBy(name)) return setErr(`A client named ${name} already exists.`);
    kms.addClient(name, String(fd.get("kind")) as Kind);
    setAdding(false);
    setErr("");
    location.hash = clientHref(name);
  };
  const rows: DataTableRow[] = view.rows.map(({ c, keys }) => {
    const used = kms.clientUsed(c);
    return {
      id: c.name,
      name: (
        <div className="kms-client-cell">
          <span className="pic">
            <Icon name={c.icon} />
          </span>
          <div>
            <a className="mono kms-name" href={clientHref(c.name)}>
              {c.name}
            </a>
            <p>{c.about}</p>
          </div>
        </div>
      ),
      kind: <Badge variant="secondary">{c.kind}</Badge>,
      keys: keys ? plural(keys, "key") : <span className="text-muted-foreground">No keys</span>,
      used: <span className={used === null ? "text-muted-foreground" : undefined}>{ago(used)}</span>,
      edit: (
        <Button asChild variant="ghost" size="sm">
          <a href={clientHref(c.name)}>Edit access</a>
        </Button>
      ),
    };
  });
  return (
    <section className="kms-page">
      <Head title="Clients">
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add client
        </Button>
      </Head>
      {adding && (
        <Modal onClose={close}>
          <form className="contents" onSubmit={add} aria-label="Add client">
            <ModalHeader>
              <ModalTitle>Add a client</ModalTitle>
              <ModalDescription>
                A new client can use no keys. Tick the operations it needs on its page.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Field>
                <FieldLabel required htmlFor="kms-client-name">
                  Name
                </FieldLabel>
                <Input
                  id="kms-client-name"
                  name="name"
                  required
                  autoFocus
                  placeholder="reports-worker"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              <Field>
                <FieldLabel required>Kind</FieldLabel>
                <Dropdown aria-required name="kind" aria-label="Kind">
                  <Option>Service</Option>
                  <Option>CI job</Option>
                  <Option>AI agent</Option>
                </Dropdown>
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
              <Button type="submit">Add client</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      <ListFilters state={f} filters={clientFilters(all)} label="Search clients" placeholder="Client name" />
      {kms.clients.length === 0 ? (
        <Empty icon="s_terminal">No clients yet. Add one, then choose which keys it may use.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="client" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable columns={clientColumns("Client")} rows={rows} />
          </div>
          {pager}
        </>
      )}
    </section>
  );
}
