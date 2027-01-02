// Gateway bindings (GW-1): which secret the cloud gateway may send to which upstream, and how it injects it.
// Owners and admins change them; the gateway reads a change within 10 seconds. A binding never holds a secret
// value: the value field says where `{secret}` goes.
import { Empty, Head, Icon, NOW, ago, type PageProps, type Pages, warn } from "../kit";
import { can } from "../permissions";
import {
  blankFields,
  domainFields,
  domainMatches,
  domainOf,
  domainSources,
  domainUsage,
  domainsOf,
  fieldsOf,
  isInternalHost,
  kindLabel,
  secretsOf,
  signInOf,
  sourceLabel,
  specOf,
  type Binding,
  type Domain,
  type Fields,
  useBindings,
} from "./bindings-data";
import { label, useReqs, useSecrets } from "./gateway-data";
import { useEffect, useState } from "react";
import { learnNew, send, write } from "../live";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Button } from "@locksmith-hq/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { BindingPanel } from "./bindings/BindingPanel";
import { DomainIcon, DomainPanel, Kinds, SecretChip } from "./bindings/DomainPanel";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Badge } from "@locksmith-hq/ui/badge";
import { RowActions } from "@locksmith-hq/ui/row-actions";

type Open =
  | { panel: "new" }
  | { panel: "domain"; key: string }
  | { panel: "add"; key: string }
  | { panel: "edit"; id: string; key: string };

function Bindings({ say }: PageProps) {
  const canEdit = can("bindings.manage");
  const [list, setList] = useBindings();
  const [secs] = useSecrets();
  const [reqs] = useReqs();
  // Saving a secret and its first use make bindings on their own, so the list is read again each time the page opens.
  useEffect(() => {
    let on = true;
    send((r) => r.bindings()).then(
      (now) => on && now && setList(() => now),
      () => {}, // what is shown stays; the next visit tries again
    );
    return () => {
      on = false;
    };
  }, [setList]);
  // A binding of a secret this console has not met: an app or another user made it since the console opened.
  const unmet = list.some((b) => secretsOf(b).some((id) => !secs.some((s) => s.id === id)));
  useEffect(() => {
    if (unmet) learnNew().catch(() => {}); // it stays "Unknown secret" until the next look
  }, [unmet]);
  const [open, setOpen] = useState<Open | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const secretOf = (id: string) => secs.find((x) => x.id === id);
  const secretName = (id: unknown) => {
    const s = secs.find((x) => x.id === id);
    return s ? label(s) : "Unknown secret";
  };
  const domains = domainsOf(list);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});
  const shown = domains.filter((d) => domainMatches(d, q, filters, secretName));
  const usage = (d: Domain) => domainUsage(d, (id) => secretOf(id)?.name ?? "", reqs, NOW);
  const domain = open && open.panel !== "new" ? domains.find((d) => d.key === open.key) : undefined;
  const editing = open?.panel === "edit" ? list.find((b) => b.id === open.id) : undefined;
  const removing = confirming ? list.find((b) => b.id === confirming) : undefined;
  // Back to the domain after adding or editing one of its secrets; a domain left empty closes.
  const back = (key: string | undefined) => setOpen(key ? { panel: "domain", key } : null);

  const add = (f: Fields, key?: string) => {
    const spec = specOf(f);
    write(
      (r) => r.createBinding({ kind: f.kind, name: f.name, spec } as Parameters<typeof r.createBinding>[0]),
      (made) => {
        const b: Binding = made
          ? { id: made.id, kind: made.kind, name: made.name, spec: made.spec, source: "manual" }
          : { id: `local-${Date.now()}`, kind: f.kind, name: f.name, spec, source: "manual" };
        setList((l) => [...l, b]);
        back(key ?? domainOf(b).key);
        say(`Locksmith can now send ${secretName(spec["secret_id"])} to ${domainOf(b).label}`);
      },
      warn,
    );
  };
  const save = (old: Binding, f: Fields) => {
    const spec = specOf(f, old.spec);
    write(
      (r) => r.replaceBinding(old.id, { name: f.name, spec }),
      (made) => {
        const next: Binding = { ...old, name: made?.name ?? f.name, spec: made?.spec ?? spec, source: "manual" };
        setList((l) => l.map((b) => (b.id === old.id ? next : b)));
        back(domainOf(next).key);
        say(`Saved ${f.name}`);
      },
      warn,
    );
  };
  const remove = (b: Binding) =>
    write(
      (r) => r.deleteBinding(b.id),
      () => {
        const { key, label: where } = domainOf(b);
        const left = list.some((x) => x.id !== b.id && domainOf(x).key === key);
        setList((l) => l.filter((x) => x.id !== b.id));
        if (!left) setOpen(null);
        say(`${secretName(b.spec["secret_id"])} no longer goes to ${where}, within 10 seconds`);
      },
      warn,
    );

  return (
    <section>
      <Head title="Bindings">
        <Button variant="outline" asChild>
          <a href="#/access/activity/blocked">
            <Icon name="shield" />
            Blocked attempts
          </a>
        </Button>
        {canEdit && (
          <Button type="button" onClick={() => setOpen({ panel: "new" })} disabled={open?.panel === "new"}>
            <Icon name="plus" />
            Add a binding
          </Button>
        )}
      </Head>
      {/* Search and filters on their own row under the title, as on the gateway's other lists. */}
      {domains.length > 0 && (
        <FilterBar
          collapsed
          className="mb-4"
          defaultValue={filters}
          onChange={setFilters}
          filters={[
            { key: "type", label: "Type", options: [...new Set(domains.flatMap((d) => d.kinds.map(kindLabel)))] },
            { key: "source", label: "Source", options: [...new Set(domains.flatMap(domainSources))] },
          ]}
        >
          <InputGroup className="h-8 w-full sm:w-64">
            <InputGroupAddon>
              <Icon name="search" />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search bindings"
              placeholder="Domain or secret"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </InputGroup>
        </FilterBar>
      )}
      {!canEdit && (
        <p className="m-0 mb-4 text-[13px] text-muted-foreground">
          Only an owner or admin of this workspace can add, change or remove bindings.
        </p>
      )}
      <ConfirmDialog
        danger
        open={!!removing}
        onClose={() => setConfirming(null)}
        onConfirm={() => removing && remove(removing)}
        title={`Remove ${removing ? secretName(removing.spec["secret_id"]) : "this secret"}?`}
        confirmLabel="Remove"
      >
        Locksmith stops sending it to {removing ? domainOf(removing).label : "this domain"} within 10 seconds. The
        domain's other secrets stay.
      </ConfirmDialog>
      {open?.panel === "new" && (
        <BindingPanel
          start={blankFields()}
          editing={false}
          taken={list.map((b) => b.name)}
          onSave={(f) => add(f)}
          onClose={() => setOpen(null)}
        />
      )}
      {open?.panel === "domain" && domain && (
        <DomainPanel
          d={domain}
          secretOf={secretOf}
          usage={usage(domain)}
          canEdit={canEdit}
          onAdd={() => setOpen({ panel: "add", key: domain.key })}
          onEdit={(b) => setOpen({ panel: "edit", id: b.id, key: domain.key })}
          onRemove={(b) => setConfirming(b.id)}
          onClose={() => setOpen(null)}
        />
      )}
      {open?.panel === "add" && domain && (
        <BindingPanel
          start={{ ...blankFields(), ...domainFields(domain) }}
          editing={false}
          at={{ label: domain.label, fields: domainFields(domain) }}
          // The gateway takes one binding per secret in each kind, so a secret bound elsewhere is not offered.
          bound={list.filter((b) => b.kind === domainFields(domain).kind).map((b) => String(b.spec["secret_id"]))}
          taken={list.map((b) => b.name)}
          onSave={(f) => add(f, domain.key)}
          onClose={() => back(domain.key)}
        />
      )}
      {editing && (
        <BindingPanel
          key={editing.id}
          start={fieldsOf(editing)}
          editing
          taken={list.filter((b) => b.id !== editing.id).map((b) => b.name)}
          onSave={(f) => save(editing, f)}
          onClose={() => back(domain?.key)}
        />
      )}
      {domains.length === 0 ? (
        <Empty icon="http">
          <b>No bindings yet.</b> They appear as secrets are saved and used. Add one by hand for a Git host or AWS role,
          or to choose the address yourself. MCP servers have their own page, Smith MCP.
        </Empty>
      ) : shown.length === 0 ? (
        <Empty icon="search">No binding matches. Clear the filters or the search to see every domain.</Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Domain</TableHead>
                <TableHead>Secrets</TableHead>
                <TableHead>Sign-in</TableHead>
                <TableHead>
                  <span className="whitespace-nowrap">Used by</span>
                </TableHead>
                <TableHead>
                  <span className="whitespace-nowrap">Last used</span>
                </TableHead>
                <TableHead className="num">
                  <span className="whitespace-nowrap">Calls (7d)</span>
                </TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((d) => {
                const u = usage(d);
                const keys = [...new Set(d.bindings.flatMap(secretsOf))];
                const shown = keys.slice(0, 3);
                const more = keys.length - shown.length;
                const signIns = [...new Set(d.bindings.map(signInOf))];
                const agents = u?.agents ?? [];
                const openIt = () => setOpen({ panel: "domain", key: d.key });
                return (
                  <TableRow key={d.key} className="cursor-pointer" onClick={openIt}>
                    <TableCell>
                      <button
                        type="button"
                        className="grid grid-cols-[16px_auto] items-center gap-x-2.5 gap-y-0.5 text-left"
                        onClick={(e) => {
                          e.stopPropagation();
                          openIt();
                        }}
                      >
                        <DomainIcon domain={d} />
                        <span className="mono strong whitespace-nowrap">{d.label}</span>
                        <span className="col-start-2 flex flex-wrap items-center gap-1.5">
                          <Kinds kinds={d.kinds} />
                          {isInternalHost(d.label) && (
                            <Badge variant="secondary" title="A host on your own network">
                              Internal
                            </Badge>
                          )}
                          {[...new Set(d.bindings.map((b) => b.source ?? "manual"))].map((src) => (
                            <Badge
                              key={src}
                              variant={src === "first_use" ? "outline" : "secondary"}
                              className={src === "first_use" ? "text-(--warning-text)" : undefined}
                              title={
                                src === "first_use"
                                  ? "Bound to the host an agent called first. Check that it is the service you meant."
                                  : undefined
                              }
                            >
                              {sourceLabel(src)}
                            </Badge>
                          ))}
                        </span>
                      </button>
                    </TableCell>
                    <TableCell>
                      <span className="flex flex-wrap items-center gap-1.5">
                        {shown.map((id, i) => (
                          <SecretChip key={`${id}-${i}`} s={secretOf(id)} fallback="Unknown secret" />
                        ))}
                        {more > 0 && (
                          <Badge variant="secondary" aria-label={`${more} more`}>
                            +{more}
                          </Badge>
                        )}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground small">
                      <span className="whitespace-nowrap">
                        {signIns.length === 1 ? signIns[0] : `${signIns.length} ways`}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground small">
                      <span className="whitespace-nowrap" title={agents.join(", ") || undefined}>
                        {agents.length === 0
                          ? "—"
                          : agents.length === 1
                            ? agents[0]
                            : `${agents[0]} +${agents.length - 1}`}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      <span className="whitespace-nowrap">
                        {!u ? "—" : u.last === null ? "Not used yet" : ago(u.last)}
                      </span>
                    </TableCell>
                    <TableCell className="num mono">{u ? u.week.toLocaleString("en-US") : "—"}</TableCell>
                    <TableCell className="num w-10" onClick={(e) => e.stopPropagation()}>
                      <RowActions
                        name={d.label}
                        actions={[
                          { label: "Open", run: openIt },
                          ...(canEdit
                            ? [{ label: "Add a secret", run: () => setOpen({ panel: "add", key: d.key }) }]
                            : []),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

// Allowed hosts was a view of the same bindings by host; its old address opens Bindings.
export const pages: Pages = { "access/bindings": Bindings, "access/hosts": Bindings };
