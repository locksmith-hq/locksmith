// The integrations page on sample data.
import { whenShown } from "./lazy";
import * as seed from "./data";
import { Pill } from "@locksmith-hq/ui/pill";
import { useState } from "react";
import { Head, Icon } from "./kit";
import { Button } from "@locksmith-hq/ui/button";
import { sampleProviders } from "./sampleProviders";
import { SYNC_CATALOG } from "@locksmith/integrations";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { ConnectionMark } from "./pages/integrations";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

const AddConnection = whenShown(() => import("./AddConnection").then((m) => m.AddConnection), null);

/** A connection's state from its last check, in the words of design CV-2. */
const CONNECTION_STATUS: Record<
  seed.ConnectionStatus,
  [label: string, tone: "live" | "warning" | "danger" | undefined]
> = {
  active: ["Connected", "live"],
  reconnect: ["Needs reconnect", "warning"],
  failing: ["Failing", "danger"],
  paused: ["Paused", undefined],
};
function ConnectionPill({ status }: { status?: seed.ConnectionStatus }) {
  if (!status) return <Pill title="Not checked yet">Not checked</Pill>;
  const [label, tone] = CONNECTION_STATUS[status];
  return <Pill tone={tone}>{label}</Pill>;
}

export function Integrations({ say }: { say: (note: string) => void }) {
  const [rows, setRows] = useState(seed.connections);
  const [kind, setKind] = useState<seed.Kind | "All">("All");
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const shown = rows.filter((c) => kind === "All" || c.kind === kind);
  // The connection whose Remove waits for its confirmation (UX review M6).
  const gone = rows.find((c) => c.id === removing);
  const add = (c: Pick<seed.Connection, "name" | "provider" | "scope" | "kind">) => {
    setRows((r) => [...r, { ...c, id: `c_new${r.length}`, icon: "relay", uses: [] }]);
    say(`Connected ${c.name}`);
  };
  const remove = (c: seed.Connection) => {
    setRows((r) => r.filter((x) => x !== c));
    setRemoving(null);
    say(`Removed ${c.name}`);
  };
  return (
    <section>
      <Head title="Integrations">
        <Button type="button" onClick={() => setAdding(true)} disabled={adding}>
          <Icon name="plus" />
          Add connection
        </Button>
      </Head>
      {adding && (
        <AddConnection
          providers={sampleProviders}
          onClose={() => setAdding(false)}
          onConnect={async ({ project, provider, body }) => {
            const category = SYNC_CATALOG.find((t) => t.id === provider.id)?.category;
            add({
              name: body.name,
              provider: provider.name,
              scope: project ?? "All projects",
              kind:
                category === "CI and source control"
                  ? "Source and CI"
                  : category === "Data and infrastructure"
                    ? "Databases"
                    : "Cloud",
            });
          }}
        />
      )}
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(kind)} aria-label="Kind">
          {(["All", ...seed.kinds] as const).map((k) => (
            <ToggleGroupItem key={k} size="sm" value={String(k)} onClick={() => setKind(k)}>
              {k}
              {k !== "All" && <span className="n">{rows.filter((c) => c.kind === k).length}</span>}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {shown.length === 0 ? (
        <EmptyState title={`No ${kind === "All" ? "" : `${kind.toLowerCase()} `}connections yet`}>
          Add one, then pick it from inside a product.
        </EmptyState>
      ) : (
        <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs conns">
          {shown.map((c) => (
            <li
              key={c.id}
              className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border"
            >
              <ConnectionMark provider={c.provider} icon={c.icon} />
              <div>
                <b>{c.name}</b>{" "}
                <span className="text-muted-foreground small">
                  {c.provider} · {c.kind}
                </span>
                <p>
                  {c.uses.length === 0
                    ? "Not used by any product yet."
                    : c.uses.map(([p, what]) => (
                        <span key={p} className="use">
                          <b>{p}</b> {what}
                        </span>
                      ))}
                </p>
                {c.problem && (
                  <p className="warn">
                    <Icon name="alert" />
                    {c.problem}
                  </p>
                )}
              </div>
              {/* Three fixed columns on a wide screen (who may pick it, its state, its actions), so they line up
                  down the list whatever each row holds. */}
              <span className="flex flex-wrap items-center gap-x-3 gap-y-1.5 self-center text-[13px] text-muted-foreground max-[640px]:col-start-2 min-[641px]:grid min-[641px]:grid-cols-[176px_136px_120px] min-[641px]:gap-4">
                <span className="truncate" title="Which projects may pick this connection">
                  {c.scope}
                </span>
                <span className="min-[641px]:justify-self-start">
                  <ConnectionPill status={c.status} />
                </span>
                <span className="inline-flex items-center gap-2 min-[641px]:justify-self-end">
                  {c.status === "reconnect" && (
                    <Button type="button" size="sm" variant="outline" onClick={() => setAdding(true)}>
                      Reconnect
                    </Button>
                  )}
                  <RowActions
                    name={c.name}
                    actions={[
                      {
                        label: "Remove",
                        run: () => setRemoving(c.id),
                        danger: true,
                      },
                    ]}
                  />
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      {gone && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(null)}
          title={`Remove ${gone.name}?`}
          confirmLabel="Remove"
          onConfirm={() => remove(gone)}
        >
          {gone.uses.length
            ? `Removing it stops ${gone.uses.map(([p, what]) => `${what} in ${p}`).join(", ")}.`
            : "No product uses it yet, so nothing stops."}
        </ConfirmDialog>
      )}
    </section>
  );
}
