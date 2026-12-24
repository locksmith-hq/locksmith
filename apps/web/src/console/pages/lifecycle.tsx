// Lifecycle pages inside one Secret Management project: dynamic secrets, history, rotation, syncs. Sample data only.
// All four read one store per project (lifecycleStore), so a change on one page shows on the others.
import { Badge } from "@locksmith-hq/ui/badge";
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../Dropdown";
import { Fragment, useState, type FormEvent } from "react";
import { Empty, Head, Icon, NOW, DAY, ago, plural, Switch, secrets, type PageProps, type Pages } from "../kit";
import { connections } from "../data";
import {
  ACT_ICON,
  addSync,
  canRoll,
  dest,
  envsOf,
  pid,
  removeSync,
  rollback,
  setSync,
  syncNow,
  syncState,
  useP,
  type Entry,
} from "./lifecycleStore";
import { RollbackAsk } from "./lifecycleUi";
import { LiveSyncs } from "./syncs";
import { isLive } from "../live";
import { formatMoment, localDayStart, localTime, timeTitle } from "../time";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import "./lifecycle.css";

/* ---------- History ---------- */
// Page: every change to this project's secrets and settings as a timeline by day, with a way back to an earlier state.
function History({ project, say }: PageProps) {
  const p = pid(project);
  const [s, up] = useP(p);
  const [env, setEnv] = useState("All");
  const [q, setQ] = useState("");
  const [asking, setAsking] = useState<string | null>(null);
  const asked = s.hist.find((h) => h.id === asking);
  const base = s.hist.filter((h) => h.name.toLowerCase().includes(q.trim().toLowerCase()));
  const shown = base.filter((h) => env === "All" || h.env === env);
  const filtered = env !== "All" || q !== "";
  const days: [string, Entry[]][] = [];
  // Grouped by calendar day in the viewer's time zone, so each row can show its clock time under the right day.
  const today = localDayStart(NOW);
  for (const r of shown) {
    const n = Math.max(0, Math.round((today - localDayStart(r.at)) / DAY));
    const label =
      n === 0
        ? "Today"
        : n === 1
          ? "Yesterday"
          : formatMoment(r.at, { weekday: "long", month: "short", day: "numeric" });
    const g = days.find((d) => d[0] === label);
    if (g) g[1].push(r);
    else days.push([label, [r]]);
  }
  return (
    <section>
      <Head title="History" />
      <div className="mb-4 flex flex-wrap items-center gap-4 [&_.push]:ml-auto">
        <ToggleGroup type="single" value={String(env)} aria-label="Environment">
          {["All", ...envsOf(p)].map((e) => (
            <ToggleGroupItem key={e} size="sm" value={String(e)} onClick={() => setEnv(e)}>
              {e}
              <span className="n">{e === "All" ? base.length : base.filter((r) => r.env === e).length}</span>
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
          <span className="sr-only">Find by secret name</span>
          <Icon name="search" />
          <Input type="search" placeholder="Find by name" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
      </div>
      {days.length === 0 ? (
        <Empty icon="clock">
          {filtered ? (
            <>
              <b>Nothing matches these filters.</b>{" "}
              <Button
                variant="outline"
                size="sm"
                type="button"
                onClick={() => {
                  setEnv("All");
                  setQ("");
                }}
              >
                Clear filters
              </Button>
            </>
          ) : (
            <>
              <b>No changes in {p}.</b> Add or change a secret and it shows up here.
            </>
          )}
        </Empty>
      ) : (
        days.map(([label, items]) => (
          <Fragment key={label}>
            <h3 className="lc-day">{label}</h3>
            <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
              {items.map((e) => (
                <li
                  key={e.id}
                  className="row grid items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border lc-row lc-hist"
                  data-undone={e.undone ? "true" : undefined}
                >
                  <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground [&_svg]:size-4">
                    <Icon name={ACT_ICON[e.act]} />
                  </span>
                  <div className="min-w-0">
                    <b>{e.act}</b> <span className="mono">{e.name}</span>{" "}
                    {e.env && <Badge variant="secondary">{e.env}</Badge>}
                    {e.undone && (
                      <Badge variant="outline" className="lc-undone">
                        Undone
                      </Badge>
                    )}
                    <p>
                      {e.who}: {e.note}
                    </p>
                  </div>
                  <span className="lc-when" title={timeTitle(e.at)}>
                    {localTime(e.at)}
                  </span>
                  <span className="lc-act">
                    {!e.undone && canRoll(s, e) && (
                      <RowActions
                        name={`${e.act.toLowerCase()} of ${e.name} in ${e.env}`}
                        actions={[{ label: "Roll back to here", run: () => setAsking(e.id) }]}
                      />
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </Fragment>
        ))
      )}
      {asked && (
        <RollbackAsk
          s={s}
          e={asked}
          onCancel={() => setAsking(null)}
          onApply={() => {
            up((x) => rollback(x, p, asked));
            setAsking(null);
            say(`Rolled back ${asked.name} in ${asked.env}`);
          }}
        />
      )}
    </section>
  );
}

/* ---------- Syncs ---------- */
const syncTargets = connections.filter((c) => c.kind === "Source and CI" || c.kind === "Cloud");

// Page: copies of an environment's secrets pushed to where apps run, shown as source to destination.
function Syncs({ project, say }: PageProps) {
  const p = pid(project);
  const envs = envsOf(p);
  const [s, up] = useP(p);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const count = (env: string) => secrets.filter((x) => x.project === p && x.env === env).length;
  const gone = s.syncs.find((y) => y.id === removing);
  const add = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const c = syncTargets.find((t) => t.id === f.get("conn"));
    if (!c) return;
    up((x) =>
      addSync(x, p, {
        id: `y_${crypto.getRandomValues(new Uint32Array(1))[0]!.toString(36).slice(0, 6)}`,
        env: String(f.get("env")),
        c,
        target: String(f.get("target")),
        on: true,
      }),
    );
    say(`Added a sync to ${dest(c)}`);
    setAdding(false);
  };
  return (
    <section>
      <Head title="Syncs">
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add sync
        </Button>
      </Head>
      {adding && (
        <Modal onClose={() => setAdding(false)}>
          <form className="contents" onSubmit={add} aria-label="Add sync">
            <ModalHeader>
              <ModalTitle>Add a sync</ModalTitle>
              <ModalDescription>
                The first push happens now. The destination then holds real values, so anyone who can read it can read
                them. Locksmith reads them only to skip the ones that did not change, and never stores them.
              </ModalDescription>
            </ModalHeader>
            <ModalBody className="grid content-start gap-4">
              <Field>
                <FieldLabel required>Copy from</FieldLabel>
                <Dropdown aria-required name="env" aria-label="Copy from">
                  {envs.map((e) => (
                    <Option key={e}>{e}</Option>
                  ))}
                </Dropdown>
              </Field>
              <Field>
                <FieldLabel required>To connection</FieldLabel>
                <Dropdown aria-required name="conn" aria-label="To connection">
                  {syncTargets.map((c) => (
                    <Option key={c.id} value={c.id}>
                      {c.name} ({dest(c)})
                    </Option>
                  ))}
                </Dropdown>
              </Field>
              <Field>
                <FieldLabel required htmlFor="sync-target">
                  Target
                </FieldLabel>
                <Input id="sync-target" name="target" required placeholder="acme/api-service" autoComplete="off" />
                <FieldDescription>The repository, project or path the secrets are written to.</FieldDescription>
              </Field>
            </ModalBody>
            <ModalFooter>
              <Button variant="ghost" type="button" onClick={() => setAdding(false)}>
                Cancel
              </Button>
              <Button type="submit">Add and sync</Button>
            </ModalFooter>
          </form>
        </Modal>
      )}
      {s.syncs.length === 0 ? (
        <Empty icon="relay">
          <b>No syncs in {p}.</b> Add one to push an environment to GitHub Actions, Vercel or AWS so the app can read it
          there.
        </Empty>
      ) : (
        <ul className="list m-0 list-none rounded-[14px] border border-border bg-card p-0 shadow-xs">
          {s.syncs.map((y) => {
            const st = syncState(s, p, y);
            return (
              <li
                key={y.id}
                className="row grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3.5 px-4 py-3 not-first:border-t not-first:border-border lc-row"
              >
                <span className="grid size-8 place-items-center rounded-[9px] bg-muted text-[13px] text-muted-foreground [&_svg]:size-4">
                  <Icon name={y.c.icon} />
                </span>
                <div>
                  <span className="lc-route">
                    <b>{y.env}</b>
                    <Icon name="arrow" />
                    <b>{dest(y.c)}</b>
                    <span className="mono small">{y.target}</span>
                  </span>
                  <p>
                    <span className="lc-st" data-t={st.tone}>
                      {st.text}
                    </span>{" "}
                    · {plural(count(y.env), "secret")} · last run {ago(y.at)} · via {y.c.name}
                  </p>
                </div>
                <span className="meta">
                  <Switch
                    label={`Keep ${y.env} synced to ${y.target}`}
                    checked={y.on}
                    keyed
                    onChange={(on) => {
                      up((x) => setSync(x, y.id, { on }));
                      say(on ? "Sync resumed" : "Sync paused. Nothing is pushed until you resume");
                    }}
                  />
                  <Button
                    variant="outline"
                    size="sm"
                    type="button"
                    disabled={!y.on}
                    aria-label={`Sync ${y.env} to ${y.target} now`}
                    onClick={() => {
                      up((x) => syncNow(x, y.id));
                      say(
                        y.fail
                          ? `Still failing: ${y.fail}`
                          : `Synced ${plural(count(y.env), "secret")} to ${dest(y.c)}`,
                      );
                    }}
                  >
                    Sync now
                  </Button>
                  <RowActions
                    name={`the sync of ${y.env} to ${y.target}`}
                    actions={[{ label: "Remove", run: () => setRemoving(y.id), danger: true }]}
                  />
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <ConfirmDialog
        danger
        open={gone !== undefined}
        onClose={() => setRemoving(null)}
        onConfirm={() => {
          if (!gone) return;
          up((x) => removeSync(x, gone.id));
          say("Removed the sync");
        }}
        title={gone ? `Remove the sync of ${gone.env} to ${gone.target}?` : ""}
        confirmLabel="Remove sync"
      >
        {gone &&
          `Removing this stops copying ${plural(count(gone.env), "secret")} to ${dest(gone.c)}. What is already there stays and goes stale; Locksmith does not delete it.`}
      </ConfirmDialog>
    </section>
  );
}

export const pages: Pages = {
  "secrets/history": History,
  "secrets/syncs": (props: PageProps) => (isLive() ? <LiveSyncs {...props} /> : <Syncs {...props} />),
};
