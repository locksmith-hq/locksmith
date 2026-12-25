// A project's Compare tab (#/secrets/<project>/compare): its secrets by name, one column per environment, so a secret
// that production lacks is seen before a deployment finds out. Only names are compared: nobody can read the values.
//
// A difference is not an error. Some teams keep the same names everywhere, others give each environment its own, so the
// page only shows what differs, and nothing outside it counts or warns. Two answers are kept for the whole project: an
// environment does without a secret on purpose, or it is left out of the comparison.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { Loader } from "@locksmith-hq/ui/loader";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Check, ChevronDown } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { Dropdown, Option } from "../Dropdown";
import * as seed from "./data";
import { Head, Icon, plural, warn } from "./kit";
import { send, write } from "./live";
import { part } from "./page-key";

/** What an environment has under a name: `empty` is a secret nobody gave a value yet. */
export type Cell = "set" | "empty" | "missing" | "unneeded";
export interface Row {
  name: string;
  cells: Record<string, Cell>;
}

/** A project's secrets by name, with what each of `envs` has. Decoys are left out: they are nobody's to copy. */
export function compareRows(project: string, envs: string[], secrets: seed.Secret[], marks: seed.Comparison): Row[] {
  const byName = new Map<string, Map<string, seed.Secret>>();
  for (const s of seed.counted(secrets)) {
    if (s.project !== project || !envs.includes(s.env)) continue;
    const at = byName.get(s.name) ?? new Map<string, seed.Secret>();
    byName.set(s.name, at.set(s.env, s));
  }
  const cell = (name: string, env: string, s?: seed.Secret): Cell =>
    s
      ? s.version > 0 || s.cloudRole || s.dynamic
        ? "set"
        : "empty"
      : marks.notNeeded[env]?.includes(name)
        ? "unneeded"
        : "missing";
  return [...byName]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, at]) => ({ name, cells: Object.fromEntries(envs.map((e) => [e, cell(name, e, at.get(e))])) }));
}

/** Whether an environment lacks something others have: the secret, or its value. */
const lacks = (c: Cell | undefined) => c === "missing" || c === "empty";

// Choices of the filter that are not an environment; an environment's name has no space.
const DIFFERENT = "with differences";
const ALL = "every secret";

export function CompareEnvironments({
  p,
  secrets,
  canAdd,
  canManage,
}: {
  p: seed.Project;
  secrets: seed.Secret[];
  /** Whether the viewer may add a secret to an environment, and so say that it is not needed there. */
  canAdd: (env: string) => boolean;
  /** Whether they may leave an environment out. */
  canManage: boolean;
}) {
  const [marks, setMarks] = useState<seed.Comparison | null>(seed.live.on ? null : seed.comparisonOf(p));
  const [failed, setFailed] = useState("");
  const [q, setQ] = useState("");
  const [show, setShow] = useState(DIFFERENT);
  useEffect(() => {
    if (!seed.live.on) return;
    let on = true;
    send((r) => r.comparison(p.id)).then(
      (m) => on && m && setMarks(m),
      (e: Error) => on && setFailed(e.message),
    );
    return () => {
      on = false;
    };
  }, [p.id]);

  if (failed)
    return (
      <Alert variant="destructive">
        <AlertDescription>{failed}</AlertDescription>
      </Alert>
    );
  if (!marks) return <Loader />;

  // Two saves can overlap, so each answer changes what is on screen then, not what was there at the click.
  const change = (to: (now: seed.Comparison) => seed.Comparison) =>
    setMarks((now) => {
      const next = to(now ?? marks);
      if (!seed.live.on) p.comparison = next;
      return next;
    });
  const mark = (env: string, name: string, notNeeded: boolean) =>
    write(
      (r) => r.setComparison(p.id, env, notNeeded ? { not_needed: [name] } : { needed: [name] }),
      () =>
        change((now) => {
          const others = (now.notNeeded[env] ?? []).filter((n) => n !== name);
          return { ...now, notNeeded: { ...now.notNeeded, [env]: notNeeded ? [...others, name] : others } };
        }),
      warn,
    );
  const include = (env: string, compared: boolean) =>
    write(
      (r) => r.setComparison(p.id, env, { compared }),
      () => {
        setShow((s) => (s === env ? DIFFERENT : s));
        change((now) => {
          const others = now.leftOut.filter((e) => e !== env);
          return { ...now, leftOut: compared ? others : [...others, env] };
        });
        toast.success(compared ? `${env} is compared again` : `${env} is left out of the comparison`);
      },
      warn,
    );

  const envs = p.envs.filter((e) => !marks.leftOut.includes(e));
  const leftOut = p.envs.filter((e) => marks.leftOut.includes(e));
  const rows = compareRows(p.id, envs, secrets, marks);
  const lacking = (e: string) => rows.filter((r) => lacks(r.cells[e])).length;
  const shown = rows.filter(
    (r) =>
      r.name.toLowerCase().includes(q.trim().toLowerCase()) &&
      (show === ALL || (show === DIFFERENT ? envs.some((e) => lacks(r.cells[e])) : lacks(r.cells[show]))),
  );

  const notCompared = leftOut.length > 0 && (
    <div className="mb-4 flex flex-wrap items-center gap-2 text-[13px] text-muted-foreground">
      <span>Not compared:</span>
      {leftOut.map((e) => (
        <span key={e} className="inline-flex items-center gap-1">
          <span className="mono text-foreground">{e}</span>
          {canManage && (
            <Button
              variant="link"
              size="sm"
              type="button"
              className="px-1"
              aria-label={`Compare ${e}`}
              onClick={() => include(e, true)}
            >
              Compare
            </Button>
          )}
        </span>
      ))}
    </div>
  );
  if (envs.length < 2)
    return (
      <section>
        <Head title="Compare" />
        {notCompared}
        <EmptyState
          title={
            p.envs.length < 2 ? `${p.id} needs two environments to compare` : "Fewer than two environments are compared"
          }
        >
          {p.envs.length < 2
            ? "Once it has another one, the secrets that only one of them has show here."
            : "The others are left out, because their secrets are their own."}
        </EmptyState>
      </section>
    );

  return (
    <section>
      <Head
        title="Compare"
        tools={
          <>
            <label className="relative flex items-center [&_svg]:pointer-events-none [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground max-[860px]:basis-full">
              <span className="sr-only">Find a secret</span>
              <Icon name="search" />
              <Input
                type="search"
                className="w-64 pl-9 max-[860px]:w-full"
                placeholder="Find a secret"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </label>
            <Dropdown aria-label="Show" className="w-60" value={show} onChange={setShow}>
              <Option value={DIFFERENT}>With differences</Option>
              {envs.map((e) => (
                <Option key={e} value={e}>
                  Missing in {e}
                </Option>
              ))}
              <Option value={ALL}>All secrets</Option>
            </Dropdown>
          </>
        }
      />
      {notCompared}
      {shown.length === 0 ? (
        rows.length === 0 ? (
          <EmptyState title={`No secrets in ${p.id} yet`}>
            Add one to an environment, and it shows here beside the others.
          </EmptyState>
        ) : q.trim() ? (
          <EmptyState kind="no-results" title={`No secret here matches “${q.trim()}”`}>
            {show === ALL ? "Nothing in this project has that name." : "Choose All secrets to look further."}
          </EmptyState>
        ) : (
          <EmptyState
            title={show === DIFFERENT ? "No differences" : `Nothing is missing in ${show}`}
            action={
              <Button variant="outline" type="button" onClick={() => setShow(ALL)}>
                Show all secrets
              </Button>
            }
          >
            {show === DIFFERENT
              ? "Every environment has the secrets it needs."
              : "It has every secret the other environments have, or does without on purpose."}
          </EmptyState>
        )
      ) : (
        <div className="table-wrap">
          <Table aria-label="Secrets by environment">
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                {envs.map((e) => (
                  <TableHead key={e} data-label={e} className="h-auto min-w-44 py-2">
                    <span className="flex items-center gap-2">
                      <a className="mono ls-link" href={`#/secrets/${part(p.id)}/secrets/${part(e)}`}>
                        {e}
                      </a>
                      {p.prod.includes(e) && <Badge className="tag-prod">Production</Badge>}
                      {canManage && (
                        <RowActions
                          name={e}
                          actions={[{ label: "Leave out of the comparison", run: () => include(e, false) }]}
                        />
                      )}
                    </span>
                    <span className="block text-xs font-normal text-muted-foreground">
                      {lacking(e) === 0 ? "Nothing missing" : `${lacking(e)} missing`}
                    </span>
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((r) => (
                <TableRow key={r.name}>
                  <TableCell className="mono">{r.name}</TableCell>
                  {envs.map((e) => (
                    <TableCell key={e}>
                      <CellState
                        cell={r.cells[e]!}
                        name={r.name}
                        env={e}
                        add={canAdd(e) ? `#/secrets/${part(p.id)}/secrets/${part(e)}/add/${part(r.name)}` : undefined}
                        onMark={(notNeeded) => mark(e, r.name, notNeeded)}
                      />
                    </TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <p className="mt-3 mb-0 text-[13px] text-muted-foreground">
            {plural(shown.length, "secret")}. Names are compared, never values.
          </p>
        </div>
      )}
    </section>
  );
}

/** One environment's cell. What is not there opens a menu for whoever may add it: `add` is the form's address. */
function CellState({
  cell,
  name,
  env,
  add,
  onMark,
}: {
  cell: Cell;
  name: string;
  env: string;
  add?: string;
  onMark: (notNeeded: boolean) => void;
}) {
  if (cell === "set")
    return (
      <span className="inline-flex items-center gap-1.5 text-muted-foreground">
        <Check className="size-4" aria-hidden />
        Set
      </span>
    );
  if (cell === "empty") return <Badge variant="outline">No value</Badge>;
  const said = cell === "missing" ? "Missing" : "Not needed";
  const look = cell === "missing" ? "font-medium text-foreground" : "font-normal text-muted-foreground";
  if (!add) return <span className={look}>{said}</span>;
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button
          variant={cell === "missing" ? "outline" : "ghost"}
          size="sm"
          type="button"
          className={look}
          aria-label={`${name} in ${env}: ${said}`}
        >
          {said}
          <ChevronDown aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start">
        <DropdownMenuItem onSelect={() => (location.hash = add)}>Add to {env}</DropdownMenuItem>
        <DropdownMenuItem onSelect={() => onMark(cell === "missing")}>
          {cell === "missing" ? `Not needed in ${env}` : `Needed in ${env}`}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
