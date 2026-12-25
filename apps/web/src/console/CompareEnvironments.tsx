// Comparing a project's environments, run from the Compare button on its secrets: a form asks which environments, and the
// result (#/secrets/<project>/secrets/<env>/compare/<env>/<env>…) lists their secrets by name, one column each, so a
// secret that production lacks is seen before a deployment finds out. Only names: nobody can read the values.
//
// A difference is not an error. Some teams keep the same names everywhere, others give each environment its own, so
// nothing is compared until someone asks, and nothing outside the result counts or warns. What an environment does
// without on purpose is kept for the whole project.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Input } from "@locksmith-hq/ui/input";
import { Loader } from "@locksmith-hq/ui/loader";
import { RequiredMark } from "@locksmith-hq/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Check, ChevronDown } from "lucide-react";
import { useEffect, useState } from "react";
import { Dropdown, Option } from "../Dropdown";
import * as seed from "./data";
import { Crumbs, Head, Icon, plural, warn } from "./kit";
import { send, write } from "./live";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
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

/** Asks which environments to compare, then opens the result. `from` is the environment to go back to. */
export function CompareForm({
  p,
  from,
  chosen,
  onClose,
}: {
  p: seed.Project;
  from: string;
  chosen: string[];
  onClose: () => void;
}) {
  const [picked, setPicked] = useState(chosen);
  const envs = p.envs.filter((e) => picked.includes(e));
  return (
    <Modal onClose={onClose}>
      <form
        className="contents"
        aria-label="Compare environments"
        onSubmit={(e) => {
          e.preventDefault();
          if (envs.length < 2) return;
          onClose();
          location.hash = `#/secrets/${part(p.id)}/secrets/${part(from)}/compare/${envs.map(part).join("/")}`;
        }}
      >
        <ModalHeader>
          <ModalTitle>Compare environments</ModalTitle>
          <ModalDescription>
            See which secrets one has and another does not. Values are never compared.
          </ModalDescription>
        </ModalHeader>
        <ModalBody>
          <fieldset className="m-0 grid min-w-0 gap-3 border-0 p-0">
            <legend className="mb-2 p-0 text-sm font-medium">
              Environments
              <RequiredMark />
            </legend>
            <div className="grid max-h-72 gap-3 overflow-y-auto">
              {p.envs.map((e) => (
                <label key={e} className="flex items-center gap-2.5 text-sm">
                  <Checkbox
                    checked={picked.includes(e)}
                    onCheckedChange={(on) => setPicked((xs) => (on === true ? [...xs, e] : xs.filter((x) => x !== e)))}
                  />
                  <span className="mono">{e}</span>
                  {p.prod.includes(e) && <Badge className="tag-prod">Production</Badge>}
                </label>
              ))}
            </div>
            {envs.length < 2 && <p className="m-0 text-[13px] text-muted-foreground">Choose at least two.</p>}
          </fieldset>
        </ModalBody>
        <ModalFooter>
          <ModalClose asChild>
            <Button type="button" variant="outline">
              Cancel
            </Button>
          </ModalClose>
          <Button type="submit" disabled={envs.length < 2}>
            Compare
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

export function CompareEnvironments({
  p,
  from,
  chosen,
  secrets,
  canAdd,
}: {
  p: seed.Project;
  /** The environment it was run from. */
  from: string;
  /** The environments to compare. */
  chosen: string[];
  secrets: seed.Secret[];
  /** Whether the viewer may add a secret to an environment, and so say that it is not needed there. */
  canAdd: (env: string) => boolean;
}) {
  const [marks, setMarks] = useState<seed.Comparison | null>(seed.live.on ? null : seed.comparisonOf(p));
  const [failed, setFailed] = useState("");
  const [q, setQ] = useState("");
  const [picked, setShow] = useState(DIFFERENT);
  const [choosing, setChoosing] = useState(false);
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

  const envs = p.envs.filter((e) => chosen.includes(e));
  // An environment that is no longer compared cannot be the filter.
  const show = picked === ALL || envs.includes(picked) ? picked : DIFFERENT;
  const rows = compareRows(p.id, envs, secrets, marks);
  const lacking = (e: string) => rows.filter((r) => lacks(r.cells[e])).length;
  const shown = rows.filter(
    (r) =>
      r.name.toLowerCase().includes(q.trim().toLowerCase()) &&
      (show === ALL || (show === DIFFERENT ? envs.some((e) => lacks(r.cells[e])) : lacks(r.cells[show]))),
  );

  const trail = (
    <Crumbs trail={[["Secrets", `#/secrets/${part(p.id)}/secrets/${part(from)}`], ["Compare environments"]]} />
  );
  const choose = (
    <>
      <Button type="button" variant="outline" onClick={() => setChoosing(true)} disabled={p.envs.length < 2}>
        Choose environments
      </Button>
      {choosing && (
        <CompareForm p={p} from={from} chosen={envs.length < 2 ? p.envs : envs} onClose={() => setChoosing(false)} />
      )}
    </>
  );
  // The address names environments the project no longer has.
  if (envs.length < 2)
    return (
      <section>
        {trail}
        <Head title="Compare environments" />
        <EmptyState title="Choose two environments to compare" action={choose}>
          The ones this address names are not both in {p.id}.
        </EmptyState>
      </section>
    );

  return (
    <section>
      {trail}
      <Head
        title="Compare environments"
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
      >
        {choose}
      </Head>
      {shown.length === 0 ? (
        rows.length === 0 ? (
          <EmptyState title="No secrets in these environments yet">
            Add one, and it shows here beside the others.
          </EmptyState>
        ) : q.trim() ? (
          <EmptyState kind="no-results" title={`No secret here matches “${q.trim()}”`}>
            {show === ALL ? "None of these environments has that name." : "Choose All secrets to look further."}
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
              ? "Each of these environments has the secrets it needs."
              : "It has every secret the others here have, or does without on purpose."}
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
