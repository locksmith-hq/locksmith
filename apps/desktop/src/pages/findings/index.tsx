import { Fragment, useState } from "react";
import { ChevronDown, ChevronRight, FolderInput, FolderPlus, SquareArrowOutUpRight, Trash2 } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { messageOf } from "../../lib/bridge";
import { Details, type Action } from "./Details";
import { kindOf, linesText, list, lookOf } from "./kind";
import { MoveKey } from "./MoveKey";
import { Resolved } from "./Resolved";
import { severityOf, SORTS, sorted, type Sort } from "./severity";
import { addFolder, openFile, removeKeys, scan, useFindings, type Finding } from "./store";

export const useCount = (): number | undefined => useFindings().report?.findings.length;

const linesOf = ({ lines, removes }: Finding) => {
  const [first = 0, ...more] = lines;
  if (more.length) return linesText(lines);
  return removes && removes > 1 ? `lines ${first} to ${first + removes - 1}` : `line ${first}`;
};

const canRemove = (f: Finding) => f.removes !== null;

function KindIcon({ rule }: { rule: string }) {
  const { icon: Icon, color } = lookOf(rule);
  return <Icon className={`size-4 shrink-0 ${color}`} />;
}

/** A column's name, which sorts by it, and the other way round when it already does. */
function SortHead(p: { of: Sort["key"]; sort: Sort; onSort: (s: Sort) => void }) {
  const { label, first } = SORTS[p.of];
  const on = p.sort.key === p.of;
  const now = p.sort.turned ? (first === "ascending" ? "descending" : "ascending") : first;
  return (
    <TableHead aria-sort={on ? now : undefined}>
      <button
        type="button"
        className="ls-sort"
        data-dir={on ? (now === "ascending" ? "asc" : "desc") : undefined}
        onClick={() => p.onSort({ key: p.of, turned: on && !p.sort.turned })}
      >
        {label}
        <ChevronDown />
      </button>
    </TableHead>
  );
}

// The list may be scrolled when a message appears above it.
const intoView = (e: HTMLElement | null) => e?.scrollIntoView?.({ block: "center" });

export function Page() {
  const { report } = useFindings();
  const count = (n = 0) => <span className="text-xs text-muted-foreground tabular-nums">{n}</span>;
  return (
    <Tabs defaultValue="open">
      <TabsList variant="line" aria-label="Findings">
        <TabsTrigger value="open">Open {count(report?.findings.length)}</TabsTrigger>
        <TabsTrigger value="resolved">Resolved {count(report?.resolved.length)}</TabsTrigger>
      </TabsList>
      <TabsContent value="open">
        <Open />
      </TabsContent>
      <TabsContent value="resolved">
        <Resolved rows={report?.resolved ?? []} />
      </TabsContent>
    </Tabs>
  );
}

function Open() {
  const { report, error, scanning } = useFindings();
  const [moving, setMoving] = useState<Finding>();
  const [removing, setRemoving] = useState<Finding[]>([]);
  const [picked, setPicked] = useState(new Set<number>());
  const [sort, setSort] = useState<Sort>({ key: "severity", turned: false });
  const [opened, setOpened] = useState(new Set<number>());
  const [failed, setFailed] = useState<{ id?: number; why: string }>();
  // What fails is said beside its finding, or above the list when its file changed and was read again.
  const run = async (id: number, action: (id: number) => Promise<void>) => {
    setFailed(undefined);
    try {
      await action(id);
    } catch (e) {
      await scan(false);
      setFailed({ id, why: messageOf(e) });
    }
  };
  const remove = async (findings: Finding[]) => {
    setFailed(undefined);
    try {
      const kept = await removeKeys(findings.map((f) => f.id));
      if (kept.length) setFailed({ why: kept.map((k) => (k.file ? `${k.file}: ${k.why}` : k.why)).join("\n") });
    } catch (e) {
      setFailed({ why: messageOf(e) });
    }
  };
  const toggle = (ids: Set<number>, id: number) =>
    ids.has(id) ? new Set([...ids].filter((i) => i !== id)) : new Set([...ids, id]);
  // A selected key may be gone from its file since.
  const removable = report?.findings.filter(canRemove) ?? [];
  const selected = removable.filter((f) => picked.has(f.id));
  const files = [...new Set(removing.map((f) => f.file))];
  const one = removing.length === 1 ? removing[0] : undefined;
  const leftOut = report?.folders.filter((f) => !f.added).map((f) => f.name) ?? [];
  const add = async (name: string, on: boolean) => {
    setFailed(undefined);
    try {
      await addFolder(name, on);
    } catch (e) {
      setFailed({ why: messageOf(e) });
    }
  };
  const actionsOf = (f: Finding): Action[] => [
    ...(f.change ? [{ label: "Move to workspace", main: true, icon: FolderInput, run: () => setMoving(f) }] : []),
    { label: "Open file", icon: SquareArrowOutUpRight, run: () => void run(f.id, openFile) },
    ...(canRemove(f) ? [{ label: "Remove from file", icon: Trash2, danger: true, run: () => setRemoving([f]) }] : []),
  ];
  if (!report && !error) return <Loader label="Looking for keys in your files" />;
  return (
    <TooltipProvider delayDuration={300}>
      <div className="mb-5 flex min-h-9 items-center gap-3">
        <p className="min-w-0 flex-1 text-sm text-muted-foreground">
          {report && (
            <>
              Last scan <TimeStamp at={report.at} />, {report.files} {report.files === 1 ? "file" : "files"} read.
              {leftOut.length > 0 && ` ${list.format(leftOut)} ${leftOut.length > 1 ? "are" : "is"} not scanned.`}
            </>
          )}
        </p>
        {report && report.folders.length > 0 && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button type="button" variant="outline">
                <FolderPlus />
                Add folder
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {report.folders.map((f) => (
                <DropdownMenuCheckboxItem key={f.name} checked={f.added} onCheckedChange={(on) => void add(f.name, on)}>
                  {f.name}
                </DropdownMenuCheckboxItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        )}
        <Button
          type="button"
          variant="outline"
          disabled={scanning}
          onClick={() => {
            setFailed(undefined);
            void scan(true);
          }}
        >
          {scanning && <Spinner />}
          Scan again
        </Button>
      </div>
      {error && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {failed && !report?.findings.some((f) => f.id === failed.id) && (
        <Alert variant="destructive" className="mb-4" ref={intoView}>
          <AlertDescription className="whitespace-pre-line">{failed.why}</AlertDescription>
        </Alert>
      )}
      {report && !report.findings.length && (
        <EmptyState title="No findings">
          No keys in the .env files, cloud credentials, shell profiles and agent settings on this computer.
        </EmptyState>
      )}
      {report && report.findings.length > 0 && (
        <>
          {/* Always there, so the table does not move when the first finding is selected. */}
          <div className="sticky -top-7 z-10 -mt-3 flex min-h-14 items-center justify-between gap-3 bg-background">
            <span className="text-sm text-muted-foreground">
              {report.findings.length} {report.findings.length === 1 ? "finding" : "findings"}
            </span>
            <ActionBar count={selected.length} noun="findings" onClear={() => setPicked(new Set())}>
              <Button type="button" variant="destructive" size="sm" onClick={() => setRemoving(selected)}>
                <Trash2 />
                Remove from {new Set(selected.map((f) => f.file)).size === 1 ? "file" : "files"}
              </Button>
            </ActionBar>
          </div>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-px">
                  <Checkbox
                    aria-label="Select all"
                    disabled={!removable.length}
                    checked={selected.length > 0 && (selected.length === removable.length || "indeterminate")}
                    onCheckedChange={(on) => setPicked(new Set(on === true ? removable.map((f) => f.id) : []))}
                  />
                </TableHead>
                <SortHead of="file" sort={sort} onSort={setSort} />
                <SortHead of="type" sort={sort} onSort={setSort} />
                <SortHead of="confidence" sort={sort} onSort={setSort} />
                <SortHead of="severity" sort={sort} onSort={setSort} />
                <TableHead className="w-px">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sorted(report.findings, sort).map((f) => {
                const name = `${f.file}, ${linesText(f.lines)}`;
                const severity = severityOf(f.rule);
                const open = opened.has(f.id);
                const why = failed?.id === f.id ? failed.why : undefined;
                return (
                  <Fragment key={f.id}>
                    <TableRow
                      data-state={selected.includes(f) ? "selected" : undefined}
                      className={open || why ? "border-b-0" : undefined}
                    >
                      <TableCell>
                        <Checkbox
                          aria-label={`Select ${name}`}
                          disabled={!canRemove(f)}
                          checked={selected.includes(f)}
                          onCheckedChange={() => setPicked(toggle(picked, f.id))}
                        />
                      </TableCell>
                      <TableCell className="w-full whitespace-normal">
                        <button
                          type="button"
                          aria-label={name}
                          aria-expanded={open}
                          aria-controls={open ? `finding-${f.id}` : undefined}
                          className="flex w-full items-center gap-2.5 rounded-md text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                          onClick={() => setOpened(toggle(opened, f.id))}
                        >
                          <ChevronRight
                            className={`size-4 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
                          />
                          <KindIcon rule={f.rule} />
                          <span className="min-w-0">
                            <span className="block font-mono text-xs font-medium wrap-anywhere">{f.file}</span>
                            <span className="block text-xs text-muted-foreground">
                              {linesText(f.lines).replace("l", "L")}
                            </span>
                          </span>
                        </button>
                      </TableCell>
                      <TableCell className="whitespace-normal lg:min-w-36">{kindOf(f.rule)}</TableCell>
                      <TableCell>{f.sure ? "High" : "Medium"}</TableCell>
                      <TableCell>
                        <Pill tone={severity.tone} className={severity.look}>
                          {severity.name}
                        </Pill>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1">
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-sm"
                                aria-label={`Open ${f.file}`}
                                onClick={() => void run(f.id, openFile)}
                              >
                                <SquareArrowOutUpRight />
                              </Button>
                            </TooltipTrigger>
                            <TooltipContent>Open file</TooltipContent>
                          </Tooltip>
                          <RowActions name={name} actions={actionsOf(f)} className="w-max" />
                        </div>
                      </TableCell>
                    </TableRow>
                    {(open || why) && (
                      <TableRow className="hover:bg-transparent!">
                        <TableCell />
                        <TableCell colSpan={5} className="pt-0 pb-4 whitespace-normal">
                          {why && (
                            <Alert variant="destructive">
                              <AlertDescription>{why}</AlertDescription>
                            </Alert>
                          )}
                          {open && (
                            <div id={`finding-${f.id}`} role="region" aria-label={name} className="pt-1 pl-6.5">
                              <Details finding={f} actions={actionsOf(f)} />
                            </div>
                          )}
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
        </>
      )}
      <ConfirmDialog
        open={removing.length > 0}
        onClose={() => setRemoving([])}
        onConfirm={() => remove(removing)}
        title={
          one
            ? `Remove the key from ${one.file}?`
            : `Remove ${removing.length} keys from ${files.length} ${files.length === 1 ? "file" : "files"}?`
        }
        confirmLabel={one ? "Remove key" : `Remove ${removing.length} keys`}
        danger
      >
        {one ? (
          <>
            {kindOf(one.rule)}, {linesOf(one)}. It is deleted for good and Locksmith keeps no copy, so save it first if
            you still need it. The rest of the file stays as it is. Programs that read the key from this file stop
            working.
          </>
        ) : (
          <>
            They are deleted for good and Locksmith keeps no copy, so save the ones you still need first. The rest of
            each file stays as it is. Programs that read the keys from these files stop working.
            <span className="mt-3 block max-h-40 overflow-y-auto font-mono text-xs wrap-anywhere">
              {files.map((file) => (
                <span key={file} className="block py-0.5">
                  {file}, {list.format(new Set(removing.filter((f) => f.file === file).map(linesOf)))}
                </span>
              ))}
            </span>
          </>
        )}
      </ConfirmDialog>
      {moving?.change && <MoveKey finding={moving} change={moving.change} onClose={() => setMoving(undefined)} />}
    </TooltipProvider>
  );
}
