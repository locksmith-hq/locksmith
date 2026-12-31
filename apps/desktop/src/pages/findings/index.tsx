import { Fragment, useState } from "react";
import { ChevronDown, FolderPlus, SquareArrowOutUpRight, Trash2 } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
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
import { messageOf, remembered } from "../../lib/bridge";
import { useActivity } from "../home/overview";
import { Secrets, useMoments } from "./Counts";
import { intoView, useActions } from "./actions";
import { kindOf, linesText, list, lookOf } from "./kind";
import { Resolved } from "./Resolved";
import { severityOf, SORTS, sorted, type Sort } from "./severity";
import { addFolder, scan, useFindings, type Finding } from "./store";
import { Temporary } from "./Temporary";
import { useTemporary } from "./saved";

export { Item } from "./Item";

export const useCount = (): number | undefined => useFindings().report?.findings.length;

const canRemove = (f: Finding) => f.removes !== null;

function KindIcon({ rule }: { rule: string }) {
  const { icon: Icon, color } = lookOf(rule);
  return <Icon className={`size-4 shrink-0 ${color}`} />;
}

/** A column's name, which sorts by it, and the other way round when it already does. */
function SortHead(p: { of: Sort["key"]; sort: Sort; onSort: (s: Sort) => void; className?: string }) {
  const { label, first } = SORTS[p.of];
  const on = p.sort.key === p.of;
  const now = p.sort.turned ? (first === "ascending" ? "descending" : "ascending") : first;
  return (
    <TableHead aria-sort={on ? now : undefined} className={p.className}>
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

/** Sorted and on the tab the user left it, when they come back from a finding. */
const LEFT = "findings";
interface Left {
  tab?: string;
  sort?: Sort;
}
const left = () => (remembered().get(LEFT) ?? {}) as Left;
const leave = (now: Left) => void remembered().set(LEFT, { ...left(), ...now });

export function Page({ go }: { go: (page: string) => void }) {
  const { report } = useFindings();
  const temporary = useTemporary();
  const count = (n = 0) => <span className="text-xs text-muted-foreground tabular-nums">{n}</span>;
  return (
    <Tabs defaultValue={left().tab ?? "open"} onValueChange={(tab) => leave({ tab })}>
      <TabsList variant="line" aria-label="Findings">
        <TabsTrigger value="open">Open {count(report?.findings.length)}</TabsTrigger>
        <TabsTrigger value="temporary">
          Temporary {count(temporary.data?.filter((s) => !s.dismissed).length)}
        </TabsTrigger>
        <TabsTrigger value="resolved">Resolved {count(report?.resolved.length)}</TabsTrigger>
      </TabsList>
      <TabsContent value="open">
        <Open go={go} />
      </TabsContent>
      <TabsContent value="temporary">
        <Temporary read={temporary} go={go} />
      </TabsContent>
      <TabsContent value="resolved">
        <Resolved rows={report?.resolved ?? []} go={go} />
      </TabsContent>
    </Tabs>
  );
}

function Open({ go }: { go: (page: string) => void }) {
  const { report, error, scanning } = useFindings();
  const { actionsOf, open, remove, failed, setFailed, dialogs } = useActions();
  const { timesOf, momentsAt, blocksAt, unknown } = useMoments(useActivity());
  const [picked, setPicked] = useState(new Set<number>());
  const [sort, setSort] = useState<Sort>(left().sort ?? { key: "severity", turned: false });
  const sortBy = (next: Sort) => {
    leave({ sort: next });
    setSort(next);
  };
  const toggle = (ids: Set<number>, id: number) =>
    ids.has(id) ? new Set([...ids].filter((i) => i !== id)) : new Set([...ids, id]);
  // A selected key may be gone from its file since.
  const removable = report?.findings.filter(canRemove) ?? [];
  const selected = removable.filter((f) => picked.has(f.id));
  const leftOut = report?.folders.filter((f) => !f.added).map((f) => f.name) ?? [];
  const add = async (name: string, on: boolean) => {
    setFailed(undefined);
    try {
      await addFolder(name, on);
    } catch (e) {
      setFailed({ why: messageOf(e) });
    }
  };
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
              <Button type="button" variant="destructive" size="sm" onClick={() => remove(selected)}>
                <Trash2 />
                Remove from {new Set(selected.map((f) => f.file)).size === 1 ? "file" : "files"}
              </Button>
            </ActionBar>
          </div>
          <Table resizable="findings">
            <TableHeader>
              <TableRow>
                <TableHead className="w-px" resizes={false}>
                  <Checkbox
                    aria-label="Select all"
                    disabled={!removable.length}
                    checked={selected.length > 0 && (selected.length === removable.length || "indeterminate")}
                    onCheckedChange={(on) => setPicked(new Set(on === true ? removable.map((f) => f.id) : []))}
                  />
                </TableHead>
                <SortHead of="file" sort={sort} onSort={sortBy} />
                <SortHead of="type" sort={sort} onSort={sortBy} className="max-lg:hidden" />
                <SortHead of="confidence" sort={sort} onSort={sortBy} className="max-lg:hidden" />
                <SortHead of="severity" sort={sort} onSort={sortBy} />
                <SortHead of="secrets" sort={sort} onSort={sortBy} />
                <TableHead className="w-px" resizes={false}>
                  Actions
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sorted(report.findings, sort, timesOf).map((f) => {
                const name = `${f.file}, ${linesText(f.lines)}`;
                const severity = severityOf(f.rule);
                const why = failed?.id === f.id ? failed.why : undefined;
                return (
                  <Fragment key={f.id}>
                    <TableRow
                      data-state={selected.includes(f) ? "selected" : undefined}
                      className={`cursor-pointer ${why ? "border-b-0" : ""}`}
                      onClick={(e) => {
                        // Its own buttons do something else, and so does a menu or a window that one of them opened.
                        const on = e.target as Element;
                        if (e.currentTarget.contains(on) && !on.closest("button")) go(`findings/${f.page}`);
                      }}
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
                          className="flex w-full items-center gap-2.5 rounded-md text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                          onClick={() => go(`findings/${f.page}`)}
                        >
                          <KindIcon rule={f.rule} />
                          <span className="min-w-0">
                            <span className="block font-mono text-xs font-medium wrap-anywhere">{f.file}</span>
                            <span className="block text-xs text-muted-foreground">
                              {linesText(f.lines).replace("l", "L")}
                              {/* A narrow window has no room for these columns. */}
                              <span className="lg:hidden">
                                , {kindOf(f.rule)}, {f.sure ? "high" : "medium"} confidence
                              </span>
                            </span>
                          </span>
                        </button>
                      </TableCell>
                      <TableCell className="min-w-36 whitespace-normal max-lg:hidden">{kindOf(f.rule)}</TableCell>
                      <TableCell className="max-lg:hidden">{f.sure ? "High" : "Medium"}</TableCell>
                      <TableCell>
                        <Pill tone={severity.tone} className={severity.look}>
                          {severity.name}
                        </Pill>
                      </TableCell>
                      <TableCell>
                        <Secrets
                          file={f}
                          times={timesOf(f)}
                          moments={momentsAt(f)}
                          blocks={blocksAt(f)}
                          unknown={unknown}
                        />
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
                                onClick={() => open(f)}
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
                    {why && (
                      <TableRow className="hover:bg-transparent!">
                        <TableCell />
                        <TableCell colSpan={6} className="pt-0 pb-4 whitespace-normal">
                          <Alert variant="destructive">
                            <AlertDescription>{why}</AlertDescription>
                          </Alert>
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
      {dialogs}
    </TooltipProvider>
  );
}
