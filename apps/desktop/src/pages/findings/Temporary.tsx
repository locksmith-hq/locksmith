// The secrets that agents saved in temporary files. Nothing is left to do about most of them, so each can be dismissed.
import { useState } from "react";
import { RotateCcw, SquareArrowOutUpRight, X, type LucideIcon } from "lucide-react";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { PagerBar } from "@locksmith-hq/ui/pager-bar";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { messageOf } from "../../lib/bridge";
import type { Read } from "../../lib/read";
import { readsFrom } from "../recordings/recordings-search";
import { AgentIcon, FIRST_PAGE } from "../recordings/recordings-table";
import { STATES, dismiss, isLeft, lookOfSecret, moreOf, partsOf, pathOf, runOf, secretOf, type Saved } from "./saved";
import { useFile } from "./TakeOut";

const SIZES = [25, 50, 100];

function Secret({ of: s }: { of: Saved }) {
  const { icon: Icon, color } = lookOfSecret(s);
  return (
    <>
      <Icon className={`size-4 shrink-0 ${color}`} aria-hidden="true" />
      <span className="min-w-0">
        <span className={`block font-medium wrap-anywhere ${s.name ? "font-mono text-xs" : ""}`}>{secretOf(s)}</span>
        <span className="block truncate text-xs text-muted-foreground" title={s.from && pathOf(s.from)}>
          {s.from ? `From ${partsOf(s.from).name}` : s.kind ? "Recognized by its format" : "Its name was not recorded"}
        </span>
      </span>
    </>
  );
}

function Do(p: { label: string; name: string; icon: LucideIcon; run: () => void }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={`${p.label} ${p.name}`} onClick={p.run}>
          <p.icon />
        </Button>
      </TooltipTrigger>
      <TooltipContent>{p.label}</TooltipContent>
    </Tooltip>
  );
}

export function Temporary({ read, go }: { read: Read<Saved[] | null>; go: (page: string) => void }) {
  const { data, error, again } = read;
  const [picked, setPicked] = useState(new Set<string>());
  const [old, setOld] = useState(false);
  const [at, setAt] = useState(FIRST_PAGE);
  const { open, remove, failed, setFailed, dialog } = useFile(again);
  if (data === undefined && !error) return <Loader label="Reading the recordings" />;

  const hidden = data?.filter((s) => s.dismissed) ?? [];
  // Once all of them are back, there is no list of dismissed ones to stay on.
  const past = old && hidden.length > 0;
  const rows = past ? hidden : (data?.filter((s) => !s.dismissed) ?? []);
  const selected = rows.filter((s) => picked.has(s.key));
  const page = Math.min(at.page, Math.max(1, Math.ceil(rows.length / at.size)));
  const put = async (some: Saved[]) => {
    setFailed(undefined);
    try {
      await dismiss(some, !past);
      setPicked(new Set());
    } catch (e) {
      setFailed(messageOf(e));
    }
    again();
  };
  const show = (dismissed: boolean) => {
    setOld(dismissed);
    setPicked(new Set());
    setAt(FIRST_PAGE);
  };
  const verb = past ? "Restore" : "Dismiss";
  const why = failed ?? error;
  return (
    <TooltipProvider delayDuration={300}>
      {why && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{why}</AlertDescription>
        </Alert>
      )}
      {data === null && (
        <EmptyState
          title="This computer is not recorded"
          action={
            <Button type="button" variant="outline" onClick={() => go("recordings")}>
              Go to Recordings
            </Button>
          }
        >
          Once it is, the secrets that agents save in temporary files show here.
        </EmptyState>
      )}
      {data && (rows.length > 0 || hidden.length > 0) && (
        <div className="sticky -top-7 z-10 -mt-3 flex min-h-14 items-center justify-between gap-3 bg-background">
          <span className="text-sm text-muted-foreground">
            {rows.length} {rows.length === 1 ? "secret" : "secrets"} {past ? "dismissed" : "saved in temporary files"}
          </span>
          {selected.length > 0 ? (
            <ActionBar count={selected.length} noun="secrets" onClear={() => setPicked(new Set())}>
              <Button type="button" variant="outline" size="sm" onClick={() => void put(selected)}>
                {verb}
              </Button>
            </ActionBar>
          ) : (
            <span className="flex gap-2">
              {hidden.length > 0 && (
                <Button type="button" variant="ghost" size="sm" onClick={() => show(!past)}>
                  {past ? "Hide dismissed" : "Show dismissed"}
                </Button>
              )}
              {!past && rows.length > 0 && (
                <Button type="button" variant="outline" size="sm" onClick={() => void put(rows)}>
                  Dismiss all
                </Button>
              )}
            </span>
          )}
        </div>
      )}
      {data && !rows.length && (
        <EmptyState title={hidden.length ? "All dismissed" : "No secrets in temporary files"}>
          Secrets that agents save in temporary files show here, also after the file is deleted.
        </EmptyState>
      )}
      {rows.length > 0 && (
        <Table aria-label="Secrets in temporary files" resizable="temporary">
          <TableHeader>
            <TableRow>
              <TableHead className="w-px" resizes={false}>
                <Checkbox
                  aria-label="Select all"
                  checked={selected.length > 0 && (selected.length === rows.length || "indeterminate")}
                  onCheckedChange={(on) => setPicked(new Set(on === true ? rows.map((s) => s.key) : []))}
                />
              </TableHead>
              <TableHead>Secret</TableHead>
              <TableHead>Recording</TableHead>
              <TableHead className="w-full">Temporary file</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Saved</TableHead>
              <TableHead className="w-px" resizes={false}>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.slice((page - 1) * at.size, page * at.size).map((s) => {
              const run = runOf(s);
              const file = partsOf(s.path);
              const name = `${secretOf(s)} in ${pathOf(s.path)}`;
              const on = picked.has(s.key);
              return (
                <TableRow
                  key={s.key}
                  data-state={on ? "selected" : undefined}
                  className="cursor-pointer"
                  onClick={(e) => {
                    const target = e.target as Element;
                    if (e.currentTarget.contains(target) && !target.closest("button"))
                      go(`findings/temporary-${s.key}`);
                  }}
                >
                  <TableCell>
                    <Checkbox
                      aria-label={`Select ${name}`}
                      checked={on}
                      onCheckedChange={() =>
                        setPicked(new Set(on ? [...picked].filter((k) => k !== s.key) : [...picked, s.key]))
                      }
                    />
                  </TableCell>
                  <TableCell className="min-w-56 whitespace-normal max-lg:min-w-28">
                    <button
                      type="button"
                      aria-label={name}
                      className="flex w-full items-center gap-2.5 rounded-md text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                      onClick={() => go(`findings/temporary-${s.key}`)}
                    >
                      <Secret of={s} />
                    </button>
                  </TableCell>
                  <TableCell className="min-w-72 whitespace-normal max-lg:min-w-28">
                    <span className="flex items-center gap-2.5">
                      <AgentIcon agent={run.agent} />
                      <span className="min-w-0">
                        <button
                          type="button"
                          className="line-clamp-2 rounded-sm text-left font-medium wrap-anywhere outline-none hover:underline focus-visible:ring-3 focus-visible:ring-ring/50"
                          dir={readsFrom(run.title)}
                          title={run.title}
                          onClick={() => go(`recordings/${s.recording}`)}
                        >
                          {run.title}
                        </button>
                        <span className="block text-xs text-muted-foreground">{run.by}</span>
                      </span>
                    </span>
                  </TableCell>
                  <TableCell className="w-full max-w-0" title={pathOf(s.path)}>
                    <span className="block truncate font-mono text-xs font-medium">{file.name}</span>
                    {/* Cut at its beginning: its end tells one folder from another. */}
                    <span className="block truncate text-left text-xs text-muted-foreground" dir="rtl">
                      <bdi>{file.folder}</bdi>
                    </span>
                  </TableCell>
                  <TableCell>
                    <Pill tone={isLeft(s) ? "warning" : undefined}>{STATES[s.state]}</Pill>
                    {moreOf(s) && (
                      <span
                        className="mt-0.5 block max-w-40 truncate in-data-resized:max-w-none text-xs text-muted-foreground"
                        title={s.moved_to ? pathOf(s.moved_to) : undefined}
                      >
                        {moreOf(s)}
                      </span>
                    )}
                  </TableCell>
                  <TableCell>
                    <TimeStamp at={s.at} />
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end">
                      {s.state === "there" ? (
                        <>
                          <Do label="Open file" name={name} icon={SquareArrowOutUpRight} run={() => open(s)} />
                          <RowActions
                            name={name}
                            className="w-max"
                            actions={[
                              { label: verb, run: () => void put([s]) },
                              { label: "Remove secret", danger: true, run: () => remove(s) },
                            ]}
                          />
                        </>
                      ) : (
                        <Do label={verb} name={name} icon={past ? RotateCcw : X} run={() => void put([s])} />
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
      {dialog}
      {rows.length > SIZES[0]! && (
        <PagerBar
          className="mt-3 border-0 px-0"
          total={rows.length}
          noun="secrets"
          page={page}
          size={at.size}
          sizes={SIZES}
          onPageChange={(to, size) => setAt({ page: to, size })}
        />
      )}
    </TooltipProvider>
  );
}
