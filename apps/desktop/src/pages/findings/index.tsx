import { useState } from "react";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@locksmith-hq/ui/accordion";
import { FolderInput, SquareArrowOutUpRight, Trash2 } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { messageOf } from "../../lib/bridge";
import { Details, type Action } from "./Details";
import { kindOf, lookOf } from "./kind";
import { MoveKey } from "./MoveKey";
import { bySeverity } from "./severity";
import { openFile, removeKeys, scan, useFindings, type Finding } from "./store";

export const useCount = (): number | undefined => useFindings().report?.findings.length;

const list = new Intl.ListFormat("en");

const linesOf = ({ line, removes }: Finding) =>
  removes && removes > 1 ? `lines ${line} to ${line + removes - 1}` : `line ${line}`;

const canRemove = (f: Finding) => f.removes !== null;

/** Selects all of `of` that can be removed, or none of them. */
function SelectAll(p: {
  label: string;
  of: Finding[];
  picked: Set<number>;
  onPick: (ids: number[], on: boolean) => void;
}) {
  const ids = p.of.filter(canRemove).map((f) => f.id);
  const on = ids.filter((id) => p.picked.has(id)).length;
  return (
    <Checkbox
      aria-label={p.label}
      disabled={!ids.length}
      checked={on === 0 ? false : on === ids.length ? true : "indeterminate"}
      onCheckedChange={() => p.onPick(ids, on < ids.length)}
    />
  );
}

function KindTile({ rule }: { rule: string }) {
  const { icon: Icon, color, tile } = lookOf(rule);
  return (
    <ItemMedia variant="icon" className={`${color} ${tile}`}>
      <Icon />
    </ItemMedia>
  );
}

// The list may be scrolled when a message appears above it.
const intoView = (e: HTMLElement | null) => e?.scrollIntoView?.({ block: "center" });

export function Page() {
  const { report, error, scanning } = useFindings();
  const [moving, setMoving] = useState<Finding>();
  const [removing, setRemoving] = useState<Finding[]>([]);
  const [picked, setPicked] = useState(new Set<number>());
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
  const pick = (ids: number[], on: boolean) =>
    setPicked((was) => (on ? new Set([...was, ...ids]) : new Set([...was].filter((id) => !ids.includes(id)))));
  // A file read again gives its findings new numbers, so what was selected there no longer is.
  const selected = report?.findings.filter((f) => canRemove(f) && picked.has(f.id)) ?? [];
  const files = [...new Set(removing.map((f) => f.file))];
  const one = removing.length === 1 ? removing[0] : undefined;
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
              {report.left_out.length > 0 && ` ${list.format(report.left_out)} are not scanned.`}
            </>
          )}
        </p>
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
        <div className="grid gap-6">
          <div className="sticky -top-7 z-10 -mb-3 flex min-h-13 items-center gap-3 bg-background pl-[17px]">
            <label className="flex items-center gap-2.5 text-sm">
              <SelectAll label="Select all" of={report.findings} picked={picked} onPick={pick} />
              Select all
            </label>
            <ActionBar count={selected.length} noun="findings" onClear={() => setPicked(new Set())} className="ml-auto">
              <Button type="button" variant="destructive" size="sm" onClick={() => setRemoving(selected)}>
                <Trash2 />
                Remove from {new Set(selected.map((f) => f.file)).size === 1 ? "file" : "files"}
              </Button>
            </ActionBar>
          </div>
          {bySeverity(report.findings).map(({ severity, findings }) => (
            <section key={severity.name} aria-label={severity.name}>
              <h2 className="mb-2.5 flex items-center gap-2.5 pl-[17px] text-sm text-muted-foreground">
                <SelectAll label={`Select all ${severity.name}`} of={findings} picked={picked} onPick={pick} />
                <Pill tone={severity.tone} className={severity.look}>
                  {severity.name}
                </Pill>
                {findings.length}
              </h2>
              <Accordion type="multiple" asChild>
                <ul className="rounded-lg border">
                  {findings.map((f) => (
                    <AccordionItem key={f.id} value={String(f.id)} asChild>
                      <li>
                        <Item size="sm" className="flex-nowrap [&>h3]:min-w-0 [&>h3]:flex-1">
                          <Checkbox
                            aria-label={`Select ${f.file}, line ${f.line}`}
                            disabled={!canRemove(f)}
                            checked={canRemove(f) && picked.has(f.id)}
                            onCheckedChange={(on) => pick([f.id], on === true)}
                          />
                          <AccordionTrigger className="min-w-0 items-center gap-2.5 py-0 hover:no-underline">
                            <KindTile rule={f.rule} />
                            <ItemContent className="min-w-0">
                              <ItemTitle className="font-mono break-all">
                                {f.file}, line {f.line}
                              </ItemTitle>
                              <ItemDescription>
                                {kindOf(f.rule)} · {f.sure ? "High" : "Medium"} confidence
                              </ItemDescription>
                            </ItemContent>
                          </AccordionTrigger>
                          <ItemActions className="gap-1">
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
                            <RowActions name={`${f.file}, line ${f.line}`} actions={actionsOf(f)} className="w-max" />
                          </ItemActions>
                        </Item>
                        {failed?.id === f.id && (
                          <Alert variant="destructive" className="mx-4 mb-3 w-auto">
                            <AlertDescription>{failed.why}</AlertDescription>
                          </Alert>
                        )}
                        {/* Its own height, so text that wraps in a narrower window is not cut off. */}
                        <AccordionContent className="h-auto pr-4 pb-4 pl-21 [&_p:not(:last-child)]:mb-0">
                          <Details finding={f} actions={actionsOf(f)} />
                        </AccordionContent>
                      </li>
                    </AccordionItem>
                  ))}
                </ul>
              </Accordion>
            </section>
          ))}
        </div>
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
