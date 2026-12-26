import { useState } from "react";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@locksmith-hq/ui/accordion";
import { FolderInput, SquareArrowOutUpRight, Trash2 } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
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
import { openFile, removeKey, scan, useFindings, type Finding } from "./store";

export const useCount = (): number | undefined => useFindings().report?.findings.length;

const list = new Intl.ListFormat("en");

const linesOf = ({ line, removes }: Finding) =>
  removes && removes > 1 ? `lines ${line} to ${line + removes - 1}` : `line ${line}`;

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
  const [removing, setRemoving] = useState<Finding>();
  const [failed, setFailed] = useState<{ id: number; why: string }>();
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
  const actionsOf = (f: Finding): Action[] => [
    ...(f.change ? [{ label: "Move to workspace", main: true, icon: FolderInput, run: () => setMoving(f) }] : []),
    { label: "Open file", icon: SquareArrowOutUpRight, run: () => void run(f.id, openFile) },
    ...(f.removes !== null
      ? [{ label: "Remove from file", icon: Trash2, danger: true, run: () => setRemoving(f) }]
      : []),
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
          <AlertDescription>{failed.why}</AlertDescription>
        </Alert>
      )}
      {report && !report.findings.length && (
        <EmptyState title="No findings">
          No keys in the .env files, cloud credentials, shell profiles and agent settings on this computer.
        </EmptyState>
      )}
      {report && report.findings.length > 0 && (
        <div className="grid gap-6">
          {bySeverity(report.findings).map(({ severity, findings }) => (
            <section key={severity.name} aria-label={severity.name}>
              <h2 className="mb-2.5 flex items-center gap-2 text-sm text-muted-foreground">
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
                        <AccordionContent className="h-auto pr-4 pb-4 pl-14.5 [&_p:not(:last-child)]:mb-0">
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
        open={!!removing}
        onClose={() => setRemoving(undefined)}
        onConfirm={() => removing && run(removing.id, removeKey)}
        title={`Remove the key from ${removing?.file}?`}
        confirmLabel="Remove key"
        danger
      >
        {removing && `${kindOf(removing.rule)}, ${linesOf(removing)}.`} It is deleted for good and Locksmith keeps no
        copy, so save it first if you still need it. The rest of the file stays as it is. Programs that read the key
        from this file stop working.
      </ConfirmDialog>
      {moving?.change && <MoveKey finding={moving} change={moving.change} onClose={() => setMoving(undefined)} />}
    </TooltipProvider>
  );
}
