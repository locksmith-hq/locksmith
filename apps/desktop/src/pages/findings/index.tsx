import { useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { kindOf, lookOf } from "./kind";
import { MoveKey } from "./MoveKey";
import { scan, useFindings, type Finding } from "./store";

export const useCount = (): number | undefined => useFindings().report?.findings.length;

const list = new Intl.ListFormat("en");

function KindTile({ rule }: { rule: string }) {
  const { icon: Icon, color, tile } = lookOf(rule);
  return (
    <ItemMedia variant="icon" className={`${color} ${tile}`}>
      <Icon />
    </ItemMedia>
  );
}

export function Page() {
  const { report, error, scanning } = useFindings();
  const [moving, setMoving] = useState<Finding>();
  if (!report && !error) return <Loader label="Looking for keys in your files" />;
  return (
    <>
      <div className="mb-5 flex min-h-9 items-center gap-3">
        <p className="min-w-0 flex-1 text-sm text-muted-foreground">
          {report && (
            <>
              Last scan <TimeStamp at={report.at} />, {report.files} {report.files === 1 ? "file" : "files"} read.
              {report.left_out.length > 0 && ` ${list.format(report.left_out)} are not scanned.`}
            </>
          )}
        </p>
        <Button type="button" variant="outline" disabled={scanning} onClick={() => void scan(true)}>
          {scanning && <Spinner />}
          Scan again
        </Button>
      </div>
      {error && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {report && !report.findings.length && (
        <EmptyState title="No findings">
          No keys in the .env files, cloud credentials, shell profiles and agent settings on this computer.
        </EmptyState>
      )}
      {report && report.findings.length > 0 && (
        <ul className="divide-y rounded-lg border" aria-label="Findings">
          {report.findings.map((f) => (
            <li key={f.id}>
              <Item size="sm">
                <KindTile rule={f.rule} />
                <ItemContent className="min-w-0">
                  <ItemTitle className="font-mono break-all">
                    {f.file}, line {f.line}
                  </ItemTitle>
                  <ItemDescription>{kindOf(f.rule)}</ItemDescription>
                </ItemContent>
                <ItemActions>
                  {f.change ? (
                    <Button type="button" variant="outline" size="sm" onClick={() => setMoving(f)}>
                      Move to workspace
                    </Button>
                  ) : (
                    <span className="text-xs text-muted-foreground">Remove it by hand</span>
                  )}
                </ItemActions>
              </Item>
            </li>
          ))}
        </ul>
      )}
      {moving?.change && <MoveKey finding={moving} change={moving.change} onClose={() => setMoving(undefined)} />}
    </>
  );
}
