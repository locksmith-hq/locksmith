// Both graphs of the side panel, and the same ones large in the middle of the window.
import { useState, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Dialog, DialogContent, DialogTitle } from "@locksmith-hq/ui/dialog";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ChartNoAxesGantt, Expand, Waypoints } from "lucide-react";
import type { Run } from "./execution";
import { ExecutionTimeline } from "./execution-timeline";
import type { Connection } from "./path-layout";
import type { Picked } from "./picked";
import type { Row } from "./recording-findings";
import { SecretPath } from "./secret-path";

type Graph = "path" | "time";

export function ActivityGraphs({
  title,
  routes,
  others,
  runs,
  rows,
  working,
  picked,
  onPart,
  onRun,
  facts,
}: {
  /** What the activity is of: the name of the large one for screen readers. */
  title: string;
  /** The findings whose way is known. */
  routes: Row[];
  others: Connection[];
  runs: Run[];
  rows: Row[];
  working: boolean;
  picked?: Picked;
  onPart: (picked: Picked) => void;
  onRun: (picked: Picked) => void;
  /** What is known of what is picked. */
  facts: ReactNode;
}) {
  const [graph, setGraph] = useState<Graph>();
  const [large, setLarge] = useState(false);
  const path = routes.length > 0 || others.length > 0;
  const shown = graph ?? (routes.length > 0 || !runs.length ? "path" : "time");
  const which = (
    <ToggleGroup
      type="single"
      variant="outline"
      size="sm"
      spacing={0}
      aria-label="Graph"
      value={shown}
      onValueChange={(to) => to && setGraph(to as Graph)}
    >
      <ToggleGroupItem value="path" disabled={!path}>
        <Waypoints aria-hidden="true" />
        Secret path
      </ToggleGroupItem>
      <ToggleGroupItem value="time" disabled={!runs.length}>
        <ChartNoAxesGantt aria-hidden="true" />
        Execution timeline
      </ToggleGroupItem>
    </ToggleGroup>
  );
  const drawn = (big: boolean) =>
    shown === "path" ? (
      <SecretPath routes={routes} others={others} picked={picked} onPick={onPart} large={big} />
    ) : (
      <ExecutionTimeline runs={runs} rows={rows} working={working} picked={picked} onPick={onRun} large={big} />
    );
  return (
    <section className="grid grid-cols-1 gap-2" aria-label="Activity">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="m-0 text-base font-semibold">Activity</h3>
        {which}
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="ml-auto"
          aria-haspopup="dialog"
          onClick={() => setLarge(true)}
        >
          <Expand aria-hidden="true" />
          Enlarge
        </Button>
      </div>
      {drawn(false)}
      {/* It is announced when it changes, and what is announced is not hidden behind a dialog. */}
      {facts && !large && <div className="mt-4">{facts}</div>}
      <Dialog open={large} onOpenChange={setLarge}>
        <DialogContent className="flex h-[92vh] w-[95vw] max-w-[1800px] flex-col gap-3" aria-describedby={undefined}>
          <div className="flex flex-wrap items-center gap-3 pr-10">
            <DialogTitle className="sr-only">{title}</DialogTitle>
            {which}
          </div>
          {drawn(true)}
          {facts && <div className="max-h-[28%] flex-none overflow-y-auto">{facts}</div>}
        </DialogContent>
      </Dialog>
    </section>
  );
}
