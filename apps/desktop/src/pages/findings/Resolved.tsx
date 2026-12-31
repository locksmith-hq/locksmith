import { Badge } from "@locksmith-hq/ui/badge";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { kindOf } from "./kind";
import type { Resolved as Row } from "./store";

export const HOW = { moved: "Moved to workspace", removed: "Removed" };

/** Keys that are no longer in their files, so nothing is left to do. */
export function Resolved({ rows, go }: { rows: Row[]; go: (page: string) => void }) {
  if (!rows.length)
    return (
      <EmptyState title="Nothing resolved yet">
        Keys you move to the workspace or remove from a file show here for 30 days.
      </EmptyState>
    );
  return (
    <Table resizable="findings-resolved">
      <TableHeader>
        <TableRow>
          <TableHead>File path</TableHead>
          <TableHead>Type</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Resolved</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((r) => (
          <TableRow key={r.page} className="cursor-pointer" onClick={() => go(`findings/${r.page}`)}>
            <TableCell className="w-full whitespace-normal">
              {/* A click on it is the row's. */}
              <button
                type="button"
                className="rounded-md text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
              >
                <span className="block font-mono text-xs font-medium wrap-anywhere">{r.file}</span>
                {r.name && (
                  <span className="block font-mono text-xs text-muted-foreground wrap-anywhere">{r.name}</span>
                )}
              </button>
            </TableCell>
            <TableCell className="whitespace-normal lg:min-w-36">{kindOf(r.rule)}</TableCell>
            <TableCell>
              <Badge variant={r.how === "moved" ? "default" : "secondary"}>{HOW[r.how]}</Badge>
            </TableCell>
            <TableCell onClick={(e) => e.stopPropagation()}>
              <TimeStamp at={r.at} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
