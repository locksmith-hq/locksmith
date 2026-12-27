import { Badge } from "@locksmith-hq/ui/badge";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { kindOf } from "./kind";
import type { Resolved as Row } from "./store";

const HOW = { moved: "Moved to workspace", removed: "Removed" };

/** Keys that are no longer in their files, so nothing is left to do. */
export function Resolved({ rows }: { rows: Row[] }) {
  if (!rows.length)
    return (
      <EmptyState title="Nothing resolved yet">
        Keys you move to the workspace or remove from a file show here for 30 days.
      </EmptyState>
    );
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>File path</TableHead>
          <TableHead>Type</TableHead>
          <TableHead>Status</TableHead>
          <TableHead>Resolved</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((r, i) => (
          <TableRow key={i}>
            <TableCell className="w-full whitespace-normal">
              <span className="block font-mono text-xs font-medium wrap-anywhere">{r.file}</span>
              {r.name && <span className="block font-mono text-xs text-muted-foreground wrap-anywhere">{r.name}</span>}
            </TableCell>
            <TableCell className="whitespace-normal lg:min-w-36">{kindOf(r.rule)}</TableCell>
            <TableCell>
              <Badge variant={r.how === "moved" ? "default" : "secondary"}>{HOW[r.how]}</Badge>
            </TableCell>
            <TableCell>
              <TimeStamp at={r.at} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
