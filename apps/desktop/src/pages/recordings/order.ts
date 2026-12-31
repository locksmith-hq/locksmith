// In which order the list shows its rows. It is by their last update when the list opens. From then on a row keeps its
// place while agents work, because one that moves cannot be read or pressed; only what begins comes on top, and not even
// that while the user is busy with the rows. No React in here.
import type { Conversation } from "./recordings-conversations";

type Row = Pick<Conversation, "key" | "last_at" | "started" | "conversation" | "computer_id"> & {
  name?: string;
  runs?: { id: string; name?: string }[];
};

export interface Order {
  /** Which list this is. Another one, such as of a search, is ordered anew. */
  list: string;
  /** The last update of all rows when the list was opened: what was updated later and was not there is new. */
  opened: number;
  /** From the top down, also what is not shown now, with when each was started last. */
  rows: Map<string, number>;
  /** How many began that are not on top yet. */
  waiting: number;
}

/** What a row is for as long as the list is open. A recording that was changed here gets another id at the server. */
const idOf = (r: Row) => (r.conversation || !r.name ? r.key : `${r.computer_id}:${r.name}`);
/** The order after agents that were only opened began a conversation: such a row is still the same one. */
function named(rows: Row[], had: Order): Order {
  const now = new Map<string, string>();
  for (const r of rows) {
    if (!r.conversation || had.rows.has(r.key)) continue;
    const was = r.runs?.map((p) => `${r.computer_id}:${p.name}`).find((id) => had.rows.has(id));
    if (was) now.set(was, r.key);
  }
  return now.size ? { ...had, rows: new Map([...had.rows].map(([id, at]) => [now.get(id) ?? id, at])) } : had;
}
const at = (r: Row) => Date.parse(r.last_at);

/** The order with these rows in it. While `held`, what begins waits. */
export function ordered(rows: Row[], list: string, before?: Order, held = false): Order {
  const sorted = [...rows].sort((a, b) => at(b) - at(a));
  const entries = (of: Row[]) => of.map((r) => [idOf(r), r.started] as const);
  if (before?.list !== list || !before.rows.size)
    return { list, opened: sorted[0] ? at(sorted[0]) : 0, rows: new Map(entries(sorted)), waiting: 0 };
  const had = named(rows, before);
  // An agent that is started again in a conversation begins too. Older runs that load only make the start earlier.
  const begins = (r: Row) => {
    const started = had.rows.get(idOf(r));
    return started === undefined ? at(r) > had.opened : r.started > started;
  };
  const began = sorted.filter(begins);
  const top = new Map(held ? [] : entries(began));
  const older = sorted.filter((r) => !had.rows.has(idOf(r)) && !began.includes(r));
  const waiting = held ? began.length : 0;
  if (top.size + older.length === 0 && waiting === had.waiting) return had;
  const kept = [...had.rows].filter(([id]) => !top.has(id));
  return { ...had, rows: new Map([...top, ...kept, ...entries(older)]), waiting };
}

/** The rows in that order, without the new ones that wait. */
export function inOrder<R extends Row>(rows: R[], order: Order): R[] {
  const place = new Map([...order.rows.keys()].map((id, i) => [id, i]));
  return rows.filter((r) => place.has(idOf(r))).sort((a, b) => place.get(idOf(a))! - place.get(idOf(b))!);
}

/** Agents that work at the same time take turns at being the last: that is no reason to order them again. */
const TURNS = 60_000;

/** Whether a row was updated well after one that is above it. */
export function isStale(rows: Row[]): boolean {
  let oldest = Infinity;
  return rows.some((r) => {
    oldest = Math.min(oldest, at(r));
    return at(r) - oldest > TURNS;
  });
}
