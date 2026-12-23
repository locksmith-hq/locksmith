// What the lab's components share. Classes are kept whole here so Tailwind sees them.
import type { KeyboardEvent, ReactNode } from "react";

/** One candidate in the lab. `id` is how a pick is named, so it never changes. */
export interface Candidate {
  id: string;
  name: string;
  /** The console page it is for. */
  where: string;
  /** What is wrong there today, and what this does about it. */
  why: string;
  /** What it would take the place of in the console, if anything. */
  replaces?: string;
  demo: () => ReactNode;
}

/** A flat plate: the kit's card without its padding. */
export const plate = "rounded-xl border bg-card text-card-foreground";
/** The kit's keyboard ring, for a control the kit does not draw. */
export const ring = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand";
/** The same ring drawn inside, for controls that touch their neighbours. */
export const ringIn = "focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-brand";
export const small = "text-[length:var(--font-size-sm)] leading-[18px]";
export const quiet = "text-xs text-muted-foreground";
export const mono = "font-mono text-xs [font-variant-ligatures:none]";
/** A control that presses: a flat row or cell that darkens a step. */
export const press = "cursor-pointer transition-colors duration-120 hover:bg-state-hover active:bg-state-active";

export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en")} ${n === 1 ? one : many}`;

/**
 * Arrow keys, Home and End in a grid of `[data-cell="row,column"]` controls. Moves the focus and returns the new cell,
 * which the caller makes the one Tab stop of the grid.
 */
export function gridMove(e: KeyboardEvent<HTMLElement>, rows: number, cols: number): [number, number] | null {
  const at = (e.target as HTMLElement).closest<HTMLElement>("[data-cell]")?.dataset.cell;
  if (!at) return null;
  const [r, c] = at.split(",").map(Number);
  const to: Record<string, [number, number]> = {
    ArrowUp: [r - 1, c],
    ArrowDown: [r + 1, c],
    ArrowLeft: [r, c - 1],
    ArrowRight: [r, c + 1],
    Home: [r, 0],
    End: [r, cols - 1],
  };
  const next = to[e.key];
  if (!next || next[0] < 0 || next[1] < 0 || next[0] >= rows || next[1] >= cols) return null;
  e.preventDefault();
  e.currentTarget.querySelector<HTMLElement>(`[data-cell="${next.join(",")}"]`)?.focus();
  return next;
}
