// Class strings and wording several components share. Written whole so Tailwind sees them; not a public subpath.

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
