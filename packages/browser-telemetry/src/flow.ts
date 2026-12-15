// Critical flows in the browser. Code that belongs to a declared flow runs inside `withFlow`, and an error it throws is
// reported with the tag `critical_flow=<id>`, which the alert rules match on. The ids are the ones the observability
// design declares (`console.secret_reveal`, the browser decrypt of a share link, is the browser's own); a later change
// generates them from the Rust registry into TypeScript, until then they are plain strings.

const FLOW = Symbol.for("locksmith.critical_flow");

type Marked = { [FLOW]?: string };

/** Marks `error` as thrown from flow `id`, unless an inner flow marked it first. Primitives cannot carry a mark. */
function mark(error: unknown, id: string): void {
  if (error === null || (typeof error !== "object" && typeof error !== "function")) return;
  const e = error as Marked;
  if (e[FLOW] !== undefined) return;
  try {
    Object.defineProperty(e, FLOW, { value: id, enumerable: false, configurable: true });
  } catch {
    // A frozen error stays unmarked.
  }
}

/** The flow `error` was thrown from, or undefined. */
export function flowOf(error: unknown): string | undefined {
  if (error === null || (typeof error !== "object" && typeof error !== "function")) return undefined;
  const id = (error as Marked)[FLOW];
  return typeof id === "string" ? id : undefined;
}

/**
 * Runs `fn` as part of critical flow `flowId`. Whatever it throws, or the promise it returns rejects with, is marked
 * with the flow and passed on unchanged; the result is returned as is.
 */
export function withFlow<T>(flowId: string, fn: () => T): T {
  let result: T;
  try {
    result = fn();
  } catch (e) {
    mark(e, flowId);
    throw e;
  }
  if (result instanceof Promise)
    return result.catch((e: unknown) => {
      mark(e, flowId);
      throw e;
    }) as T;
  return result;
}
