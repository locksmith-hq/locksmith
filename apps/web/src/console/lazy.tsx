// Console code that loads when it is first shown, so the first load carries the shell and not every page. After the
// first paint the rest is fetched one by one while the browser is idle, so opening a page later rarely waits.
import { Suspense, lazy, useState, type ComponentType, type ReactNode } from "react";
import { Skeleton } from "@locksmith-hq/ui/skeleton";

type Load = () => Promise<unknown>;
const waiting: Load[] = [];

// While a page's data loads: the page's shape in grey (UX review M7), under the title and tabs the shell already drew.
const PageLoader = () => (
  <div className="page-skeleton grid gap-3" role="status" aria-label="Loading">
    <Skeleton className="h-8 w-56" />
    <Skeleton className="h-4 w-96 max-w-full" />
    <div className="mt-3 grid gap-2 rounded-[14px] border border-border p-3">
      {[0, 1, 2, 3, 4].map((i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  </div>
);

const RELOADED = "ls-reloaded-for-code";

/**
 * A new release replaces the hashed files, so a tab left open asks for code that is gone. The page then loads again,
 * once, at the address it was opening; a second failure is a real one and is thrown.
 */
async function fetched<T>(load: () => Promise<T>): Promise<T> {
  try {
    const found = await load();
    sessionStorage.removeItem(RELOADED);
    return found;
  } catch (e) {
    if (sessionStorage.getItem(RELOADED)) throw e;
    sessionStorage.setItem(RELOADED, "1");
    location.reload();
    return new Promise<never>(() => undefined);
  }
}

/** The component `load` brings, behind the grey page shape (or `fallback`) until its code arrives. */
export function whenShown<P extends object>(
  load: () => Promise<ComponentType<P>>,
  fallback: ReactNode = <PageLoader />,
): ComponentType<P> {
  let ready: ComponentType<P> | undefined;
  const get = () => load().then((C) => (ready = C));
  waiting.push(get);
  const Later = lazy(() => fetched(get).then((C) => ({ default: C }))) as unknown as ComponentType<P>;
  return function WhenShown(props: P) {
    // Chosen once per mount: a switch from one to the other would drop the page's state.
    const [C] = useState<ComponentType<P>>(() => ready ?? Later);
    return (
      <Suspense fallback={fallback}>
        <C {...props} />
      </Suspense>
    );
  };
}

/** Load everything that is still waiting. Tests call it so a page renders at once. */
export const loadAll = () => Promise.all(waiting.splice(0).map((load) => load()));

/** Fetch the rest, one at a time, while the browser has nothing else to do. Never on a connection that saves data. */
export function loadWhenIdle() {
  if ((navigator as { connection?: { saveData?: boolean } }).connection?.saveData) return;
  const idle = window.requestIdleCallback?.bind(window) ?? ((f: () => void) => setTimeout(f, 200));
  const next = () => {
    const load = waiting.shift();
    // A failure here is silent: the page asks again when it is opened.
    if (load)
      void load().then(
        () => idle(next),
        () => undefined,
      );
  };
  idle(next);
}
