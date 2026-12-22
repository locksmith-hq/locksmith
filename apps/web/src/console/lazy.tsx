// Console code that loads when it is first shown, so the first load carries the shell and not every page. After the
// first paint the rest is fetched one by one while the browser is idle, so opening a page later rarely waits.
import { Suspense, lazy, useEffect, useState, type ComponentType, type ReactNode } from "react";
import { toast } from "sonner";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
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

/**
 * What stands in for a part whose code did not arrive: the network dropped, or a new release replaced the hashed files
 * under a tab left open. Reloading brings the new files, but it also drops what the page holds, so the person decides.
 */
const NotLoaded = () => (
  <EmptyState
    kind="error"
    size="compact"
    title="This part did not load"
    action={
      <Button variant="outline" onClick={() => location.reload()}>
        Reload the page
      </Button>
    }
  >
    Check your connection, or reload to get the latest version of the console.
  </EmptyState>
);

/** The same for a part with no place of its own on the page, such as a dialog. */
function NotOpened() {
  useEffect(() => {
    toast.error("This did not load", {
      id: "code-not-loaded",
      description: "Check your connection, or reload to get the latest version of the console.",
      action: { label: "Reload", onClick: () => location.reload() },
    });
  }, []);
  return null;
}

/** A part made by [`whenShown`]. `fetch` brings its code ahead of time and rejects when it cannot. */
type Shown<P> = ComponentType<P> & { fetch: () => Promise<unknown> };

/**
 * The component `load` brings, behind the grey page shape (or `fallback`) until its code arrives. When it does not
 * arrive, only this part says so, and it asks again the next time it is shown.
 */
export function whenShown<P extends object>(
  load: () => Promise<ComponentType<P>>,
  fallback: ReactNode = <PageLoader />,
): Shown<P> {
  let ready: ComponentType<P> | undefined;
  const fetch = () => load().then((C) => (ready = C));
  waiting.push(fetch);
  const later = () =>
    lazy(() =>
      fetch().then(
        (C) => ({ default: C }),
        () => {
          Later = later();
          return { default: (fallback === null ? NotOpened : NotLoaded) as ComponentType<P> };
        },
      ),
    ) as unknown as ComponentType<P>;
  let Later = later();
  function WhenShown(props: P) {
    // Chosen once per mount: a switch from one to the other would drop the page's state.
    const [C] = useState<ComponentType<P>>(() => ready ?? Later);
    return (
      <Suspense fallback={fallback}>
        <C {...props} />
      </Suspense>
    );
  }
  return Object.assign(WhenShown, { fetch });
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
