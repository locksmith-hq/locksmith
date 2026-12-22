import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";

/** What a page shows when it throws while rendering (the error boundary in ./pages.tsx): a calm page, never a blank one. */
export function CrashScreen() {
  return (
    <div className="grid min-h-svh place-items-center p-6">
      <EmptyState
        kind="error"
        title="This page stopped working"
        className="max-w-md"
        action={<Button onClick={() => location.reload()}>Reload the page</Button>}
      >
        Something unexpected went wrong while showing it. Reload to try again.
      </EmptyState>
    </div>
  );
}
