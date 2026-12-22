import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";

/**
 * What the console shows when a screen throws while rendering (the root error boundary in ./main.tsx): a calm page
 * with one way on, never a blank one. It says nothing about the error, which may hold data from the page.
 */
export function CrashScreen() {
  return (
    <main className="grid min-h-svh place-items-center bg-background p-6">
      <EmptyState
        kind="error"
        title="This page stopped working"
        className="max-w-md"
        action={<Button onClick={() => location.reload()}>Reload the page</Button>}
      >
        Something unexpected went wrong while showing it. Reload to continue where you were.
      </EmptyState>
    </main>
  );
}
