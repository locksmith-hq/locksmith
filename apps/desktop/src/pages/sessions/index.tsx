import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return (
    <EmptyState title="No sessions yet">
      What each agent did shows here once one has worked on this computer.
    </EmptyState>
  );
}
