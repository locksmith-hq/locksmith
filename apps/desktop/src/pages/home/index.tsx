import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return <EmptyState title="Nothing here yet">What agents are doing on this computer will show here.</EmptyState>;
}
