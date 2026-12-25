import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return <EmptyState title="No findings">Keys left in files on this computer show here.</EmptyState>;
}
