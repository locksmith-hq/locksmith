import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return <EmptyState title="No secrets yet">The secrets your agents may use show here, by name.</EmptyState>;
}
