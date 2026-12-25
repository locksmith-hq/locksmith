import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return (
    <EmptyState title="No agents yet">Agents show here by themselves when they start on this computer.</EmptyState>
  );
}
