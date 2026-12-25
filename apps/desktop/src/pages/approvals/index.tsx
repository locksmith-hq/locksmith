import { EmptyState } from "@locksmith-hq/ui/empty-state";

export const useCount = (): number | undefined => undefined;

export function Page() {
  return (
    <EmptyState title="No approvals yet">
      When an agent asks to do something that needs your yes, it shows here.
    </EmptyState>
  );
}
