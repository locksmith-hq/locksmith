import { Button } from "@locksmith-hq/ui/button";
import { RefreshCw } from "lucide-react";
import { refreshNow, useLiveLost } from "./live-updates";

/**
 * Says that the page no longer hears of changes (a proxy or the network cut the connection), and reads everything again
 * on a click. Nothing shows while live updates work, or where the server has none.
 */
export function LiveNotice() {
  if (!useLiveLost()) return null;
  return (
    <Button
      variant="ghost"
      size="sm"
      className="text-muted-foreground"
      title="Changes others make show after a refresh. The console keeps trying to connect."
      onClick={refreshNow}
    >
      <RefreshCw />
      Live updates are off
    </Button>
  );
}
