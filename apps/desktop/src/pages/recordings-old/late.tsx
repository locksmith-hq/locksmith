// Said while this computer has so much to do that the recorder hears of things minutes after they happened (`late.rs` of
// the recorder).
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { TriangleAlert } from "lucide-react";
import { call } from "../../lib/bridge";
import { useRead } from "../../lib/read";

export function Overloaded() {
  // The recorder tells when it changes, and the app when the recorder is gone (`follow.rs`). One that cannot say has
  // nothing to show.
  const { data } = useRead(() => call<number | null>("plugin:recordings|recorder_late"), ["recordings"]);
  if (!data) return null;
  return (
    <Alert role="status" className="mb-4 border-(--border)">
      <TriangleAlert className="text-(--warning-text)!" />
      <AlertDescription>
        <span className="font-medium text-foreground">This computer is overloaded</span>, so updates arrive about{" "}
        {data === 1 ? "a minute" : `${data} minutes`} late.
      </AlertDescription>
    </Alert>
  );
}
