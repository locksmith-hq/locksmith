// The two-factor code the server asks for before some approvals (a delete in production, say).
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { useCode } from "../../lib/code";
import { CodeField } from "../../shell/CodeField";

interface Props {
  /** The request the code is for. */
  what: string;
  onEntered: () => void;
  onClose: () => void;
}

export function Code({ what, onEntered, onClose }: Props) {
  const entry = useCode({ onEntered });
  const { app, recovery, ready, busy, error, submit, sendAgain } = entry;

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <form className="contents" onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>Two-factor authentication (2FA)</DialogTitle>
            <DialogDescription className="wrap-anywhere">
              {app === false
                ? "Enter the code we emailed you"
                : recovery
                  ? "Enter one of your recovery codes"
                  : "Enter the code from your authenticator app"}{" "}
              to approve {what}.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4">
            <CodeField of={entry} />
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
          </div>
          <DialogFooter>
            {app === false && (
              <Button type="button" variant="outline" disabled={busy} onClick={sendAgain}>
                Send another code
              </Button>
            )}
            <Button type="submit" disabled={!ready}>
              Continue
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
