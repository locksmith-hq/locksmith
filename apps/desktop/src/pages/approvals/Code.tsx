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
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { useCode } from "../../lib/code";

interface Props {
  /** The request the code is for. */
  what: string;
  onEntered: () => void;
  onClose: () => void;
}

export function Code({ what, onEntered, onClose }: Props) {
  const { app, code, setCode, busy, error, submit, sendAgain } = useCode({ onEntered });

  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <form className="contents" onSubmit={submit}>
          <DialogHeader>
            <DialogTitle>Two-factor authentication (2FA)</DialogTitle>
            <DialogDescription className="wrap-anywhere">
              {app === false ? "Enter the code we emailed you" : "Enter the code from your authenticator app"} to
              approve {what}.
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4">
            <Field>
              <FieldLabel required htmlFor="approve-code">
                Code
              </FieldLabel>
              <Input
                id="approve-code"
                required
                autoFocus
                autoComplete="one-time-code"
                spellCheck={false}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </Field>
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
            <Button type="submit" disabled={busy || !code.trim()}>
              Continue
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
