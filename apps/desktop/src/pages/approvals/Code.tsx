// The two-factor code the server asks for before some approvals (a delete in production, say). Rust sends and checks it.
import { useCallback, useEffect, useState, type SubmitEvent } from "react";
import { unwrap } from "@locksmith/sdk";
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
import { api, call, messageOf } from "../../lib/bridge";

interface Props {
  /** The request the code is for. */
  what: string;
  onEntered: () => void;
  onClose: () => void;
}

export function Code({ what, onEntered, onClose }: Props) {
  /** Whether the codes come from an authenticator app; undefined until the server said. */
  const [app, setApp] = useState<boolean>();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  const run = useCallback((work: () => Promise<void>) => {
    setBusy(true);
    setError("");
    work()
      .catch((e: unknown) => setError(messageOf(e)))
      .finally(() => setBusy(false));
  }, []);
  const send = useCallback(() => call<void>("plugin:presence|send_code"), []);
  useEffect(
    () =>
      run(async () => {
        const { authenticator } = unwrap(await api.GET("/v1/me/sign-in-code"));
        setApp(authenticator);
        if (!authenticator) await send();
      }),
    [run, send],
  );
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    run(async () => {
      await call<void>("plugin:presence|enter_code", { code: code.trim() });
      onEntered();
    });
  };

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
              <Button type="button" variant="outline" disabled={busy} onClick={() => run(send)}>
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
