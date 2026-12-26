import { useState } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Loader } from "@locksmith-hq/ui/loader";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { messageOf, signOut } from "../lib/bridge";
import { useCode } from "../lib/code";

/** The whole window while the server wants a two-factor code for this sign-in: right after it, or when one ran out. */
export function SecondStep({ onEntered }: { onEntered: () => void }) {
  const { app, email, code, setCode, busy, error, submit, start, sendAgain } = useCode({ onEntered, signIn: true });
  const [failed, setFailed] = useState("");
  const problem = failed || error;
  if (app === undefined && !problem) return <Loader fill label="Loading your workspace" />;
  return (
    <main className="grid h-svh place-items-center p-6">
      <form className="flex w-full max-w-sm flex-col gap-5" onSubmit={submit}>
        <Wordmark mark="top" size={22} className="self-center pb-2" />
        <h1 className="text-xl font-semibold tracking-tight">Two-factor authentication (2FA)</h1>
        {app !== undefined && (
          <>
            <p className="text-sm wrap-anywhere text-muted-foreground">
              {app ? (
                "Enter the code from your authenticator app, or a recovery code."
              ) : (
                <>
                  Enter the code we emailed to <span className="text-foreground">{email ?? "you"}</span>.
                </>
              )}
            </p>
            <Field>
              <FieldLabel required htmlFor="sign-in-code">
                Code
              </FieldLabel>
              <Input
                id="sign-in-code"
                required
                autoFocus
                autoComplete="one-time-code"
                spellCheck={false}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </Field>
          </>
        )}
        {problem && (
          <Alert variant="destructive">
            <AlertDescription>{problem}</AlertDescription>
          </Alert>
        )}
        {app === undefined ? (
          <Button type="button" disabled={busy} onClick={start}>
            Try again
          </Button>
        ) : (
          <Button type="submit" disabled={busy || !code.trim()}>
            {busy && <Spinner />}
            Continue
          </Button>
        )}
        <div className="flex justify-center gap-4">
          {app === false && (
            <Button type="button" variant="link" disabled={busy} onClick={sendAgain}>
              Send another code
            </Button>
          )}
          <Button
            type="button"
            variant="link"
            onClick={() => {
              setFailed("");
              signOut().catch((e: unknown) => setFailed(messageOf(e)));
            }}
          >
            Sign out
          </Button>
        </div>
      </form>
    </main>
  );
}
