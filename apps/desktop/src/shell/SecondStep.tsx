import { useEffect, useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Loader } from "@locksmith-hq/ui/loader";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { api, chooseWorkspace, messageOf, signOut, type Session } from "../lib/bridge";
import { useCode } from "../lib/code";
import { EntryCard } from "./EntryCard";

interface Props {
  session: Session;
  /** Another workspace was opened, which may want no code. */
  onSession: (s: Session) => void;
  /** Read what was refused again. */
  onEntered: () => void;
}

/** The user's workspaces but the one that wants the code. None when the server wants the code for the list too. */
function useOthers(workspace: string | null) {
  const [others, setOthers] = useState<{ id: string; name: string }[]>([]);
  useEffect(() => {
    if (!workspace) return;
    api
      .GET("/v1/orgs", { params: { query: { limit: 100 } } })
      .then((r) => setOthers(unwrap(r).items.filter((w) => w.id !== workspace)))
      .catch(() => setOthers([]));
  }, [workspace]);
  return others;
}

/** The whole window while the server wants a two-factor code for this sign-in: right after it, or when one ran out. */
export function SecondStep({ session, onSession, onEntered }: Props) {
  const { app, own, email, code, setCode, busy, error, submit, start, sendAgain } = useCode({
    onEntered,
    signIn: true,
  });
  const others = useOthers(session.workspace);
  const [failed, setFailed] = useState("");
  const problem = failed || error;
  if (app === undefined && !problem) return <Loader fill label="Loading your workspace" />;
  return (
    <EntryCard title="Two-factor authentication (2FA)">
      <form className="flex w-full flex-col gap-4 text-left" onSubmit={submit}>
        {app !== undefined && (
          <>
            <p className="text-center text-sm wrap-anywhere text-muted-foreground">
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
          <Button type="button" size="lg" disabled={busy} onClick={start}>
            Try again
          </Button>
        ) : (
          <Button type="submit" size="lg" disabled={busy || !code.trim()}>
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
      {!own && (
        <p className="text-sm text-muted-foreground">
          No code? An owner or admin of the workspace can give you a sign-in pass. Then{" "}
          <Button type="button" variant="link" className="h-auto p-0" onClick={onEntered}>
            try again
          </Button>
          .
        </p>
      )}
      {others.length > 0 && (
        <section className="w-full" aria-label="Your other workspaces">
          <h2 className="mb-2.5 text-sm font-semibold">Your other workspaces</h2>
          <div className="flex max-h-40 flex-col gap-2.5 overflow-y-auto">
            {others.map((w) => (
              <Button
                key={w.id}
                type="button"
                variant="outline"
                className="w-full shrink-0"
                onClick={() => {
                  setFailed("");
                  chooseWorkspace(w.id).then(onSession, (e: unknown) => setFailed(messageOf(e)));
                }}
              >
                <span className="truncate">Open {w.name}</span>
              </Button>
            ))}
          </div>
        </section>
      )}
    </EntryCard>
  );
}
