import { useCallback, useEffect, useState } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { AppearanceProvider } from "./lib/appearance";
import { messageOf, on, onCodeNeeded, session as readSession, type Session } from "./lib/bridge";
import { SecondStep } from "./shell/SecondStep";
import { Shell } from "./shell/Shell";
import { SignIn } from "./shell/SignIn";
import { FirstWorkspace } from "./shell/workspaces";

export function App() {
  return (
    <AppearanceProvider>
      <Window />
    </AppearanceProvider>
  );
}

function Window() {
  const [session, setSession] = useState<Session>();
  const [error, setError] = useState("");
  const [codeNeeded, setCodeNeeded] = useState(false);
  const read = useCallback(() => {
    readSession().then(
      (s) => {
        setSession(s);
        setError("");
        setCodeNeeded(false);
      },
      (e: unknown) => setError(messageOf(e)),
    );
  }, []);
  useEffect(() => {
    read();
    return on("signed-out", read);
  }, [read]);
  useEffect(() => onCodeNeeded(() => setCodeNeeded(true)), []);

  if (error) {
    return (
      <main className="grid h-svh place-items-center p-6">
        <EmptyState
          className="w-full max-w-md"
          kind="error"
          title="Your sign-in could not be read"
          action={
            <Button type="button" onClick={read}>
              Try again
            </Button>
          }
        >
          {error}
        </EmptyState>
      </main>
    );
  }
  if (!session) return <Loader fill />;
  if (!session.signed_in) return <SignIn onDone={setSession} />;
  // Nothing of a workspace is behind it: what was refused is read again once the code is in.
  if (codeNeeded) {
    const go = (s: Session) => {
      setSession(s);
      setCodeNeeded(false);
    };
    return <SecondStep session={session} onSession={go} onEntered={() => go(session)} />;
  }
  if (!session.workspace) return <FirstWorkspace onDone={setSession} />;
  return <Shell session={session} onSession={setSession} />;
}
