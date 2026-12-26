import { useCallback, useEffect, useState } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { AppearanceProvider } from "./lib/appearance";
import { messageOf, on, onGate, session as readSession, type Gate, type Session } from "./lib/bridge";
import { Refused } from "./shell/Refused";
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
  const [gate, setGate] = useState<Gate>();
  const read = useCallback(() => {
    readSession().then(
      (s) => {
        setSession(s);
        setError("");
        setGate(undefined);
      },
      (e: unknown) => setError(messageOf(e)),
    );
  }, []);
  useEffect(() => {
    read();
    return on("signed-out", read);
  }, [read]);
  useEffect(() => onGate(setGate), []);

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
  // Nothing of a workspace is behind it: what was refused is read again once the user is let in.
  if (gate) {
    const go = (s: Session) => {
      setSession(s);
      setGate(undefined);
    };
    const again = () => go(session);
    return gate.why === "code" ? (
      <SecondStep session={session} onSession={go} onEntered={again} />
    ) : (
      <Refused gate={gate} session={session} onSession={go} again={again} />
    );
  }
  if (!session.workspace) return <FirstWorkspace onDone={setSession} />;
  return <Shell session={session} onSession={setSession} />;
}
