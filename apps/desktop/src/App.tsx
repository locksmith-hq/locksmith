import { useCallback, useEffect, useState } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Loader } from "@locksmith-hq/ui/loader";
import { AppearanceProvider } from "./lib/appearance";
import { messageOf, on, session as readSession, type Session } from "./lib/bridge";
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
  const read = useCallback(() => {
    readSession().then(
      (s) => {
        setSession(s);
        setError("");
      },
      (e: unknown) => setError(messageOf(e)),
    );
  }, []);
  useEffect(() => {
    read();
    return on("signed-out", read);
  }, [read]);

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
  if (!session.workspace) return <FirstWorkspace onDone={setSession} />;
  return <Shell session={session} onSession={setSession} />;
}
