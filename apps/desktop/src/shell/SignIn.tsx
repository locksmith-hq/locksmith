import { useRef, useState, type SubmitEvent } from "react";
import { ArrowUpRight } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { cancelSignIn, messageOf, signIn, type Session } from "../lib/bridge";

/** Where Locksmith Cloud is. The window never asks for a server. */
const CLOUD = "app.withlocksmith.com";

/** The whole window while nobody is signed in. The password is typed in the browser, never here. */
export function SignIn({ onDone }: { onDone: (s: Session) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const cancelled = useRef(false);

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    setBusy(true);
    cancelled.current = false;
    setError("");
    signIn(CLOUD)
      .then(onDone, (x: unknown) => !cancelled.current && setError(messageOf(x)))
      .finally(() => setBusy(false));
  };
  const cancel = () => {
    cancelled.current = true;
    cancelSignIn().catch((x: unknown) => setError(messageOf(x)));
  };

  return (
    <main className="grid h-svh place-items-center p-6">
      <form className="flex w-full max-w-sm flex-col gap-5" onSubmit={submit}>
        <Wordmark mark="top" size={22} className="self-center pb-2" />
        <h1 className="text-xl font-semibold tracking-tight">Sign in</h1>
        {error && (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        <Button type="submit" disabled={busy}>
          {busy ? <Spinner /> : <ArrowUpRight />}
          {busy ? "Finish in your browser" : "Continue in browser"}
        </Button>
        {busy && (
          <Button type="button" variant="link" className="self-center" onClick={cancel}>
            Cancel
          </Button>
        )}
      </form>
    </main>
  );
}
