import { useState, type SubmitEvent } from "react";
import { ArrowUpRight } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { messageOf, signIn, type Session } from "../lib/bridge";

/** The whole window while nobody is signed in. The password is typed in the browser, never here. */
export function SignIn({ onDone }: { onDone: (s: Session) => void }) {
  const [server, setServer] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    signIn(server)
      .then(onDone, (x: unknown) => setError(messageOf(x)))
      .finally(() => setBusy(false));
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
        <Field>
          <FieldLabel required htmlFor="server">
            Server address
          </FieldLabel>
          <Input
            id="server"
            required
            autoFocus
            placeholder="locksmith.example.com"
            spellCheck={false}
            autoCapitalize="off"
            value={server}
            onChange={(e) => setServer(e.target.value)}
          />
        </Field>
        <Button type="submit" disabled={busy || !server.trim()}>
          {busy ? <Spinner /> : <ArrowUpRight />}
          {busy ? "Finish in your browser" : "Continue in browser"}
        </Button>
      </form>
    </main>
  );
}
