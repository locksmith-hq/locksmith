import { useCallback, useEffect, useRef, useState, type SubmitEvent } from "react";
import { ArrowUpRight } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { cancelSignIn, managedServer, messageOf, signIn, type Session } from "../lib/bridge";

/** Where Locksmith Cloud is. */
const CLOUD = "app.withlocksmith.com";

/**
 * The whole window while nobody is signed in. To Locksmith Cloud, unless the user gives their own server or the company
 * set one for this computer. The password is typed in the browser, never here.
 */
export function SignIn({ onDone }: { onDone: (s: Session) => void }) {
  /** The company's server; undefined until it is known whether there is one. */
  const [managed, setManaged] = useState<string | null>();
  const [own, setOwn] = useState(false);
  const [server, setServer] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const cancelled = useRef(false);

  const readManaged = useCallback(() => {
    managedServer().then(
      (s) => {
        setError("");
        setManaged(s);
      },
      (x: unknown) => setError(messageOf(x)),
    );
  }, []);
  useEffect(readManaged, [readManaged]);

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    setBusy(true);
    cancelled.current = false;
    setError("");
    signIn(managed ?? (own ? server : CLOUD))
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
        {managed && (
          <p className="text-sm text-muted-foreground">
            Your company&apos;s server: <span className="text-foreground">{new URL(managed).host}</span>
          </p>
        )}
        {own && (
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
        )}
        {managed === undefined && error ? (
          <Button type="button" onClick={readManaged}>
            Try again
          </Button>
        ) : (
          <Button type="submit" disabled={busy || managed === undefined || (own && !server.trim())}>
            {busy ? <Spinner /> : <ArrowUpRight />}
            {busy ? "Finish in your browser" : "Continue in browser"}
          </Button>
        )}
        {busy ? (
          <Button type="button" variant="link" className="self-center" onClick={cancel}>
            Cancel
          </Button>
        ) : (
          managed === null && (
            <Button
              type="button"
              variant="link"
              className="self-center"
              onClick={() => {
                setOwn(!own);
                setError("");
              }}
            >
              {own ? "Use Locksmith Cloud" : "Use a self-hosted server"}
            </Button>
          )
        )}
      </form>
    </main>
  );
}
