import { useCallback, useEffect, useRef, useState, type ReactNode, type SubmitEvent } from "react";
import { ArrowUpRight, Building2 } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { cancelSignIn, managedServer, messageOf, signIn, type Session, type Way } from "../lib/bridge";
import { GitHubMark, GoogleG } from "@locksmith/web-parts/brands";
import { EntryCard } from "./EntryCard";

/** Where Locksmith Cloud is. */
const CLOUD = "app.withlocksmith.com";

/** A form with one field: a server's address, or the email that finds the company's single sign-on. */
function Ask({
  label,
  value,
  onChange,
  back,
  onBack,
  onSubmit,
  ...input
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  back: string;
  onBack: () => void;
  onSubmit: (value: string) => void;
  type?: string;
  autoComplete?: string;
  placeholder: string;
}) {
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    onSubmit(value.trim());
  };
  return (
    <form className="flex w-full flex-col gap-3 text-left" onSubmit={submit}>
      <Field>
        <FieldLabel required htmlFor="ask">
          {label}
        </FieldLabel>
        <Input
          id="ask"
          required
          autoFocus
          spellCheck={false}
          autoCapitalize="off"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          {...input}
        />
      </Field>
      <Button type="submit" size="lg" className="w-full" disabled={!value.trim()}>
        <ArrowUpRight />
        Continue in browser
      </Button>
      <Button type="button" variant="ghost" className="w-full" onClick={onBack}>
        {back}
      </Button>
    </form>
  );
}

/**
 * The whole window while nobody is signed in: the console's ways to sign in to Locksmith Cloud, unless the user gives
 * their own server or the company set one for this computer. The password is typed in the browser, never here.
 */
export function SignIn({ onDone }: { onDone: (s: Session) => void }) {
  /** The company's server; undefined until it is known whether there is one. */
  const [managed, setManaged] = useState<string | null>();
  const [asks, setAsks] = useState<"server" | "sso">();
  /** The address or email typed; it stays when the sign-in fails. */
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  /** Which sign-in the page waits for. A cancelled one can end much later, when its last request does. */
  const attempt = useRef(0);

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

  const go = (server: string, way?: Way) => {
    const mine = ++attempt.current;
    const latest = () => mine === attempt.current;
    setBusy(true);
    setError("");
    signIn(server, way)
      .then(onDone, (x: unknown) => latest() && setError(messageOf(x)))
      .finally(() => latest() && setBusy(false));
  };
  const cancel = () => {
    attempt.current++;
    setBusy(false);
    cancelSignIn().catch((x: unknown) => setError(messageOf(x)));
  };
  const show = (what?: "server" | "sso") => {
    setAsks(what);
    setTyped("");
    setError("");
  };

  const choice = (icon: ReactNode, name: string, onClick: () => void, main = false) => (
    <Button type="button" size="lg" variant={main ? "default" : "outline"} className="w-full" onClick={onClick}>
      {icon}
      {name}
    </Button>
  );
  const ways = () => {
    if (busy)
      return (
        <>
          <Button type="button" size="lg" className="w-full" disabled>
            <Spinner />
            Finish in your browser
          </Button>
          <Button type="button" variant="link" onClick={cancel}>
            Cancel
          </Button>
        </>
      );
    if (managed === undefined) return error && choice(null, "Try again", readManaged, true);
    if (managed)
      return (
        <>
          <p className="text-sm text-muted-foreground">
            Your company&apos;s server: <span className="text-foreground">{new URL(managed).host}</span>
          </p>
          {choice(<ArrowUpRight />, "Continue in browser", () => go(managed), true)}
        </>
      );
    if (asks === "server")
      return (
        <Ask
          key="server"
          label="Server address"
          value={typed}
          onChange={setTyped}
          placeholder="locksmith.example.com"
          back="Use Locksmith Cloud"
          onBack={() => show()}
          onSubmit={(server) => go(server)}
        />
      );
    if (asks === "sso")
      return (
        <Ask
          key="sso"
          label="Organization email"
          value={typed}
          onChange={setTyped}
          type="email"
          autoComplete="email"
          placeholder="you@company.com"
          back="Other ways to sign in"
          onBack={() => show()}
          onSubmit={(email) => go(CLOUD, { sso: email })}
        />
      );
    return (
      <>
        <section aria-label="Sign in" className="flex w-full flex-col gap-2.5">
          {choice(<GitHubMark />, "Continue with GitHub", () => go(CLOUD, "github"), true)}
          {choice(<GoogleG />, "Continue with Google", () => go(CLOUD, "google"))}
          {choice(<Building2 />, "Continue with SSO", () => show("sso"))}
          {/* Email is a small choice under the big buttons, as on the console's sign-in page. */}
          <Button
            type="button"
            variant="link"
            size="sm"
            className="self-center text-xs font-normal text-muted-foreground"
            onClick={() => go(CLOUD, "email")}
          >
            Continue with email
          </Button>
        </section>
        <Button type="button" variant="link" onClick={() => show("server")}>
          Use a self-hosted server
        </Button>
      </>
    );
  };

  return (
    <EntryCard title={<Wordmark size={22} />}>
      <p className="mb-1.5 text-[15px] leading-[22px] text-muted-foreground">
        Your agents use credentials without ever holding them.
      </p>
      {error && (
        <Alert variant="destructive" className="text-left">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {ways()}
    </EntryCard>
  );
}
