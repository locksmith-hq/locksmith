// Password reset on a self-hosted install (API `api/password_reset.rs`). Both pages open without signing in and
// never load the console:
// - #/forgot: "Forgot your password?" from the sign-in page. With email, a link goes to the address; without, the
//   page says to ask an owner or admin.
// - #/reset/<token>: a link from that email, or one an owner or admin made on the user's page: choose a new
//   password, then sign in with it.
import { useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { PasswordField } from "@locksmith-hq/ui/password-field";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Mark } from "@locksmith-hq/ui/mark";
import type { Client } from "@locksmith/control-plane-client";

/** The shortest password the API accepts; the sign-in service's own rules apply on top. */
const MIN_PASSWORD = 12;

/** Why a password cannot be sent yet, or undefined when it can. */
export function passwordProblem(password: string, again: string): string | undefined {
  if (password.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (password !== again) return "The two passwords are not the same.";
  return undefined;
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

// The same card as the sign-in and email-code pages: these open from the sign-in page and lead back to it.
function Page({ title, sub, children }: { title: string; sub: string; children: ReactNode }) {
  return (
    <main className="relative grid min-h-svh place-items-center bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <Card className="animate-in fade-in-0 duration-300 motion-reduce:animate-none w-full max-w-[400px] gap-4 rounded-[18px] px-7 pt-9 pb-6 shadow-md">
        <div className="grid justify-items-center gap-2 text-center">
          <Mark size={56} />
          <h1 className="m-0 mt-1 text-xl font-semibold">{title}</h1>
          <p className="m-0 text-[15px] leading-[22px] text-muted-foreground">{sub}</p>
        </div>
        {children}
      </Card>
    </main>
  );
}

/** Back to the console, which sends the person to the sign-in page. */
const signInHref = () => location.pathname;

export function ForgotPasswordPage({ client }: { client?: Client }) {
  const [email, setEmail] = useState("");
  const [state, setState] = useState<{ at: "ready" | "sending" | "sent" } | { at: "problem"; text: string }>({
    at: "ready",
  });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!client) return setState({ at: "problem", text: "This console is not connected to a server." });
    setState({ at: "sending" });
    try {
      await client.send("POST", "/v1/password-reset/request", { email: email.trim() });
      setState({ at: "sent" });
    } catch (err) {
      setState({ at: "problem", text: message(err) });
    }
  };
  if (state.at === "sent")
    return (
      <Page title="Check your email" sub={`If ${email.trim()} has an account here, a reset link is on its way.`}>
        <p className="m-0 text-center text-[13px] text-muted-foreground">
          The link works once, for an hour. Nothing arrived? Check your spam folder, or ask a workspace owner or admin
          for a reset link.
        </p>
        <Button asChild variant="outline" size="lg" className="w-full">
          <a href={signInHref()}>Back to sign in</a>
        </Button>
      </Page>
    );
  return (
    <Page
      title="Reset your password"
      sub="Enter the email you sign in with. We send it a link to choose a new password."
    >
      <form className="grid gap-4" onSubmit={submit}>
        <Field>
          <FieldLabel required htmlFor="reset-email">
            Email
          </FieldLabel>
          <Input
            id="reset-email"
            type="email"
            autoComplete="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </Field>
        {state.at === "problem" && (
          <Alert variant="destructive">
            <AlertDescription>{state.text}</AlertDescription>
          </Alert>
        )}
        <Button type="submit" size="lg" className="w-full" disabled={state.at === "sending" || !email.trim()}>
          {state.at === "sending" && <Spinner />}
          Send reset link
        </Button>
        <Button asChild variant="ghost" size="sm" className="justify-self-center">
          <a href={signInHref()}>Back to sign in</a>
        </Button>
      </form>
    </Page>
  );
}

export function ResetPasswordPage({ client, token }: { client?: Client; token: string }) {
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [tried, setTried] = useState(false);
  const [state, setState] = useState<{ at: "ready" | "saving" | "done" } | { at: "problem"; text: string }>({
    at: "ready",
  });
  const problem = passwordProblem(password, again);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (problem) return;
    if (!client) return setState({ at: "problem", text: "This console is not connected to a server." });
    setState({ at: "saving" });
    try {
      await client.send("POST", "/v1/password-reset", { token, password });
      // The token leaves the address bar: it is spent.
      history.replaceState(null, "", location.pathname);
      setState({ at: "done" });
    } catch (err) {
      const status = (err as { status?: number }).status;
      setState({
        at: "problem",
        text: status === 404 ? "This link has expired or was already used. Ask for a new one." : message(err),
      });
    }
  };
  if (state.at === "done")
    return (
      <Page title="Password changed" sub="You were signed out everywhere. Sign in again with your new password.">
        <Button asChild size="lg" className="w-full">
          <a href={signInHref()}>Sign in</a>
        </Button>
      </Page>
    );
  return (
    <Page title="Choose a new password" sub={`Use at least ${MIN_PASSWORD} characters. The link works once.`}>
      <form className="grid gap-4" onSubmit={submit}>
        <PasswordField
          label="New password"
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={tried && password.length < MIN_PASSWORD ? `Use at least ${MIN_PASSWORD} characters.` : undefined}
        />
        <PasswordField
          label="New password again"
          autoComplete="new-password"
          required
          value={again}
          onChange={(e) => setAgain(e.target.value)}
          error={tried && password.length >= MIN_PASSWORD && problem ? problem : undefined}
        />
        {state.at === "problem" && (
          <Alert variant="destructive">
            <AlertDescription>{state.text}</AlertDescription>
          </Alert>
        )}
        <Button type="submit" size="lg" className="w-full" disabled={state.at === "saving"}>
          {state.at === "saving" && <Spinner />}
          Change password
        </Button>
      </form>
    </Page>
  );
}
