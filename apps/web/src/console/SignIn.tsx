// What a person who is not signed in sees: a card with the mark, the wordmark and the ways to sign in. Nothing
// of the console itself.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Field, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Mark } from "@locksmith-hq/ui/mark";
import { Building2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { AppearanceToggle, useAppearance } from "@locksmith-hq/ui/appearance";
import type { AuthService, Provider } from "./auth";
import { selfHosted } from "./runtimeSettings";
import { METHOD_NOT_ALLOWED, NETWORK_NOT_ALLOWED, NotAllowedPage, type OtherWorkspace, problemType } from "./EmailCode";

const CHOICES: Record<Provider, string> = {
  github: "Continue with GitHub",
  google: "Continue with Google",
  email: "Continue with email",
};

// Google's four-colour "G" (brand colours are fixed, so they do not follow the theme tokens).
export const GoogleG = () => (
  <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
    <path
      fill="#EA4335"
      d="M24 9.5c3.5 0 6.6 1.2 9.1 3.6l6.8-6.8C35.8 2.4 30.3 0 24 0 14.6 0 6.5 5.4 2.6 13.2l7.9 6.1C12.4 13.6 17.7 9.5 24 9.5z"
    />
    <path
      fill="#4285F4"
      d="M46.5 24.5c0-1.6-.1-3.1-.4-4.5H24v9h12.7c-.6 3-2.3 5.5-4.8 7.2l7.6 5.9c4.4-4.1 7-10.1 7-17.6z"
    />
    <path fill="#FBBC05" d="M10.5 28.7a14.5 14.5 0 0 1 0-9.4l-7.9-6.1a24 24 0 0 0 0 21.6l7.9-6.1z" />
    <path
      fill="#34A853"
      d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.6-5.9c-2.1 1.4-4.9 2.3-8.3 2.3-6.3 0-11.6-4.1-13.5-9.8l-7.9 6.1C6.5 42.6 14.6 48 24 48z"
    />
  </svg>
);
// GitHub's mark (the Octicons "mark-github" path). It takes the button's text colour, as GitHub's logo rules ask.
export const GitHubMark = () => (
  <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
    <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
  </svg>
);
const MailIcon = () => (
  <svg
    width="18"
    height="18"
    viewBox="0 0 16 16"
    fill="none"
    stroke="currentColor"
    strokeWidth="1.4"
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    <rect x="2" y="3.5" width="12" height="9" rx="1.75" />
    <path d="M2.5 5l5.5 4 5.5-4" />
  </svg>
);
const ICONS: Record<Provider, React.ReactNode> = { github: <GitHubMark />, google: <GoogleG />, email: <MailIcon /> };

/** What an invite link's page may know before sign-in (`POST /v1/invites/preview`). */
export interface InviteInfo {
  email: string;
  /** The workspace's name. */
  workspace?: string;
  /** The role the invite gives: owner, admin or member. */
  role?: string;
  /** The workspace lets this person in only through its single sign-on: no other way to make an account is offered. */
  ssoOnly?: boolean;
}

export const ROLE_NAMES: Record<string, string> = { owner: "an owner", admin: "an admin", member: "a member" };

/** The invite page's title: the workspace by name when the API told it. */
function inviteTitle(invite?: InviteInfo): string | undefined {
  return invite?.workspace ? `Join ${invite.workspace}` : undefined;
}

/** The invited role in words ("an admin"), when the API told it. */
function inviteRole(invite: InviteInfo): string | undefined {
  return invite.role ? ROLE_NAMES[invite.role] : undefined;
}

/** What a setup or invite link in the address bar asks of the person signing in, if it holds one. */
export function linkPurpose(hash: string): { title: string; text: string } | undefined {
  if (/^#\/setup\/[\w-]+$/.test(hash))
    return {
      title: "Set up Locksmith",
      text: "Create the first account of this install. It becomes the owner of the workspace.",
    };
  if (/^#\/invite\/[\w-]+$/.test(hash))
    return {
      title: "Join a Locksmith workspace",
      text: "You were invited. Sign in or create an account with the email address the invite was sent to.",
    };
  return undefined;
}

/**
 * Single sign-on: a work email, then the company's own sign-in page. Opened from "Continue with SSO".
 * `onCancel` goes back to the other ways to sign in.
 */
function SingleSignOn({
  start,
  initialEmail,
  onCancel,
}: {
  start: (email: string) => Promise<boolean>;
  initialEmail?: string;
  onCancel: () => void;
}) {
  const [email, setEmail] = useState(initialEmail ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    const started = await start(email.trim()).catch(() => undefined);
    // Started: the browser is on its way to the company's sign-in page.
    if (started) return;
    setBusy(false);
    setError(
      started === false
        ? "Single sign-on isn't set up for this address. Sign in another way, or ask your admin."
        : "Locksmith couldn't be reached. Try again.",
    );
  };
  return (
    <form className="flex w-full flex-col gap-3 text-left" onSubmit={(e) => void submit(e)} noValidate>
      <Field data-invalid={error ? true : undefined}>
        <FieldLabel required htmlFor="sso-email">
          Organization email
        </FieldLabel>
        <Input
          id="sso-email"
          type="email"
          autoComplete="email"
          autoFocus
          required
          placeholder="you@company.com"
          value={email}
          onChange={(e) => {
            setEmail(e.target.value);
            setError(undefined);
          }}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? "sso-email-error" : undefined}
        />
        {error && <FieldError id="sso-email-error">{error}</FieldError>}
      </Field>
      <Button type="submit" size="lg" className="w-full" disabled={busy || !email.includes("@")}>
        {busy ? "Opening your company's sign-in…" : "Continue"}
      </Button>
      <Button type="button" variant="ghost" className="w-full" onClick={onCancel}>
        Other ways to sign in
      </Button>
    </form>
  );
}

export function SignIn({
  auth,
  notice,
  invite,
}: {
  auth: AuthService;
  notice?: string;
  /** What an invite link in the address bar is for, when the API told it: the issuer's page fills the address in. */
  invite?: InviteInfo;
}) {
  const invitedEmail = invite?.email;
  const providers = auth.providers ?? ["github", "google", "email"];
  // Email is a small choice under the big buttons (owner, 2026-12-26). It stays a big button where it is the only
  // provider, as on a self-hosted install: single sign-on beside it may not be set up.
  const smallEmail = providers.includes("email") && providers.length > 1;
  const bigProviders = smallEmail ? providers.filter((p) => p !== "email") : providers;
  const [sso, setSso] = useState(false);
  const purpose = linkPurpose(location.hash);
  // An invite the workspace takes only through single sign-on offers just that (self-host trial 18).
  const ssoOnly = !!invite?.ssoOnly && !!auth.singleSignOn;
  const linkFirst = !!purpose && !!auth.signUp && !ssoOnly;
  // A self-hosted install lets in only the users it invites: an account comes from an invite or setup link.
  const openSignUp = !!auth.signUp && !selfHosted();
  // Hovering the mark unlocks it, as on the console sidebar and the design-system site.
  const [open, setOpen] = useState(false);
  const [appearance, setAppearance] = useAppearance();
  return (
    // A soft glow of the brand colour behind the card, from the top of the page.
    <main className="relative grid min-h-screen place-items-center bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <AppearanceToggle value={appearance} onValueChange={setAppearance} className="absolute top-4 right-4" />
      <Card className="animate-in fade-in-0 duration-300 motion-reduce:animate-none w-full max-w-[380px] items-center gap-3.5 rounded-[18px] px-7 pt-9 pb-6 text-center shadow-md">
        <Mark size={72} open={open} onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)} />
        <h1 className="m-0 mt-1">
          <Wordmark size={22} />
        </h1>
        {purpose ? (
          <>
            <h2 className="m-0 text-lg font-semibold">{inviteTitle(invite) ?? purpose.title}</h2>
            <p className="m-0 mb-1.5 text-[15px] leading-[22px] text-muted-foreground">
              {invite ? (
                <>
                  You were invited{inviteRole(invite) ? <> as {inviteRole(invite)}</> : null}, with{" "}
                  <strong className="text-foreground">{invite.email}</strong>.{" "}
                  {ssoOnly
                    ? "This workspace signs its users in through its single sign-on: continue with that address."
                    : "Sign in or create an account with that address."}
                </>
              ) : (
                purpose.text
              )}
            </p>
          </>
        ) : (
          <p className="m-0 mb-1.5 text-[15px] leading-[22px] text-muted-foreground">
            Your agents use credentials without ever holding them.
          </p>
        )}
        {notice && (
          <Alert variant="destructive">
            <AlertDescription>{notice}</AlertDescription>
          </Alert>
        )}
        {sso && auth.singleSignOn ? (
          <SingleSignOn start={auth.singleSignOn} initialEmail={invitedEmail} onCancel={() => setSso(false)} />
        ) : (
          <section aria-label="Sign in" className="flex w-full flex-col gap-2.5">
            {/* A setup or invite link is mostly opened by someone with no account yet: that comes first. */}
            {linkFirst && (
              <Button size="lg" className="w-full" onClick={() => void auth.signUp?.(invitedEmail)}>
                Create an account
              </Button>
            )}
            {(ssoOnly ? [] : bigProviders).map((p, i) => (
              <Button
                key={p}
                variant={i === 0 && !linkFirst ? "default" : "outline"}
                size="lg"
                className="w-full"
                onClick={() => void auth.signIn(p, invitedEmail)}
              >
                {ICONS[p]}
                {CHOICES[p]}
              </Button>
            ))}
            {auth.singleSignOn && (
              <Button
                variant={ssoOnly ? "default" : "outline"}
                size="lg"
                className="w-full"
                onClick={() => setSso(true)}
              >
                <Building2 aria-hidden="true" />
                Continue with SSO
              </Button>
            )}
            {smallEmail && !ssoOnly && (
              <Button
                variant="link"
                size="sm"
                className="self-center text-xs font-normal text-muted-foreground"
                onClick={() => void auth.signIn("email", invitedEmail)}
              >
                {CHOICES.email}
              </Button>
            )}
          </section>
        )}
        {(sso && auth.singleSignOn) || ssoOnly ? null : linkFirst ? (
          <p className="m-0 mt-1.5 text-sm text-muted-foreground">Already have an account? Sign in with it above.</p>
        ) : openSignUp ? (
          <p className="m-0 mt-1.5 text-sm text-muted-foreground">
            New to Locksmith?{" "}
            <Button variant="link" className="h-auto p-0" onClick={() => void auth.signUp?.()}>
              Create an account
            </Button>
          </p>
        ) : (
          <p className="m-0 mt-1.5 inline-flex items-center gap-1.5 text-xs text-muted-foreground">
            <Mark small mono size={14} /> Access is invite-only.
          </p>
        )}
      </Card>
    </main>
  );
}

/** Whether the workspace refuses this sign-in: by its method, or by the network it comes from. */
export const refusedSignIn = (e: unknown) => [METHOD_NOT_ALLOWED, NETWORK_NOT_ALLOWED].includes(problemType(e) ?? "");

/**
 * The page for a sign-in the workspace refuses by its method (such as one that requires single sign-on) or by its
 * network (an IP allowlist): what to do, with a way to sign out. Undefined for any other error, which the caller
 * handles as before.
 */
export function refusedSignInPage(
  e: unknown,
  signOut: () => void,
  others?: OtherWorkspace[],
  tryAgain = () => location.reload(),
) {
  if (!refusedSignIn(e)) return undefined;
  if (problemType(e) === NETWORK_NOT_ALLOWED)
    return (
      <NotAllowedPage
        title="Not available from this network"
        detail={(e as Error).message}
        signOut={signOut}
        others={others}
        tryAgain={tryAgain}
      />
    );
  return <NotAllowedPage detail={(e as Error).message} signOut={signOut} others={others} />;
}
