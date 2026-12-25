// Keycloak's login pages in the Locksmith look. Each form posts to the URL Keycloak hands over, with the
// field names its stock theme uses, so the flow (and scripts/auth-e2e.py) stays the same. Pages not written
// here fall back to Keycloakify's default page with Keycloak's own styles.
import { Suspense, lazy, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Link } from "@locksmith-hq/ui/link";
import DefaultPage from "keycloakify/login/DefaultPage";
import Template from "keycloakify/login/Template";
import type { KcContext } from "./KcContext";
import { useI18n } from "./i18n";
import { Shell, PASSWORD_HINT, TextField } from "./Shell";

const UserProfileFormFields = lazy(() => import("keycloakify/login/UserProfileFormFields"));

type Page<Id extends KcContext["pageId"]> = Extract<KcContext, { pageId: Id }>;

const TAGLINE = "Your agents use credentials without ever holding them.";
const Submit = ({ id, children }: { id?: string; children: string }) => (
  <Button id={id} type="submit" size="lg" className="mt-1 w-full">
    {children}
  </Button>
);
const Form = ({ action, children }: { action: string; children: ReactNode }) => (
  <form method="post" action={action} className="flex flex-col gap-4">
    {children}
  </form>
);

/** Where "Forgot your password?" goes: the console's reset page when the client names the console's address. */
function forgotUrl(kc: Page<"login.ftl">) {
  // Keycloak sends the client's base URL on every page; the login page's types leave it out.
  const console = (kc.client as { baseUrl?: string } | undefined)?.baseUrl;
  return console && /^https?:\/\//.test(console)
    ? `${console.replace(/[#/]*$/, "")}/#/forgot`
    : kc.url.loginResetCredentialsUrl;
}

function Login({ kc }: { kc: Page<"login.ftl"> }) {
  const { realm, url, login, messagesPerField } = kc;
  const invalid = messagesPerField.existsError("username", "password");
  return (
    <Shell
      title="Sign in to Locksmith"
      lead={TAGLINE}
      message={kc.message}
      footer={
        realm.registrationAllowed && !kc.registrationDisabled ? (
          <>
            New to Locksmith? <Link href={url.registrationUrl}>Create an account</Link>
          </>
        ) : undefined
      }
    >
      <Form action={url.loginAction}>
        {!kc.usernameHidden && (
          <TextField
            id="username"
            label="Email"
            type="email"
            autoComplete="username"
            autoFocus
            required
            defaultValue={login.username ?? ""}
            aria-invalid={invalid || undefined}
          />
        )}
        <TextField
          id="password"
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          aria-invalid={invalid || undefined}
        />
        {realm.resetPasswordAllowed && (
          // A self-hosted install resets passwords in the console (#/forgot), which sends the link with the server's
          // own email; elsewhere the sign-in service's own reset page.
          <Link href={forgotUrl(kc)} className="-mt-2 self-end text-sm">
            Forgot your password?
          </Link>
        )}
        <input type="hidden" name="credentialId" value={kc.auth?.selectedCredential ?? ""} />
        <Submit id="kc-login">Sign in</Submit>
      </Form>
    </Shell>
  );
}

const REGISTER_FIELDS = ["email", "firstName", "lastName", "password", "password-confirm"];
// The console sends `login_hint` (an invite's address) on the authorize URL, which serves the first registration
// page. Keycloak fills the sign-in page from it by itself, the registration page only through this.
const loginHint = () => new URLSearchParams(location.search).get("login_hint") ?? "";

function Register({ kc }: { kc: Page<"register.ftl"> }) {
  const { url, messagesPerField: m, profile } = kc;
  const value = (name: string) => profile.attributesByName[name]?.value ?? "";
  const error = (name: string) => (m.existsError(name) ? m.get(name) : undefined);
  const fieldErrors = m.existsError(REGISTER_FIELDS[0]!, ...REGISTER_FIELDS.slice(1));
  return (
    <Shell
      title="Create your account"
      lead={
        kc.passwordRequired
          ? "Keep secrets and give your agents access in minutes."
          : "Start with your email. You'll verify it, then choose a password."
      }
      message={fieldErrors ? undefined : kc.message}
      footer={
        <>
          Already have an account? <Link href={url.loginUrl}>Sign in</Link>
        </>
      }
    >
      <Form action={url.registrationAction}>
        <TextField
          id="email"
          label="Email"
          type="email"
          autoComplete="email"
          autoFocus
          required
          defaultValue={value("email") || loginHint()}
          error={error("email")}
        />
        <div className="grid grid-cols-2 gap-3">
          <TextField
            id="firstName"
            label="First name"
            autoComplete="given-name"
            required
            defaultValue={value("firstName")}
            error={error("firstName")}
          />
          <TextField
            id="lastName"
            label="Last name"
            autoComplete="family-name"
            required
            defaultValue={value("lastName")}
            error={error("lastName")}
          />
        </div>
        {/* Keycloak 26.7+ with email verification asks for the password after the email is verified
            (login-update-password.ftl), unless the realm turns on "Always set password on register form". */}
        {kc.passwordRequired && (
          <>
            <TextField
              id="password"
              label="Password"
              type="password"
              autoComplete="new-password"
              hint={PASSWORD_HINT}
              required
              error={error("password")}
            />
            <TextField
              id="password-confirm"
              label="Confirm password"
              type="password"
              autoComplete="new-password"
              required
              error={error("password-confirm")}
            />
          </>
        )}
        <Submit id="kc-register">Create account</Submit>
      </Form>
    </Shell>
  );
}

function ResetPassword({ kc }: { kc: Page<"login-reset-password.ftl"> }) {
  return (
    <Shell
      title="Reset your password"
      lead="Enter your email and we'll send you a link to choose a new password."
      message={kc.message}
      footer={<Link href={kc.url.loginUrl}>Back to sign in</Link>}
    >
      <Form action={kc.url.loginAction}>
        <TextField
          id="username"
          label="Email"
          type="email"
          autoComplete="username"
          autoFocus
          required
          defaultValue={kc.auth?.attemptedUsername ?? ""}
          error={kc.messagesPerField.existsError("username") ? kc.messagesPerField.get("username") : undefined}
        />
        <Submit>Send reset link</Submit>
      </Form>
    </Shell>
  );
}

function UpdatePassword({ kc }: { kc: Page<"login-update-password.ftl"> }) {
  const m = kc.messagesPerField;
  const error = (name: string) => (m.existsError(name) ? m.get(name) : undefined);
  return (
    <Shell
      title="Choose your password"
      lead="You'll sign in to Locksmith with your email and this password."
      // Keycloak's warning here ("change your password to activate your account") reads wrong to someone who just
      // signed up; the title says it. Errors still show.
      message={m.existsError("password", "password-confirm") || kc.message?.type !== "error" ? undefined : kc.message}
    >
      <Form action={kc.url.loginAction}>
        <TextField
          id="password-new"
          label="New password"
          type="password"
          autoComplete="new-password"
          hint={PASSWORD_HINT}
          autoFocus
          required
          error={error("password")}
        />
        <TextField
          id="password-confirm"
          label="Confirm password"
          type="password"
          autoComplete="new-password"
          required
          error={error("password-confirm")}
        />
        <Submit>Save password</Submit>
      </Form>
    </Shell>
  );
}

function VerifyEmail({ kc }: { kc: Page<"login-verify-email.ftl"> }) {
  return (
    <Shell
      title="Check your email"
      lead={
        <>
          We sent a verification link to {kc.user?.email ? <strong>{kc.user.email}</strong> : "your email"}. Open it to
          finish creating your account.
        </>
      }
      footer={
        <>
          Didn't get it? <Link href={kc.url.loginAction}>Send it again</Link>
        </>
      }
    />
  );
}

function Info({ kc }: { kc: Page<"info.ftl"> }) {
  // The page that ends `smith login --user` is about no client, although the types say there always is one.
  const client = kc.client as { baseUrl?: string } | undefined;
  const next = kc.actionUri ?? kc.pageRedirectUri ?? client?.baseUrl;
  return (
    <Shell title={kc.messageHeader ?? "Locksmith"} lead={kc.message.summary}>
      {!kc.skipLink && next && (
        <Button asChild size="lg" className="w-full">
          <a href={next}>{kc.actionUri ? "Click here to proceed" : "Back to Locksmith"}</a>
        </Button>
      )}
    </Shell>
  );
}

function ErrorPage({ kc }: { kc: Page<"error.ftl"> }) {
  return (
    <Shell title="Something went wrong" message={kc.message}>
      {!kc.skipLink && kc.client?.baseUrl && (
        <Button asChild variant="outline" size="lg" className="w-full">
          <a href={kc.client.baseUrl}>Back to Locksmith</a>
        </Button>
      )}
    </Shell>
  );
}

export default function KcPage({ kcContext }: { kcContext: KcContext }) {
  const { i18n } = useI18n({ kcContext });
  switch (kcContext.pageId) {
    case "login.ftl":
      return <Login kc={kcContext} />;
    case "register.ftl":
      return <Register kc={kcContext} />;
    case "login-reset-password.ftl":
      return <ResetPassword kc={kcContext} />;
    case "login-update-password.ftl":
      return <UpdatePassword kc={kcContext} />;
    case "login-verify-email.ftl":
      return <VerifyEmail kc={kcContext} />;
    case "info.ftl":
      return <Info kc={kcContext} />;
    case "error.ftl":
      return <ErrorPage kc={kcContext} />;
    default:
      return (
        <Suspense>
          <DefaultPage
            kcContext={kcContext}
            i18n={i18n}
            classes={{}}
            Template={Template}
            doUseDefaultCss={true}
            UserProfileFormFields={UserProfileFormFields}
            doMakeUserConfirmPassword={true}
          />
        </Suspense>
      );
  }
}
