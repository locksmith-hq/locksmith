// The second step of a sign-in: a 6-digit code from an authenticator app, or sent by email (locksmith-roadmap
// docs/design/email-codes-and-sign-in-rules.md). The API asks for it when a workspace requires it or the user turned
// it on for themselves. Shown as a page between sign-in and the console, and as a dialog when a change in the console
// needs this sign-in proven first. Also the page for a workspace that does not accept how the user signed in.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@locksmith-hq/ui/dialog";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@locksmith-hq/ui/input-otp";
import { Input } from "@locksmith-hq/ui/input";
import { Mark } from "@locksmith-hq/ui/mark";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { useEffect, useMemo, useRef, useState } from "react";
import { ROLE_NAMES, type InviteInfo } from "./SignIn";

export const SECOND_STEP = "urn:locksmith:problem:second-step-required";
/** A change that wants a code entered in the last few minutes (restoring a project, say), even on a proven sign-in. */
export const STEP_UP = "urn:locksmith:problem:step-up-required";
export const METHOD_NOT_ALLOWED = "urn:locksmith:problem:sign-in-method-not-allowed";
/** The workspace has an IP allowlist and this computer's address is not on it. */
export const NETWORK_NOT_ALLOWED = "urn:locksmith:problem:network-not-allowed";

/** The user deleted their account and it is not erased yet: only undoing that is open to them. */
export const DELETION_PENDING = "urn:locksmith:problem:account-deletion-pending";

/** The problem type of an API error, if it has one. */
export const problemType = (e: unknown) => (e as { problem?: { type?: string } } | null)?.problem?.type;

/** Where this sign-in's code stands (`GET /v1/me/sign-in-code`). */
export interface CodeStatus {
  proven: boolean;
  ask_every_sign_in: boolean;
  email_hint?: string | null;
  can_send: boolean;
  code_expires_at?: string | null;
  send_after?: string | null;
  /** Codes come from the user's authenticator app (or a recovery code), and none is sent by email. */
  authenticator?: boolean;
  /** The user can set up an authenticator app here. */
  can_add_authenticator?: boolean;
  recovery_codes_left?: number | null;
}

/** The three calls the form makes. */
export interface CodeApi {
  status(): Promise<CodeStatus>;
  send(): Promise<CodeStatus>;
  verify(code: string): Promise<CodeStatus>;
}

type Send = (method: "GET" | "POST", path: `/v1/${string}`, body?: unknown) => Promise<unknown>;

/** The calls, made with any client's `send` (the routes need no workspace). */
export const codeApi = (send: Send): CodeApi => ({
  status: () => send("GET", "/v1/me/sign-in-code") as Promise<CodeStatus>,
  send: () => send("POST", "/v1/me/sign-in-code", {}) as Promise<CodeStatus>,
  verify: (code) => send("POST", "/v1/me/sign-in-code/verify", { code }) as Promise<CodeStatus>,
});

/**
 * The calls for a step-up: a new code even when this sign-in is proven (`POST /v1/me/sign-in-code/step-up`). The
 * status reads as not proven, so the form asks for the code; entering it proves the sign-in anew. Use it with
 * [`EmailCodeDialog`] when a change answers [`STEP_UP`], then make the change again.
 */
export const stepUpApi = (send: Send): CodeApi => ({
  status: () => (send("GET", "/v1/me/sign-in-code") as Promise<CodeStatus>).then((s) => ({ ...s, proven: false })),
  send: () => send("POST", "/v1/me/sign-in-code/step-up", {}) as Promise<CodeStatus>,
  verify: (code) => send("POST", "/v1/me/sign-in-code/verify", { code }) as Promise<CodeStatus>,
});

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Seconds until `at`, at least 0. */
const secondsTo = (at?: string | null) => (at ? Math.max(0, Math.ceil((Date.parse(at) - Date.now()) / 1000)) : 0);

/** The API with the last status it answered, for the words around the form. */
function useWatched(api: CodeApi): [CodeApi, CodeStatus | undefined] {
  const [status, setStatus] = useState<CodeStatus>();
  const watched = useMemo<CodeApi>(() => {
    const tap = (s: CodeStatus) => (setStatus(s), s);
    return {
      status: () => api.status().then(tap),
      send: () => api.send().then(tap),
      verify: (code) => api.verify(code).then(tap),
    };
  }, [api]);
  return [watched, status];
}

const title = (s?: CodeStatus) => (s?.authenticator ? "Enter your code" : "Check your email");

/**
 * The form: sends a code by email when it opens (unless one is still live, or the user has an authenticator app), then
 * takes the 6 digits, or a recovery code of the app. Calls `done` once this sign-in is proven.
 */
export function EmailCodeForm({ api, done }: { api: CodeApi; done: () => void }) {
  const [status, setStatus] = useState<CodeStatus>();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [wait, setWait] = useState(0);
  const [recovery, setRecovery] = useState(false);
  // The email can arrive before the API has answered the call that sent it. A code entered by then waits for the answer.
  const sending = useRef(false);
  const [early, setEarly] = useState(false);
  const app = status?.authenticator ?? false;
  const started = useRef(false);

  const sendCode = () => {
    setProblem(undefined);
    setBusy(true);
    sending.current = true;
    api
      .send()
      .then((s) => {
        setStatus(s);
        setWait(secondsTo(s.send_after));
        if (s.proven) done();
      })
      .catch((e: unknown) => setProblem(message(e)))
      .finally(() => {
        sending.current = false;
        setBusy(false);
      });
  };

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    api
      .status()
      .then((s) => {
        setStatus(s);
        if (s.proven) return done();
        if (s.authenticator || !s.can_send) return;
        // A code sent a moment ago (a reload) still works: no second email.
        if (s.code_expires_at && secondsTo(s.code_expires_at) > 60) return setWait(secondsTo(s.send_after));
        sendCode();
      })
      .catch((e: unknown) => setProblem(message(e)));
  }, []);

  useEffect(() => {
    if (wait <= 0) return;
    const t = setTimeout(() => setWait((w) => w - 1), 1000);
    return () => clearTimeout(t);
  }, [wait]);

  const verify = (digits: string) => {
    if (sending.current) return setEarly(true);
    if (busy) return;
    if (recovery && !digits.trim()) return setProblem("Enter one of your recovery codes.");
    if (!recovery && digits.length !== 6)
      return setProblem(app ? "Enter the 6 digits your app shows." : "Enter the 6 digits from the email.");
    setProblem(undefined);
    setBusy(true);
    api
      .verify(digits)
      .then((s) => {
        setStatus(s);
        if (s.proven) done();
      })
      .catch((e: unknown) => {
        setCode("");
        setProblem(message(e));
      })
      .finally(() => setBusy(false));
  };

  useEffect(() => {
    if (busy || !early) return;
    setEarly(false);
    if (code.length === 6 && !status?.proven) verify(code);
  }, [busy, early]);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    // The dialog sits in the portal of another form (workspace Settings): its submit must not reach that one.
    e.stopPropagation();
    verify(code);
  };

  if (status && !app && !status.can_send)
    return (
      <Alert variant="destructive">
        <AlertDescription>
          This Locksmith cannot send email, so it cannot send you a code. Ask its admin to set up email.
        </AlertDescription>
      </Alert>
    );

  return (
    <form className="flex w-full flex-col gap-3 text-left" onSubmit={submit}>
      <p className="m-0 text-sm text-muted-foreground" data-testid="email-hint">
        {recovery ? (
          "Enter one of the recovery codes you saved when you set up your authenticator app. Each works once."
        ) : app ? (
          "Enter the 6-digit code your authenticator app shows for Locksmith."
        ) : status?.email_hint ? (
          <>
            We sent a 6-digit code to <strong className="text-foreground">{status.email_hint}</strong>. It works for 10
            minutes.
          </>
        ) : (
          "Sending a code to your email address…"
        )}
      </p>
      {recovery ? (
        <Input
          key="recovery"
          aria-label="Recovery code"
          name="recovery-code"
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          autoFocus
          className="font-mono"
          aria-invalid={problem ? true : undefined}
          value={code}
          onChange={(e) => {
            setCode(e.target.value);
            if (problem) setProblem(undefined);
          }}
        />
      ) : (
        <InputOTP
          aria-label="Code"
          name="code"
          maxLength={6}
          pattern="^[0-9]+$"
          autoComplete="one-time-code"
          autoFocus
          aria-invalid={problem ? true : undefined}
          containerClassName="justify-center"
          value={code}
          onChange={(v) => {
            setCode(v);
            if (problem) setProblem(undefined);
          }}
          onComplete={verify}
        >
          <InputOTPGroup>
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <InputOTPSlot key={i} index={i} />
            ))}
          </InputOTPGroup>
        </InputOTP>
      )}
      {problem && (
        <Alert variant="destructive">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      )}
      <Button type="submit" size="lg" className="w-full" disabled={busy}>
        {busy ? <Spinner /> : null}
        Continue
      </Button>
      {app ? (
        <Button
          type="button"
          variant="link"
          className="h-auto self-center p-0"
          disabled={busy}
          onClick={() => {
            setRecovery(!recovery);
            setCode("");
            setProblem(undefined);
          }}
        >
          {recovery ? "Use your authenticator app" : "Use a recovery code"}
        </Button>
      ) : (
        <Button
          type="button"
          variant="link"
          className="h-auto self-center p-0"
          disabled={busy || wait > 0}
          onClick={sendCode}
        >
          {wait > 0 ? `Send a new code in ${wait} s` : "Send a new code"}
        </Button>
      )}
    </form>
  );
}

/** A page around the sign-in card: the mark, a title, a line and the content. */
export function CardPage({
  title,
  lede,
  children,
}: {
  title: string;
  lede: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <main className="relative grid min-h-screen place-items-center bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <Card className="animate-in fade-in-0 duration-300 motion-reduce:animate-none w-full max-w-[400px] items-center gap-3.5 rounded-[18px] px-7 pt-9 pb-6 text-center shadow-md">
        <Mark size={56} />
        <h1 className="m-0 mt-1 text-xl font-semibold">{title}</h1>
        <p className="m-0 mb-1.5 text-[15px] leading-[22px] text-muted-foreground">{lede}</p>
        {children}
      </Card>
    </main>
  );
}

/** Between sign-in and the console: the workspace (or the user) asks for a code. */
export function EmailCodePage({ api, done, signOut }: { api: CodeApi; done: () => void; signOut: () => void }) {
  const [watched, status] = useWatched(api);
  // Whether the user turned codes on themselves: then a sign-in pass does not skip them, so the page does not offer one.
  const own = status?.ask_every_sign_in;
  return (
    <CardPage
      title={title(status)}
      lede={
        status?.authenticator
          ? "One more step to finish signing in."
          : "Enter the code we sent you to finish signing in."
      }
    >
      <EmailCodeForm api={watched} done={done} />
      {own !== undefined && (
        <p className="m-0 text-sm text-muted-foreground">
          {status?.authenticator
            ? own
              ? "Lost your phone? Use a recovery code. Without one, whoever runs this Locksmith has to turn off your two-factor authentication (2FA)."
              : "Lost your phone? Use a recovery code, or ask an owner or admin of the workspace for a sign-in pass."
            : own
              ? "Can't get the email? Look in your spam folder, and ask whoever runs this Locksmith to check that it can send email. You turned codes on yourself, so a sign-in pass does not skip them."
              : "Can't get the email? Ask an owner or admin of the workspace for a sign-in pass."}
        </p>
      )}
      <Button variant="ghost" size="sm" className="mt-1" onClick={signOut}>
        Use another account
      </Button>
    </CardPage>
  );
}

/** The workspace does not accept how the user signed in, or the network they are on (`tryAgain`: they may change it). */
/** Another workspace the user is in, and what opens it. */
export interface OtherWorkspace {
  id: string;
  name: string;
  open: () => void;
}

export function NotAllowedPage({
  title = "Sign in another way",
  detail,
  signOut,
  others = [],
  tryAgain,
}: {
  title?: string;
  detail: string;
  signOut: () => void;
  tryAgain?: () => void;
  /** Every other workspace the user is in, by name: some may refuse them too, so no single one is picked for them. */
  others?: OtherWorkspace[];
}) {
  return (
    <CardPage title={title} lede={detail}>
      <div className="flex w-full flex-col gap-2.5">
        {tryAgain && (
          <Button size="lg" className="w-full" onClick={tryAgain}>
            Try again
          </Button>
        )}
        <Button size="lg" variant={tryAgain ? "outline" : "default"} className="w-full" onClick={signOut}>
          Sign out
        </Button>
      </div>
      {others.length > 0 && (
        <section className="mt-6 w-full" aria-label="Your other workspaces">
          <h2 className="m-0 mb-2.5 text-sm font-semibold">Your other workspaces</h2>
          <div className="flex max-h-60 w-full flex-col gap-2.5 overflow-y-auto">
            {others.map((o) => (
              <Button key={o.id} size="lg" variant="outline" className="w-full shrink-0" onClick={o.open}>
                <span className="truncate">Open {o.name}</span>
              </Button>
            ))}
          </div>
        </section>
      )}
    </CardPage>
  );
}

/**
 * An invite link opened by someone who is signed in already: nothing on the way here said what the link does, so it asks
 * before they join a workspace whose owners will see their name and email.
 */
export function InviteConfirmPage({
  invite,
  email,
  join,
  notNow,
  signOut,
}: {
  invite: InviteInfo;
  /** The address signed in with. */
  email?: string | undefined;
  join: () => void;
  notNow: () => void;
  signOut: () => void;
}) {
  const workspace = invite.workspace ?? "this workspace";
  const role = ROLE_NAMES[invite.role ?? ""];
  const other = email !== undefined && email.toLowerCase() !== invite.email.toLowerCase();
  return (
    <CardPage
      title={`Join ${workspace}?`}
      lede={
        other
          ? `The invite is for ${invite.email}, and you are signed in as ${email}.`
          : `You are signed in as ${email ?? invite.email}. You will join${role ? ` as ${role}` : ""}, and its owners and admins will see your name and email.`
      }
    >
      <div className="flex w-full flex-col gap-2.5">
        {other ? (
          <Button size="lg" className="w-full" onClick={signOut}>
            Sign out and use another account
          </Button>
        ) : (
          <Button size="lg" className="w-full" onClick={join}>
            Join {workspace}
          </Button>
        )}
        <Button size="lg" variant="outline" className="w-full" onClick={notNow}>
          Not now
        </Button>
      </div>
    </CardPage>
  );
}

/**
 * An invite link that did not let this sign-in in. The API answers every refusal the same way (another address, used,
 * expired or revoked), so the page names the address signed in with and lets the person try another account.
 */
export function InviteRefusedPage({ email, signOut }: { email?: string; signOut: () => void }) {
  return (
    <CardPage
      title="This invite is not for this account"
      lede={
        email
          ? `You are signed in as ${email}. The invite was sent to another address, or it was used, cancelled or has expired.`
          : "The invite was sent to another address, or it was used, cancelled or has expired."
      }
    >
      <div className="flex w-full flex-col gap-2.5">
        <Button size="lg" className="w-full" onClick={signOut}>
          Sign out and use another account
        </Button>
        <p className="m-0 text-sm text-muted-foreground">
          Then open the invite link again. If it still does not work, ask whoever invited you for a new one.
        </p>
      </div>
    </CardPage>
  );
}

/** The form in a dialog, for a change that needs this sign-in proven first. */
export function EmailCodeDialog({
  api,
  open,
  done,
  cancel,
}: {
  api: CodeApi;
  open: boolean;
  done: () => void;
  cancel: () => void;
}) {
  const [watched, status] = useWatched(api);
  return (
    <Dialog open={open} onOpenChange={(o) => !o && cancel()}>
      <DialogContent className="sm:max-w-[420px]">
        <DialogHeader>
          <DialogTitle>{title(status)}</DialogTitle>
          <DialogDescription>
            {status?.authenticator
              ? "This change needs a code from your authenticator app."
              : "Enter the code we sent you to confirm this change."}
          </DialogDescription>
        </DialogHeader>
        {open && <EmailCodeForm api={watched} done={done} />}
      </DialogContent>
    </Dialog>
  );
}
