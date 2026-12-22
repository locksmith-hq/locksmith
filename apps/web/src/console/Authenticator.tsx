// The user's authenticator app (TOTP) in User settings > Authentication: set it up with a QR code, save the recovery
// codes, remove it. The server asks for a fresh code before either change (`withFreshCode`).
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { CopyButton } from "@locksmith-hq/ui/copy-button";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@locksmith-hq/ui/input-otp";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Smartphone } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { encode } from "uqr";
import type { CodeStatus } from "./EmailCode";
import { send, signInCodes } from "./live";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { withFreshCode } from "./stepUp";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** A QR code, dark on white in both themes so every camera reads it. */
export function QrCode({ text, label }: { text: string; label: string }) {
  const { size, path } = useMemo(() => {
    const { size, data } = encode(text, { ecc: "M", border: 4 });
    const path = data.flatMap((row, y) => row.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : ""))).join("");
    return { size, path };
  }, [text]);
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-48 rounded-md border border-border bg-white"
    >
      <path d={path} fill="#000" />
    </svg>
  );
}

/** The row: whether an authenticator app is on, and the button that sets it up or removes it. */
export function AuthenticatorRow({ say, asks }: { say: (note: string) => void; asks: (on: boolean) => void }) {
  const [status, setStatus] = useState<CodeStatus>();
  const [setup, setSetup] = useState<{ setup_key: string; otpauth_uri: string }>();
  const [removing, setRemoving] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const load = () =>
    signInCodes()
      .status()
      .then(setStatus, () => undefined);
  useEffect(() => void load(), []);

  const start = () => {
    setBusy(true);
    setProblem(undefined);
    withFreshCode(() => send((r) => r.startAuthenticator()))
      .then(setSetup, (e: unknown) => setProblem(message(e)))
      .finally(() => setBusy(false));
  };
  const remove = async () => {
    setProblem(undefined);
    try {
      const s = await withFreshCode(() => send((r) => r.removeAuthenticator()));
      if (!s) return;
      setStatus(s);
      asks(s.ask_every_sign_in);
      setRemoving(false);
      say("Authenticator app removed");
    } catch (e) {
      setProblem(message(e));
      setRemoving(false);
    }
  };

  // Not in this build or install, or not answered yet: no row that leads nowhere.
  if (!status?.authenticator && !status?.can_add_authenticator) return null;
  const left = status.recovery_codes_left ?? 0;
  return (
    <SettingRow
      title="Authenticator app"
      about={
        status.authenticator
          ? `Codes come from your app, and none is sent by email. ${left} recovery ${left === 1 ? "code" : "codes"} left.`
          : "Get codes from an app on your phone or a password manager. Stronger than email: someone in your mailbox still cannot sign in."
      }
    >
      {status.authenticator ? (
        <Button variant="outline" size="sm" onClick={() => setRemoving(true)}>
          Remove
        </Button>
      ) : (
        <Button variant="outline" size="sm" disabled={busy} onClick={start}>
          {busy ? <Spinner /> : null}
          Set up
        </Button>
      )}
      {problem && (
        <Alert variant="destructive" className="mt-3">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      )}
      {setup && (
        <SetUp
          setup={setup}
          on={() => {
            asks(true);
            void load();
          }}
          close={(done) => {
            setSetup(undefined);
            if (done) say("Authenticator app is on");
          }}
        />
      )}
      <ConfirmDialog
        open={removing}
        onClose={() => setRemoving(false)}
        onConfirm={remove}
        title="Remove your authenticator app?"
        confirmLabel="Remove"
        danger
      >
        Its codes and your recovery codes stop working.{" "}
        {status.can_send
          ? "Codes come by email again."
          : "This Locksmith cannot send email, so two-factor authentication (2FA) turns off."}
      </ConfirmDialog>
    </SettingRow>
  );
}

/** The window: scan, enter the first code, then save the recovery codes (shown once, so it closes by its button). */
function SetUp({
  setup,
  on,
  close,
}: {
  setup: { setup_key: string; otpauth_uri: string };
  on: () => void;
  close: (done: boolean) => void;
}) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [codes, setCodes] = useState<string[]>();

  const confirm = (digits: string) => {
    if (busy) return;
    if (digits.length !== 6) return setProblem("Enter the 6 digits your app shows.");
    setBusy(true);
    setProblem(undefined);
    send((r) => r.confirmAuthenticator(digits))
      .then(
        (r) => {
          if (!r) return;
          setCodes(r.recovery_codes);
          on();
        },
        (e: unknown) => {
          setCode("");
          setProblem(message(e));
        },
      )
      .finally(() => setBusy(false));
  };

  if (codes) {
    const text = codes.join("\n");
    return (
      <Modal onClose={() => close(true)} locked>
        <ModalHeader icon={<Smartphone />}>
          <ModalTitle>Save your recovery codes</ModalTitle>
          <ModalDescription>
            Each signs you in once when you do not have your phone. They are shown only now, so keep them somewhere
            safe, away from your phone.
          </ModalDescription>
        </ModalHeader>
        <ModalBody>
          {/* Blocked in Session Replay: the codes are credentials. */}
          <ul
            data-sentry-block
            className="m-0 grid list-none grid-cols-2 gap-x-4 gap-y-1.5 rounded-md border border-border p-3 font-mono text-[13px] max-[420px]:grid-cols-1"
            aria-label="Recovery codes"
          >
            {codes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <div className="mt-3 flex items-center gap-2">
            <CopyButton value={text} label="recovery codes" />
            <Button variant="outline" size="sm" asChild>
              <a
                href={`data:text/plain;charset=utf-8,${encodeURIComponent(`${text}\n`)}`}
                download="locksmith-recovery-codes.txt"
              >
                Download
              </a>
            </Button>
          </div>
        </ModalBody>
        <ModalFooter>
          <Button onClick={() => close(true)}>I saved them</Button>
        </ModalFooter>
      </Modal>
    );
  }

  return (
    <Modal onClose={() => close(false)}>
      <form
        className="contents"
        onSubmit={(e) => {
          e.preventDefault();
          e.stopPropagation();
          confirm(code);
        }}
      >
        <ModalHeader icon={<Smartphone />}>
          <ModalTitle>Set up an authenticator app</ModalTitle>
          <ModalDescription>
            Scan this with your authenticator app or password manager, then enter the code it shows.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="flex flex-col items-center gap-4">
          {/* Blocked in Session Replay: the QR code and the key are the app's secret. */}
          <div data-sentry-block className="flex w-full flex-col items-center gap-3">
            <QrCode text={setup.otpauth_uri} label="QR code for your authenticator app" />
            <div className="flex w-full min-w-0 flex-col gap-1 text-[13px]">
              <span className="text-muted-foreground">Cannot scan it? Type this setup key into the app:</span>
              <div className="flex min-w-0 items-center gap-2">
                <code className="min-w-0 flex-1 font-mono text-xs break-all" aria-label="Setup key">
                  {setup.setup_key.match(/.{1,4}/g)?.join(" ")}
                </code>
                <CopyButton value={setup.setup_key} label="setup key" />
              </div>
            </div>
          </div>
          <InputOTP
            aria-label="Code from the app"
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
            onComplete={confirm}
          >
            <InputOTPGroup>
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <InputOTPSlot key={i} index={i} />
              ))}
            </InputOTPGroup>
          </InputOTP>
          {problem && (
            <Alert variant="destructive">
              <AlertDescription>{problem}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button type="button" variant="outline" onClick={() => close(false)}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? <Spinner /> : null}
            Turn on
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}
