// The two-factor code of a sign-in: emailed, or from the user's authenticator app. Rust sends and checks it.
import { useCallback, useEffect, useRef, useState, type SubmitEvent } from "react";
import { unwrap } from "@locksmith/sdk";
import { api, call, messageOf } from "./bridge";

const NO_EMAIL =
  "This Locksmith cannot send email, so it cannot send you a code. Ask its admin to set up email, then try again.";

const send = () => call<void>("plugin:presence|send_code");

/** Whether a code sent before can still be entered for a minute or more. */
const isLive = (expires?: string | null) => !!expires && Date.parse(expires) - Date.now() > 60_000;

interface Options {
  onEntered: () => void;
  /** Finishes a sign-in: done at once when it has its code already, and a code that still works is not sent again. */
  signIn?: boolean;
}

/** Sends a code when it opens, unless the user has an authenticator app, and enters what the user types. */
export function useCode({ onEntered, signIn = false }: Options) {
  /** Whether the codes come from an authenticator app; undefined until the server said. */
  const [app, setApp] = useState<boolean>();
  /** Where the code went, partly hidden. */
  const [email, setEmail] = useState<string | null>();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const entered = useRef(onEntered);
  entered.current = onEntered;

  const run = useCallback((work: () => Promise<void>) => {
    setBusy(true);
    setError("");
    work()
      .catch((e: unknown) => setError(messageOf(e)))
      .finally(() => setBusy(false));
  }, []);
  const start = useCallback(
    () =>
      run(async () => {
        const s = unwrap(await api.GET("/v1/me/sign-in-code"));
        if (signIn && s.proven) return entered.current();
        if (!s.authenticator && s.can_send === false) throw new Error(NO_EMAIL);
        setApp(s.authenticator);
        setEmail(s.email_hint);
        if (!s.authenticator && !(signIn && isLive(s.code_expires_at))) await send();
      }),
    [run, signIn],
  );
  useEffect(start, [start]);

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    run(async () => {
      await call<void>("plugin:presence|enter_code", { code: code.trim() });
      entered.current();
    });
  };
  return { app, email, code, setCode, busy, error, submit, start, sendAgain: () => run(send) };
}
