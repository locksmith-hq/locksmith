// The two-factor code of a sign-in: emailed, or from the user's authenticator app. Rust sends and checks it.
import { useCallback, useEffect, useRef, useState, type SubmitEvent } from "react";
import { unwrap } from "@locksmith/sdk";
import { api, call, messageOf } from "./bridge";

const NO_EMAIL =
  "This Locksmith cannot send email, so it cannot send you a code. Ask its admin to set up email, then try again.";

const send = () => call<void>("plugin:presence|send_code");

const read = async () => unwrap(await api.GET("/v1/me/sign-in-code"));

/** The digits of an emailed code and of an authenticator app's. */
export const DIGITS = 6;

/** Whether a code sent before can still be entered. */
const isLive = (expires?: string | null) => !!expires && Date.parse(expires) > Date.now();

interface Options {
  onEntered: () => void;
  /**
   * Finishes a sign-in: done at once when it has its code already. A code is sent only while the window shows, and not
   * while the last one still works: a sign-in's proof can run out with the window closed and nobody there to read it.
   */
  signIn?: boolean;
}

/** Sends a code when it opens, unless the user has an authenticator app, and enters what the user types. */
export function useCode({ onEntered, signIn = false }: Options) {
  /** Whether the codes come from an authenticator app; undefined until the server said. */
  const [app, setApp] = useState<boolean>();
  /** The user asks for a code at every sign-in themselves, so nobody can let them in without one. */
  const [own, setOwn] = useState(true);
  /** Where the code went, partly hidden. */
  const [email, setEmail] = useState<string | null>();
  const [code, setCode] = useState("");
  /** The user enters one of their recovery codes in place of the authenticator app's. */
  const [recovery, setRecovery] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const entered = useRef(onEntered);
  entered.current = onEntered;

  const working = useRef(false);
  const run = useCallback((work: () => Promise<void>) => {
    working.current = true;
    setBusy(true);
    setError("");
    work()
      .catch((e: unknown) => setError(messageOf(e)))
      .finally(() => {
        working.current = false;
        setBusy(false);
      });
  }, []);
  const start = useCallback(
    () =>
      run(async () => {
        const s = await read();
        if (signIn && s.proven) return entered.current();
        if (!s.authenticator && s.can_send === false) throw new Error(NO_EMAIL);
        setApp(s.authenticator);
        setOwn(s.ask_every_sign_in);
        setEmail(s.email_hint);
        if (s.authenticator || (signIn && (document.hidden || isLive(s.code_expires_at)))) return;
        await send();
      }),
    [run, signIn],
  );
  useEffect(start, [start]);
  useEffect(() => {
    if (!signIn || app !== false) return;
    const back = () => {
      if (working.current) return;
      read().then(
        (s) => {
          if (working.current) return;
          if (s.proven) entered.current();
          else if (!isLive(s.code_expires_at)) run(send);
        },
        () => {}, // the user can still enter the code, or ask for another and see why not
      );
    };
    window.addEventListener("focus", back);
    return () => window.removeEventListener("focus", back);
  }, [signIn, app, run]);

  const whole = (typed: string) => (recovery ? typed.trim() !== "" : typed.length === DIGITS);
  const enter = (typed: string) => {
    if (working.current || !whole(typed)) return;
    run(async () => {
      try {
        await call<void>("plugin:presence|enter_code", { code: typed.trim() });
      } catch (e) {
        // Any other failure says nothing about the code, so the user can send it again.
        if ((e as { kind?: string } | null)?.kind === "bad_request") setCode("");
        throw e;
      }
      entered.current();
    });
  };
  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    enter(code);
  };
  const type = (typed: string) => {
    setCode(typed);
    if (typed) setError("");
  };
  const switchRecovery = () => {
    setRecovery(!recovery);
    setCode("");
    setError("");
  };
  return {
    app,
    own,
    email,
    code,
    type,
    enter,
    recovery,
    switchRecovery,
    ready: !busy && whole(code),
    busy,
    error,
    submit,
    start,
    sendAgain: () => run(send),
  };
}
