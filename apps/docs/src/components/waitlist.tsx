import { useEffect, useId, useState, type ReactNode } from "react";
import { Cloud, MailCheck } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { Spinner } from "@locksmith-hq/ui/spinner";

import { join } from "@locksmith/web-parts/waitlist";

import { MESSAGES, WAITLIST_URL } from "../waitlist";

const NOTE = "We email you when Locksmith Cloud opens. Nothing else, and every email has an unsubscribe link.";

/** The email field and button. Shown only when the site was built with the waiting list's address. */
function Form({ url }: { url: string }) {
  const id = useId();
  const [email, setEmail] = useState("");
  const [trap, setTrap] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<{ email: string; check: boolean } | null>(null);
  // Until the script runs, a submit would be a plain GET that puts the address in the URL: keep the button off.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);

  if (done)
    return (
      <p className="doc-waitlist-done" role="status">
        <MailCheck aria-hidden />
        <span>
          {done.check ? (
            <>
              <strong>Check your inbox.</strong> We sent a link to {done.email}. Confirm, and we will email you once,
              when Locksmith Cloud opens.
            </>
          ) : (
            <>
              <strong>You are on the waiting list.</strong> We will email {done.email} once, when Locksmith Cloud opens.
            </>
          )}
        </span>
      </p>
    );

  return (
    <form
      className="doc-waitlist-form"
      method="post"
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        setBusy(true);
        setError(null);
        const result = await join(email, "docs", trap, url);
        setBusy(false);
        if (result === "joined" || result === "check") setDone({ email: email.trim(), check: result === "check" });
        else if (result !== "closed") setError(MESSAGES[result]);
      }}
    >
      <Label required htmlFor={`${id}-email`} className="doc-waitlist-label">
        Email address
      </Label>
      <div className="doc-waitlist-row">
        <Input
          id={`${id}-email`}
          type="email"
          name="email"
          autoComplete="email"
          inputMode="email"
          placeholder="you@example.com"
          value={email}
          onChange={(e) => {
            setEmail(e.target.value);
            if (error) setError(null);
          }}
          aria-invalid={error ? true : undefined}
          aria-describedby={`${id}-note`}
          required
        />
        <Button type="submit" disabled={busy || !ready}>
          Join the waiting list
          {busy ? <Spinner /> : null}
        </Button>
      </div>
      {/* People never see or reach this field; a script that fills every input gives itself away. */}
      <input
        className="doc-waitlist-trap"
        type="text"
        name="website"
        tabIndex={-1}
        autoComplete="off"
        aria-hidden="true"
        value={trap}
        onChange={(e) => setTrap(e.target.value)}
      />
      <p
        id={`${id}-note`}
        className="doc-waitlist-note"
        role={error ? "alert" : "status"}
        data-error={error ? true : undefined}
      >
        {error ?? NOTE}
      </p>
      <noscript>
        <p className="doc-waitlist-note">Turn on JavaScript to join the waiting list.</p>
      </noscript>
    </form>
  );
}

/**
 * Locksmith Cloud is not open yet: a notice with the waiting list form. Written in Markdown as `> [!WAITLIST]`
 * (the quote's text is the notice), and on the home page.
 */
export function Waitlist({
  title = "Locksmith Cloud is on its way",
  children,
}: {
  title?: string;
  children?: ReactNode;
}) {
  return (
    <section className="doc-waitlist" aria-label={title} data-waitlist>
      <div className="doc-waitlist-head">
        <Cloud aria-hidden />
        <p className="doc-waitlist-title" role="heading" aria-level={2}>
          {title}
        </p>
      </div>
      <div className="doc-waitlist-text doc-prose">
        {children ?? (
          <p>The hosted service is still being built. Join the waiting list and we will email you when it opens.</p>
        )}
      </div>
      {WAITLIST_URL ? (
        <Form url={WAITLIST_URL} />
      ) : (
        <p className="doc-waitlist-note">The waiting list opens here soon.</p>
      )}
    </section>
  );
}
