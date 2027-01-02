// The waiting list form, shown in the hero and again at the close. Both copies share one answer: join in one and
// the other shows the confirmation too.
import { useEffect, useId, useState } from "react";
import { ArrowRight } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Input } from "@locksmith-hq/ui/input";
import { Label } from "@locksmith-hq/ui/label";
import { Mark } from "@locksmith-hq/ui/mark";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { ACTION, HERO } from "./content";
import { join } from "@locksmith/web-parts/waitlist";
import { MESSAGES } from "./join";

/** Who joined, and whether they still have to confirm from their inbox. */
/** The mark on the joined note: it mounts locked and opens a frame later, so the bolts are seen drawing back. */
function OpeningMark() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const f = requestAnimationFrame(() => setOpen(true));
    return () => cancelAnimationFrame(f);
  }, []);
  return <Mark small size={34} open={open} />;
}

export interface Joined {
  email: string;
  check: boolean;
}

export interface WaitlistProps {
  joined: Joined | null;
  onJoined: (joined: Joined) => void;
  /** The id of the email field, when something outside the form needs to focus it. */
  field?: string;
  /** `stack` puts the button under the field (the hero's narrow column); `row` puts them side by side. */
  layout?: "stack" | "row";
}

export function Waitlist({ joined, onJoined, field, layout = "row" }: WaitlistProps) {
  const own = useId();
  const id = field ?? `${own}-email`;
  const [email, setEmail] = useState("");
  const [trap, setTrap] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [invalid, setInvalid] = useState(false);

  if (joined)
    return (
      <div className="joined" role="status">
        <OpeningMark />
        <p>
          {joined.check ? (
            <>
              <strong>Check your inbox.</strong>
              <span>
                We sent a confirmation link to {joined.email}. Confirm, and we will email you once, when Locksmith Cloud
                opens.
              </span>
            </>
          ) : (
            <>
              <strong>You are on the waiting list.</strong>
              <span>We will email {joined.email} when Locksmith Cloud opens, and for nothing else.</span>
            </>
          )}
        </p>
      </div>
    );

  return (
    <form
      className="waitlist"
      data-layout={layout}
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        setBusy(true);
        setError(null);
        setInvalid(false);
        const result = await join(email, "site", trap, import.meta.env.VITE_WAITLIST_URL);
        setBusy(false);
        if (result === "joined" || result === "check") onJoined({ email: email.trim(), check: result === "check" });
        else {
          setError(MESSAGES[result]);
          setInvalid(result === "invalid");
        }
      }}
    >
      <Label required htmlFor={id}>
        Email address
      </Label>
      <div className="waitlist-row">
        <Input
          id={id}
          type="email"
          name="email"
          autoComplete="email"
          inputMode="email"
          placeholder="you@company.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          aria-invalid={invalid || undefined}
          maxLength={254}
          aria-describedby={`${id}-note`}
          required
          className="h-12 min-w-0 grow text-base"
        />
        <Button type="submit" size="lg" disabled={busy} className="btn">
          {busy ? "Joining…" : ACTION}
          {busy ? <Spinner /> : <ArrowRight />}
        </Button>
      </div>
      {/* People never see or reach this field; a script that fills every input gives itself away. */}
      <input
        className="waitlist-trap"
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
        className="waitlist-note"
        role="status"
        aria-live="polite"
        data-error={error ? true : undefined}
      >
        {error ?? HERO.note}
      </p>
    </form>
  );
}
