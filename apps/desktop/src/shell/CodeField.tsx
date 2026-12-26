import { Button } from "@locksmith-hq/ui/button";
import { Field, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@locksmith-hq/ui/input-otp";
import { DIGITS, type useCode } from "../lib/code";

/**
 * Where the user enters a two-factor code: a box for each digit, sent once the last one is in. A user with an
 * authenticator app can enter a recovery code instead, which is longer and has letters.
 */
export function CodeField({ of }: { of: ReturnType<typeof useCode> }) {
  const { app, code, type, enter, recovery, switchRecovery, busy, error } = of;
  return (
    <div className="flex flex-col items-center gap-3">
      {recovery ? (
        <Field>
          <FieldLabel required htmlFor="recovery-code">
            Recovery code
          </FieldLabel>
          <Input
            id="recovery-code"
            required
            autoFocus
            autoComplete="off"
            autoCapitalize="characters"
            spellCheck={false}
            className="font-mono"
            aria-invalid={error ? true : undefined}
            value={code}
            onChange={(e) => type(e.target.value)}
          />
        </Field>
      ) : (
        <InputOTP
          aria-label="Code"
          aria-required
          maxLength={DIGITS}
          pattern="^[0-9]+$"
          autoComplete="one-time-code"
          autoFocus
          aria-invalid={error ? true : undefined}
          containerClassName="justify-center"
          value={code}
          onChange={type}
          onComplete={enter}
        >
          <InputOTPGroup>
            {Array.from({ length: DIGITS }, (_, i) => (
              <InputOTPSlot key={i} index={i} />
            ))}
          </InputOTPGroup>
        </InputOTP>
      )}
      {app && (
        <Button type="button" variant="link" className="h-auto p-0" disabled={busy} onClick={switchRecovery}>
          {recovery ? "Use your authenticator app" : "Use a recovery code"}
        </Button>
      )}
    </div>
  );
}
