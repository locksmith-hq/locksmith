// The frame every Locksmith sign-in page shares, the same card as the console's own sign-in page
// (apps/web/src/console/SignIn.tsx): the mark, the wordmark, a title, then the page's own content.
import { useState, type ComponentProps, type ReactNode } from "react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Card } from "@locksmith-hq/ui/card";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { Mark } from "@locksmith-hq/ui/mark";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import type { KcContext } from "./KcContext";
import { plainMessage } from "./messages";
import { AppearanceToggle, useAppearance, type Appearance } from "@locksmith-hq/ui/appearance";

// Keycloak runs on its own origin, so it keeps its own choice. The console's sign-in page passes its choice as
// `ls_theme` on the authorize URL (Keycloak ignores the parameter); that wins on the first page.
const fromConsole = () => (new URLSearchParams(location.search).get("ls_theme") ?? undefined) as Appearance | undefined;

export function Shell({
  title,
  lead,
  message,
  footer,
  children,
}: {
  title: string;
  lead?: ReactNode;
  /** Keycloak's page-level message (wrong password, mail sent...). */
  message?: KcContext["message"];
  footer?: ReactNode;
  children?: ReactNode;
}) {
  // Hovering the mark unlocks it, as on the console sidebar and the design-system site.
  const [open, setOpen] = useState(false);
  const [appearance, setAppearance] = useAppearance({ initial: fromConsole() });
  return (
    // A soft glow of the brand colour behind the card, from the top of the page.
    <main className="relative grid min-h-screen place-items-center bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <AppearanceToggle value={appearance} onValueChange={setAppearance} className="absolute top-4 right-4" />
      <Card className="animate-in fade-in-0 duration-300 motion-reduce:animate-none w-full max-w-[400px] gap-5 rounded-[18px] px-7 pt-9 pb-7 shadow-md">
        <header className="flex flex-col items-center gap-3 text-center">
          <Mark size={56} open={open} onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)} />
          <Wordmark size={18} />
          <h1 className="m-0 mt-2 text-xl font-semibold">{title}</h1>
          {lead && <p className="m-0 text-[15px] leading-[22px] text-muted-foreground">{lead}</p>}
        </header>
        {message && (
          <Alert variant={message.type === "error" ? "destructive" : "default"}>
            <AlertDescription>{plainMessage(message.summary)}</AlertDescription>
          </Alert>
        )}
        {children}
        {footer && <p className="m-0 text-center text-sm text-muted-foreground">{footer}</p>}
      </Card>
    </main>
  );
}

/** The password policy every install gets (`PASSWORD_POLICY` in infra/docker/keycloak-start.sh), said before it refuses. */
export const PASSWORD_HINT = "At least 12 characters. Not your email address or a common password.";

/** A labelled input whose `name` is the form field Keycloak reads. The id doubles as the stock theme's id. */
export function TextField({
  label,
  error,
  hint,
  id,
  ...input
}: { label: string; error?: string; hint?: string; id: string } & ComponentProps<typeof Input>) {
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id} required={input.required}>
        {label}
      </FieldLabel>
      <Input
        id={id}
        name={id}
        aria-invalid={error ? true : undefined}
        aria-describedby={[hint && `${id}-hint`, error && `${id}-error`].filter(Boolean).join(" ") || undefined}
        {...input}
      />
      {hint && <FieldDescription id={`${id}-hint`}>{hint}</FieldDescription>}
      {error && <FieldError id={`${id}-error`}>{plainMessage(error)}</FieldError>}
    </Field>
  );
}
