// A form in a modal, split into steps: nobody scrolls to reach a field (AGENTS.md, UI rules). It draws everything
// inside `Modal`: the header with the step names, the open step's fields, and Back, Next and the last button. A form
// that turns out short passes one step and looks like any other form.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Stepper } from "@locksmith-hq/ui/stepper";
import { cn } from "cn";
import { useEffect, useRef, useState, type ComponentProps, type FormEvent, type ReactNode } from "react";
import { ModalBody, ModalClose, ModalFooter, ModalHeader } from "./Modal";

export interface FormStep {
  /** One or two words, shown in the step list. */
  name: string;
  /** The step's fields. As a function it is told whether the user already tried to go on, to show what is missing. */
  body: ReactNode | ((tried: boolean) => ReactNode);
  /** Whether the step can be left. Without it, the browser's own rules on its fields decide (`required`, `type`). */
  check?: (step: HTMLElement) => boolean;
  /** The button that leaves the step, "Next" when not given: "Skip" on a step left empty. */
  next?: string | undefined;
}

const CONTROLS = "input, textarea, select";
const FOCUSABLE =
  "input:not([type=hidden]):not(:disabled), textarea:not(:disabled), [role=combobox]:not(:disabled), [role=radio]:not(:disabled), button:not(:disabled)";

export function FormSteps({
  label,
  header,
  icon,
  iconTone,
  steps,
  submit,
  busy = false,
  busyLabel,
  disabled = false,
  error,
  editing = false,
  cancel = "Cancel",
  className,
  onSubmit,
  onChange,
}: {
  /** The form's name for screen readers. */
  label: string;
  /** The title, description and docs link, as in `ModalHeader`. */
  header: ReactNode;
  icon?: ReactNode;
  iconTone?: ComponentProps<typeof ModalHeader>["iconTone"];
  steps: FormStep[];
  /** The last button: "Create agent". */
  submit: string;
  busy?: boolean;
  /** What the last button says while busy: "Creating…". */
  busyLabel?: string;
  /** The last button cannot be pressed yet. */
  disabled?: boolean;
  /** Why the last try failed. */
  error?: ReactNode;
  /** Changing something that exists: every step has the save button, so one change does not take a walk to the end. */
  editing?: boolean;
  cancel?: string;
  /** Classes for each step's own box. */
  className?: string;
  /** Every step passed its check. The form holds the fields of all the steps. */
  onSubmit: (e: FormEvent<HTMLFormElement>) => void;
  /** Any field changed. */
  onChange?: (e: FormEvent<HTMLFormElement>) => void;
}) {
  const [at, setAt] = useState(0);
  const [tried, setTried] = useState<ReadonlySet<string>>(new Set());
  const form = useRef<HTMLFormElement>(null);
  const moved = useRef(false);
  const step = Math.min(at, steps.length - 1);
  // Steps that went away and come back are walked again, not jumped over.
  if (at !== step) setAt(step);
  const last = step === steps.length - 1;
  const panel = (i: number) => form.current?.querySelector<HTMLElement>(`[data-form-step="${i}"]`);

  // A new step starts at its first field, so the keyboard and a screen reader follow.
  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    const open = form.current?.querySelector<HTMLElement>("[data-form-step]:not([hidden])");
    open?.parentElement?.scrollTo?.({ top: 0 });
    (open?.querySelector<HTMLElement>("[cmdk-input]") ?? open?.querySelector<HTMLElement>(FOCUSABLE))?.focus();
  }, [step]);

  // The reason a try failed is in view, however long the open step is.
  const alert = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error) alert.current?.scrollIntoView?.({ block: "nearest" });
  }, [error]);

  const go = (to: number) => {
    moved.current = true;
    setAt(to);
  };
  /** Whether step `i` can be left. When it cannot, it opens on the first field that stops it. */
  const passes = (i: number) => {
    const check = steps[i]!.check;
    const wrong = check
      ? undefined
      : [...(panel(i)?.querySelectorAll<HTMLInputElement>(CONTROLS) ?? [])].find((el) => !el.checkValidity());
    if (check ? check(panel(i)!) : !wrong) return true;
    setTried((t) => new Set(t).add(steps[i]!.name));
    setAt(i);
    // After the step and its messages are drawn.
    requestAnimationFrame(() =>
      wrong ? wrong.reportValidity() : panel(i)?.querySelector<HTMLElement>("[aria-invalid=true]")?.focus(),
    );
    return false;
  };

  return (
    <form
      ref={form}
      className="contents"
      aria-label={label}
      aria-busy={busy || undefined}
      // The browser would refuse the whole form over a field of a step that is not open: `passes` checks each step.
      noValidate
      onChange={onChange}
      onSubmit={(e) => {
        e.preventDefault();
        if (busy) return;
        if (!last && !editing) {
          if (passes(step)) go(step + 1);
          return;
        }
        if (steps.every((_, i) => passes(i)) && !disabled) onSubmit(e);
      }}
    >
      <ModalHeader icon={icon} {...(iconTone ? { iconTone } : {})}>
        {header}
        {steps.length > 1 && (
          <Stepper steps={steps.map((s) => s.name)} current={step} label={`${label} steps`} className="mt-3" />
        )}
      </ModalHeader>
      <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-5 pb-2">
        {/* Every step stays in the form while another one shows, so what was filled in is kept and sent. */}
        {steps.map((s, i) => (
          <div
            key={s.name}
            data-form-step={i}
            hidden={i !== step}
            className={cn("grid min-w-0 grid-cols-[minmax(0,1fr)] content-start gap-5 [&>fieldset]:min-w-0", className)}
          >
            {typeof s.body === "function" ? s.body(tried.has(s.name)) : s.body}
          </div>
        ))}
        {error && (
          <Alert ref={alert} variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
      </ModalBody>
      <ModalFooter>
        {step === 0 ? (
          <ModalClose asChild>
            <Button variant="outline" type="button" disabled={busy}>
              {cancel}
            </Button>
          </ModalClose>
        ) : (
          <Button variant="outline" type="button" disabled={busy} onClick={() => go(step - 1)}>
            Back
          </Button>
        )}
        {editing && !last && (
          <Button variant="outline" type="button" disabled={busy} onClick={() => passes(step) && go(step + 1)}>
            Next
          </Button>
        )}
        {last || editing ? (
          <Button type="submit" disabled={busy || disabled}>
            {busy && <Spinner aria-hidden />}
            {busy ? (busyLabel ?? submit) : submit}
          </Button>
        ) : (
          <Button type="submit">{steps[step]!.next ?? "Next"}</Button>
        )}
      </ModalFooter>
    </form>
  );
}
