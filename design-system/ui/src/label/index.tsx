import * as React from "react";
import { cn } from "cn";
import { Label as LabelPrimitive } from "radix-ui";

/**
 * The star after the name of a field that must be filled in. `Label` and `FieldLabel` draw it with `required`; use it
 * yourself only where the name is not alone in its label, such as a label wrapped around its control. The star is
 * drawn by CSS and hidden from screen readers, so set `required` or `aria-required` on the control too.
 */
function RequiredMark({ className, ...props }: Omit<React.ComponentProps<"span">, "children">) {
  return (
    <span
      data-slot="required-mark"
      aria-hidden="true"
      className={cn("ml-0.5 text-(--destructive-text) after:content-['*']", className)}
      {...props}
    />
  );
}

function Label({
  className,
  required,
  children,
  ...props
}: React.ComponentProps<typeof LabelPrimitive.Root> & {
  /** The field must be filled in: a star follows its name. A field without a star may be left empty. */
  required?: boolean;
}) {
  return (
    <LabelPrimitive.Root
      data-slot="label"
      className={cn(
        "flex items-center gap-2 select-none group-data-[disabled=true]:pointer-events-none peer-disabled:cursor-not-allowed",
        className,
      )}
      {...props}
    >
      {children}
      {required ? <RequiredMark className="-ml-1.5" /> : null}
    </LabelPrimitive.Root>
  );
}

export { Label, RequiredMark };
