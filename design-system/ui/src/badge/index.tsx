import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "cn";
import { Slot } from "radix-ui";
import { Spinner } from "../spinner";

const badgeVariants = cva(
  "group/badge inline-flex w-fit shrink-0 items-center justify-center overflow-hidden text-xs whitespace-nowrap transition-all focus-visible:ring-[3px] focus-visible:ring-ring/50 aria-invalid:ring-destructive/20 dark:aria-invalid:ring-destructive/40 [&>svg]:pointer-events-none [&>svg]:size-3!",
  {
    variants: {
      variant: {
        default: "",
        secondary: "",
        destructive: "focus-visible:ring-destructive/20 dark:focus-visible:ring-destructive/40",
        outline: "",
        ghost: "",
        link: "underline-offset-4 hover:underline",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  },
);

// `busy` is not in shadcn's Badge: something goes on, so the ring of the dial turns where the tag has its hole. The label
// says what goes on ("Running"), so the ring is not read out. Not with `asChild`, which takes one child only.
function Badge({
  className,
  variant = "default",
  asChild = false,
  busy = false,
  children,
  ...props
}: React.ComponentProps<"span"> & VariantProps<typeof badgeVariants> & { asChild?: boolean; busy?: boolean }) {
  const Comp = asChild ? Slot.Root : "span";
  const turning = busy && !asChild;

  return (
    <Comp
      data-slot="badge"
      data-variant={variant}
      data-busy={turning || undefined}
      className={cn(badgeVariants({ variant }), className)}
      {...props}
    >
      {turning ? (
        <>
          <Spinner variant="ring" size="sm" role="presentation" aria-label={undefined} aria-hidden="true" />
          {children}
        </>
      ) : (
        children
      )}
    </Comp>
  );
}

export { Badge, badgeVariants };
