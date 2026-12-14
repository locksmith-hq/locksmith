import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";

export type StepListProps = ComponentProps<"ol">;

// Numbered instructions, each with a heading and what to do: "1 Add it, 2 Sign in, 3 Try it". A line joins the
// numbers. For progress through a flow (done, current, to do) use Stepper instead.
export function StepList({ className, ...props }: StepListProps) {
  return <ol data-slot="step-list" className={cn("ls-step-list", className)} {...props} />;
}

export interface StepListItemProps extends Omit<ComponentProps<"li">, "title"> {
  /** What the step does, as a short heading: "Sign in and choose Allow". */
  title: ReactNode;
  /** The title's heading level, so it fits the page's outline. Default 3. */
  level?: 2 | 3 | 4;
}

// One step: its number comes from its place in the list.
export function StepListItem({ title, level = 3, className, children, ...props }: StepListItemProps) {
  const H = `h${level}` as const;
  return (
    <li data-slot="step-list-item" className={className} {...props}>
      <H>{title}</H>
      {children}
    </li>
  );
}
