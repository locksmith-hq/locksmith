import type { ComponentProps, ReactNode } from "react";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "../empty";
import { Mark } from "../mark";
import { CircleAlert, Inbox, Lock, SearchX } from "lucide-react";

// A compact empty state's picture when it is given no icon: the small dial would read as the loader.
const KIND_ICON = { "first-use": Inbox, "no-results": SearchX, "no-access": Lock, error: CircleAlert } as const;

export interface EmptyStateProps extends Omit<ComponentProps<"div">, "title"> {
  /**
   * Why the slot is empty. `first-use`: nothing was created yet. `no-results`: a filter or search matched
   * nothing. `no-access`: the person lacks the grant. `error`: the load failed.
   * @default "first-use"
   */
  kind?: "first-use" | "no-results" | "no-access" | "error";
  /** What is missing, in a few words: "No agents yet". */
  title: ReactNode;
  /** One sentence on what to do next. */
  children?: ReactNode;
  /** The next step, usually one Button. */
  action?: ReactNode;
  /**
   * A lucide icon for what the slot holds (a key, a certificate), drawn in a muted tile in place of the vault dial.
   * A compact empty state always shows an icon (one for its kind when none is given): at that size the dial reads as
   * the loader, so the page would look still loading.
   */
  icon?: ReactNode;
  /**
   * `compact` drops the border and shrinks the picture, for inside a table or a card.
   * @default "default"
   */
  size?: "default" | "compact";
}

// The four reasons a slot is empty, on shadcn's Empty. The mark is the picture: open for a slot that can be
// filled, locked for one that cannot. A compact one shows an icon instead, where the small dial would read as the loader. A failed load is announced to screen readers.
export function EmptyState({
  kind = "first-use",
  title,
  children,
  action,
  icon,
  size = "default",
  ...props
}: EmptyStateProps) {
  const locked = kind === "no-access" || kind === "error";
  const Fallback = KIND_ICON[kind];
  const picture = icon ?? (size === "compact" ? <Fallback /> : null);
  return (
    <Empty data-kind={kind} data-size={size} role={kind === "error" ? "alert" : undefined} {...props}>
      <EmptyHeader>
        {picture ? (
          <EmptyMedia variant="icon">{picture}</EmptyMedia>
        ) : (
          <EmptyMedia>
            <Mark open={!locked} size={48} />
          </EmptyMedia>
        )}
        <EmptyTitle>{title}</EmptyTitle>
        {children ? <EmptyDescription>{children}</EmptyDescription> : null}
      </EmptyHeader>
      {action ? <EmptyContent>{action}</EmptyContent> : null}
    </Empty>
  );
}
