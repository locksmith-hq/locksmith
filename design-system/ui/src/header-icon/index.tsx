import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";

/** What the header's icon says: which thing it is, how something went, or a warning. */
export type HeaderIconTone = "default" | "success" | "danger" | "plain";

export interface HeaderIconProps extends Omit<ComponentProps<"span">, "children"> {
  /** The icon: a lucide icon, `McpIcon`, or a logo such as `AgentLogo`. */
  children: ReactNode;
  /**
   * `default` for the thing it is about, `success` and `danger` for a result or a warning. `plain` draws no tile, for
   * a logo that brings its own.
   * @default "default"
   */
  tone?: HeaderIconTone;
}

// The icon beside the title of a dialog, a side panel or a confirmation: the same 32px tile a list row has, so the
// window reads as that row, opened. Use the headers' `icon` prop, not this. It is centred on the title's first line
// and takes no height of its own, so a header is as tall with it as without. Decorative: the title says it in words.
export function HeaderIcon({ tone = "default", className, children, ...props }: HeaderIconProps) {
  return (
    <span
      aria-hidden
      data-slot="header-icon"
      data-tone={tone}
      className={cn(
        "-my-[5px] grid size-8 shrink-0 place-items-center [&>svg:not([class*='size-'])]:size-4",
        className,
      )}
      {...props}
    >
      {children}
    </span>
  );
}

/** What the headers of `Dialog`, `Sheet` and `AlertDialog` take for their icon. */
export interface HeaderIconSlotProps {
  /** The icon of the one thing the window is about, as its row shows it. Leave it out on a plain create form. */
  icon?: ReactNode;
  /**
   * The colour of the icon's tile: `success` and `danger` for a result or a warning, `plain` for a logo.
   * @default "default"
   */
  iconTone?: HeaderIconTone;
}

/** A header's content, with its icon to the left when it has one. */
export function withHeaderIcon(children: ReactNode, { icon, iconTone }: HeaderIconSlotProps) {
  if (!icon) return children;
  return (
    <>
      <HeaderIcon tone={iconTone}>{icon}</HeaderIcon>
      <div className="flex min-w-0 flex-1 flex-col gap-[inherit]">{children}</div>
    </>
  );
}
