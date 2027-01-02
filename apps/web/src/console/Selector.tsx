// The menus of the top bar and the sidebar.
import { useState } from "react";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Button } from "@locksmith-hq/ui/button";
import * as seed from "./data";

export const Chevrons = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] sel"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M5 6.5l3-3 3 3M5 9.5l3 3 3-3" />
  </svg>
);
export const Check = () => (
  <svg
    className="size-4 flex-none fill-none stroke-current stroke-[1.6] [stroke-linecap:round] [stroke-linejoin:round] tick"
    viewBox="0 0 16 16"
    aria-hidden="true"
  >
    <path d="M3.5 8.5l3 3 6-7" />
  </svg>
);

/** A workspace-style selector: a kit Popover on a quiet button. The menu body is given a way to shut it. */
export function Selector({
  className,
  title,
  summary,
  current,
  children,
}: {
  className?: string;
  title: string;
  /** The open page belongs to this menu (User settings to the user menu): it is marked like a sidebar link. */
  current?: boolean;
  summary: React.ReactNode;
  children: (shut: () => void) => React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className={className ? `ws ${className}` : "ws"}>
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button variant="ghost" className="org" title={title} aria-current={current ? "page" : undefined}>
            {summary}
          </Button>
        </PopoverTrigger>
        <PopoverContent
          align="start"
          className="ws-menu"
          // Focus starts on the item that is picked (its check mark), not on the first row of the menu.
          onOpenAutoFocus={(e) => {
            const picked = (e.currentTarget as HTMLElement).querySelector<HTMLElement>("[aria-current]");
            if (!picked) return;
            e.preventDefault();
            picked.focus();
          }}
        >
          {children(() => setOpen(false))}
        </PopoverContent>
      </Popover>
    </div>
  );
}

/** The signed-in user: the first member, read when drawn, because signing in replaces the sample rows. */
/** The signed-in person's row; connected, before the members list holds them, a row from their sign-in. */
export const viewerRow = (): seed.Member =>
  seed.viewer() ?? {
    name: seed.account.displayName || seed.account.email || "You",
    email: seed.account.email ?? "",
    role: "",
    team: "",
  };
