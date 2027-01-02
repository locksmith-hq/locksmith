// The bell in the top bar, and the notice of a hold.
import type { WorkspaceHold } from "@locksmith/control-plane-client";
import { shownHolds } from "./holds";
import { paid } from "./paid";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Icon, ago } from "./kit";
import { useNotices } from "./pages/platform-store";
import { useState } from "react";
import { write } from "./live";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { Button } from "@locksmith-hq/ui/button";
import { Bell } from "lucide-react";
import { Badge } from "@locksmith-hq/ui/badge";
import { PRODUCT_ICON } from "./pages/platformNotify";

// How a notification's level reads in the bell menu: the tint of its icon and, when it needs someone, a word.
const LEVEL = {
  urgent: {
    tile: "bg-(--destructive-weak) text-(--destructive-text)",
    word: "Urgent",
    tone: "text-(--destructive-text)",
  },
  action: {
    tile: "bg-(--warning-weak) text-(--warning-text)",
    word: "Needs action",
    tone: "text-(--warning-text)",
  },
  info: { tile: "bg-muted text-muted-foreground", word: "", tone: "" },
} as const;

/** The bell in the top bar: the newest notifications at a glance. The full text is one click away, in the center. */
export function HoldNotice({ holds }: { holds: WorkspaceHold[] }) {
  const shown = shownHolds(holds, paid.holdOwners);
  if (!shown.length) return null;
  return (
    <Alert className="mb-6 *:[svg]:text-(--warning-text)" role="status">
      <Icon name="alert" />
      <AlertDescription>
        {shown.map((h) => (
          <p key={h.key} className="m-0">
            {h.reason}
          </p>
        ))}
      </AlertDescription>
    </Alert>
  );
}

export function NoticeMenu() {
  const [notices, setNotices] = useNotices();
  const [open, setOpen] = useState(false);
  const unread = notices.filter((n) => !n.read).length;
  const latest = [...notices].sort((a, b) => b.at - a.at).slice(0, 5);
  // Connected, the API records the read first; on sample data only the page changes.
  const read = (id?: string) =>
    write(
      (r) => r.readNotices(id),
      () => setNotices((ns) => ns.map((n) => (!id || n.id === id ? { ...n, read: true } : n))),
      () => undefined,
    );
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          className="relative"
          aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
          title="Notifications"
        >
          <Bell />
          {unread > 0 && <span className="bell-n">{unread}</span>}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-88 gap-0 p-0">
        <div className="flex items-center gap-2 px-4 pt-3 pb-2">
          <b className="text-(length:--font-size-lg)">Notifications</b>
          {unread > 0 && <Badge>{unread} new</Badge>}
          <Button variant="link" size="sm" className="ml-auto" disabled={!unread} onClick={() => read()}>
            Mark all read
          </Button>
        </div>
        {latest.length ? (
          <ul className="flex flex-col gap-0.5 px-2 pb-2">
            {latest.map((n) => {
              const level = LEVEL[n.level];
              return (
                <li key={n.id}>
                  <a
                    href={`#/notifications/${n.id}`}
                    className="flex items-center gap-3 rounded-md px-2 py-2 hover:bg-(--state-hover)"
                    onClick={() => {
                      read(n.id);
                      setOpen(false);
                    }}
                  >
                    <span className={`grid size-8 shrink-0 place-items-center rounded-md ${level.tile}`}>
                      <Icon name={PRODUCT_ICON[n.product] ?? "alert"} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className={`block truncate ${n.read ? "text-muted-foreground" : "font-semibold"}`}>
                        {n.title}
                      </span>
                      <span className="block truncate text-(length:--font-size-xs) text-muted-foreground">
                        {level.word && <span className={`font-semibold ${level.tone}`}>{level.word} · </span>}
                        {n.product} · {ago(n.at)}
                      </span>
                    </span>
                    {!n.read && (
                      <span className="size-2 shrink-0 rounded-full bg-brand">
                        <span className="sr-only">Unread</span>
                      </span>
                    )}
                  </a>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="px-4 py-8 text-center text-muted-foreground">You are all caught up.</p>
        )}
        <div className="border-t p-2">
          <Button asChild variant="outline" size="sm" className="w-full">
            <a href="#/notifications" onClick={() => setOpen(false)}>
              View all notifications
            </a>
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
