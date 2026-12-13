import { Badge } from "@locksmith-hq/ui/badge";
import { isoUtc, timeTitle } from "./time";
import { Button } from "@locksmith-hq/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";
import { ArrowUpRight, Megaphone } from "lucide-react";
import { useState } from "react";
import { ago } from "./kit";
import { refreshAnnouncements, write } from "./live";
import { useAnnouncements, useAnnouncementsSeen, type Announcement } from "./pages/platform-store";

/** Which announcements came after the user last opened the list. */
export function newSince(items: Announcement[], seen: number | null): Set<string> {
  return new Set(items.filter((a) => seen === null || a.at > seen).map((a) => a.id));
}

/**
 * The megaphone in the top bar, next to the bell: announcements from whoever runs this Locksmith (new features,
 * planned maintenance). A dot says something is new; opening the list marks everything seen, while the items that
 * were new keep their "New" tag until it closes.
 */
export function AnnouncementMenu() {
  const [items] = useAnnouncements();
  const [seen, setSeen] = useAnnouncementsSeen();
  const [open, setOpen] = useState(false);
  // What was new when the list opened: it stays tagged while the list is open, though it is now seen.
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const unread = newSince(items, seen).size;

  const onOpenChange = (next: boolean) => {
    setOpen(next);
    if (!next) return;
    setFresh(newSince(items, seen));
    void refreshAnnouncements();
    if (unread === 0) return;
    // Connected, the API records it first; on sample data only the page changes. A failure leaves the dot.
    write(
      (r) => r.seeAnnouncements(),
      (at) => setSeen(at ?? Math.floor(Date.now() / 1000)),
      () => undefined,
    );
  };

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          className="relative"
          aria-label={unread ? `Announcements, ${unread} new` : "Announcements"}
          title="Announcements"
        >
          <Megaphone />
          {unread > 0 && (
            <span
              className="absolute top-1 right-1 size-2 rounded-full bg-brand ring-2 ring-background"
              aria-hidden="true"
            />
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-96 max-w-[calc(100vw-2rem)] gap-0 p-0">
        <div className="flex items-center gap-2 border-b px-4 pt-3 pb-2">
          <b className="text-(length:--font-size-lg)">Announcements</b>
          {fresh.size > 0 && <Badge>{fresh.size} new</Badge>}
        </div>
        {items.length ? (
          <ul className="flex max-h-[min(70vh,560px)] flex-col overflow-y-auto">
            {items.map((a) => (
              <li key={a.id} className="grid gap-1.5 border-b px-4 py-3 last:border-b-0">
                <div className="flex items-center gap-2 text-(length:--font-size-xs) text-muted-foreground">
                  {fresh.has(a.id) && <Badge variant="secondary">New</Badge>}
                  <time dateTime={isoUtc(a.at)} title={timeTitle(a.at)}>
                    {ago(a.at)}
                  </time>
                </div>
                <b className="font-semibold">{a.title}</b>
                {a.body && <p className="m-0 whitespace-pre-line text-muted-foreground">{a.body}</p>}
                {a.link && (
                  <Button asChild variant="link" size="sm" className="h-auto justify-self-start p-0">
                    <a href={a.link.url} target="_blank" rel="noopener noreferrer">
                      {a.link.label ?? "Learn more"}
                      <ArrowUpRight />
                    </a>
                  </Button>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="px-4 py-8 text-center text-muted-foreground">No announcements yet.</p>
        )}
      </PopoverContent>
    </Popover>
  );
}
