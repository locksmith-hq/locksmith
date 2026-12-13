// The console's page search: ⌘K (Ctrl+K elsewhere) or the search button in the top bar opens it, and typing "sso",
// "scim", "licence" or "kms" lists the page or setting. Built on the kit's command menu.
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@locksmith-hq/ui/command";
import { Button } from "@locksmith-hq/ui/button";
import { Kbd } from "@locksmith-hq/ui/kbd";
import { Search } from "lucide-react";
import { useEffect, useState } from "react";
import { matchScore, valueOf, type Entry } from "./page-search";

/** The shortcut as this device writes it. */
export const searchShortcut = () =>
  typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl+K";

export function PageSearch({ entries }: { entries: Entry[] }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey) {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const go = (href: string) => {
    setOpen(false);
    location.hash = href;
  };
  const groups = (["Pages", "Settings"] as const).map((g) => [g, entries.filter((e) => e.group === g)] as const);
  const key = searchShortcut();
  return (
    <>
      <Button
        variant="outline"
        size="sm"
        type="button"
        className="page-search"
        aria-label="Search pages and settings"
        aria-keyshortcuts={key === "⌘K" ? "Meta+K" : "Control+K"}
        title={`Search (${key})`}
        onClick={() => setOpen(true)}
      >
        <Search aria-hidden="true" />
        <span className="page-search-label">Search</span>
        <Kbd className="page-search-key">{key}</Kbd>
      </Button>
      <CommandDialog
        open={open}
        onOpenChange={setOpen}
        title="Search pages and settings"
        description="Type a page or a setting, such as SSO or licence."
      >
        <Command filter={matchScore}>
          <CommandInput placeholder="Search pages and settings" />
          <CommandList>
            <CommandEmpty>Nothing matches.</CommandEmpty>
            {groups.map(
              ([g, list]) =>
                list.length > 0 && (
                  <CommandGroup key={g} heading={g}>
                    {list.map((e) => (
                      <CommandItem
                        key={`${e.href} ${e.title}`}
                        value={valueOf(e)}
                        keywords={e.keywords}
                        onSelect={() => go(e.href)}
                      >
                        <span className="min-w-0 flex-1 truncate">{e.title}</span>
                        {e.where && <span className="truncate text-xs text-muted-foreground">{e.where}</span>}
                      </CommandItem>
                    ))}
                  </CommandGroup>
                ),
            )}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
