import { useEffect, useMemo, useState } from "react";
import { FileText, Hash, SearchIcon } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@locksmith-hq/ui/command";
import { Kbd, KbdGroup } from "@locksmith-hq/ui/kbd";

import { searchIndexUrl, rank, type Entry } from "../search-index";
import { href } from "../site";

let loading: Promise<Entry[]> | null = null;
const load = () =>
  (loading ??= fetch(searchIndexUrl())
    .then((r) => (r.ok ? (r.json() as Promise<Entry[]>) : []))
    .catch(() => {
      loading = null;
      return [];
    }));

/** Search every page, in the browser: ⌘K or Ctrl K (or /) opens it. The index is a file the build writes. */
export function Search() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [mac, setMac] = useState(true);

  useEffect(() => {
    setMac(/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent));
    const onKey = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && e.target.closest("input, textarea, [contenteditable]");
      if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open && !entries) void load().then(setEntries);
  }, [open, entries]);

  const results = useMemo(() => (entries ? rank(entries, query) : []), [entries, query]);

  const go = (e: Entry) => {
    setOpen(false);
    location.href = href(e.r) + (e.a ? `#${e.a}` : "");
  };

  return (
    <>
      <Button
        variant="outline"
        size="sm"
        className="doc-search-button"
        onClick={() => setOpen(true)}
        aria-label="Search the docs"
      >
        <SearchIcon aria-hidden />
        <span className="doc-search-label">Search</span>
        <KbdGroup className="doc-search-kbd">
          <Kbd>{mac ? "⌘" : "Ctrl"}</Kbd>
          <Kbd>K</Kbd>
        </KbdGroup>
      </Button>
      <CommandDialog
        open={open}
        onOpenChange={setOpen}
        title="Search the docs"
        description="Search every page of the docs"
        className="sm:max-w-xl"
      >
        <Command shouldFilter={false}>
          <CommandInput placeholder="Search the docs" value={query} onValueChange={setQuery} />
          <CommandList className="max-h-[min(60vh,420px)]">
            {query.trim() && entries ? <CommandEmpty>No pages match “{query.trim()}”.</CommandEmpty> : null}
            {!entries && open ? <div className="py-6 text-center text-sm text-muted-foreground">Loading</div> : null}
            {results.length ? (
              <CommandGroup>
                {results.map((e) => (
                  <CommandItem
                    key={`${e.r}#${e.a}`}
                    value={`${e.r}#${e.a}`}
                    onSelect={() => go(e)}
                    className="doc-search-item"
                  >
                    {e.a ? <Hash aria-hidden /> : <FileText aria-hidden />}
                    <div className="min-w-0">
                      <div className="truncate font-medium">
                        {e.a ? (
                          <>
                            <span className="text-muted-foreground">{e.t} · </span>
                            {e.h}
                          </>
                        ) : (
                          e.t
                        )}
                      </div>
                      <div className="doc-search-snippet">{e.snippet}</div>
                    </div>
                    <span className="doc-search-section">{e.s}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            ) : null}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
