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
// A failed load is an error, not an empty index: the dialog says so and offers a retry.
const load = () =>
  (loading ??= fetch(searchIndexUrl())
    .then((r) => {
      if (!r.ok) throw new Error(`search index: ${r.status}`);
      return r.json() as Promise<Entry[]>;
    })
    .catch((e: unknown) => {
      loading = null;
      throw e;
    }));

/** Search every page, in the browser: ⌘K or Ctrl K (or /) opens it. The index is a file the build writes. */
export function Search() {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [failed, setFailed] = useState(false);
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
    if (open && !entries && !failed) load().then(setEntries, () => setFailed(true));
  }, [open, entries, failed]);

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
        onOpenChange={(o) => {
          setOpen(o);
          // The next open tries the index again instead of showing an old failure.
          if (!o) setFailed(false);
        }}
        title="Search the docs"
        description="Type to search page titles, headings and text."
        className="sm:max-w-xl max-sm:top-3 max-sm:translate-y-0"
      >
        <Command shouldFilter={false}>
          <CommandInput placeholder="Search the docs" value={query} onValueChange={setQuery} />
          <CommandList className="max-h-[min(60vh,420px)] max-sm:max-h-[45svh]">
            {query.trim() && entries ? (
              <CommandEmpty>No pages match “{query.trim()}”. Try fewer or different words.</CommandEmpty>
            ) : null}
            {!entries && !failed && open ? (
              <div className="py-6 text-center text-sm text-muted-foreground" role="status">
                Loading search…
              </div>
            ) : null}
            {failed ? (
              <div className="doc-search-state" role="alert">
                <p>Search could not load. Check your connection, then try again.</p>
                <Button variant="outline" size="sm" onClick={() => setFailed(false)}>
                  Try again
                </Button>
              </div>
            ) : null}
            {entries && !query.trim() ? (
              <div className="doc-search-state">Type a word from any page: a command, a setting or a topic.</div>
            ) : null}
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
          <div className="doc-search-hints" aria-hidden>
            <span>
              <KbdGroup>
                <Kbd>↑</Kbd>
                <Kbd>↓</Kbd>
              </KbdGroup>
              Move
            </span>
            <span>
              <Kbd>↵</Kbd>
              Open
            </span>
            <span>
              <Kbd>Esc</Kbd>
              Close
            </span>
          </div>
        </Command>
      </CommandDialog>
    </>
  );
}
