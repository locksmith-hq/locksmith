import { useEffect, useState } from "react";
import { ArrowRight, ChevronDown, Menu } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@locksmith-hq/ui/dropdown-menu";
import { Sheet, SheetClose, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@locksmith-hq/ui/sheet";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { AppearanceToggle } from "../appearance";
import { ACTION, DOCS, PRODUCTS } from "../content";

// Sections of the home page, then the pages of their own. Every link starts at the root so it works from any page.
const LINKS = [
  ["Why", "/#why"],
  ["How agents act", "/#ways"],
  ["Platform", "/#platform"],
  ["Security", "/#security"],
  ["Open source", "/#open"],
  ["Products", "/products/"],
  ["Pricing", "/pricing/"],
  ["Docs", DOCS],
] as const;

/** The email field of the hero's form: the page's one action leads to it. */
export const FIELD = "waitlist-email";

export function Nav() {
  // The section under the middle of the screen, so its link can be marked.
  const [here, setHere] = useState("");
  useEffect(() => {
    const seen = new IntersectionObserver(
      (entries) => {
        for (const e of entries) if (e.isIntersecting) setHere(e.target.id);
      },
      { rootMargin: "-50% 0px -50% 0px" },
    );
    for (const el of document.querySelectorAll("main > section, footer")) seen.observe(el);
    return () => seen.disconnect();
  }, []);
  return (
    <header className="nav">
      <div className="wrap nav-row">
        <a href="/" aria-label="Locksmith, home" className="nav-logo">
          <Wordmark mark="left" size={16} />
        </a>
        <nav aria-label="Sections" className="nav-links">
          {LINKS.map(([label, href]) =>
            href === "/products/" ? (
              // Products opens a menu: every product with a page of its own, then the page that lists them all.
              <DropdownMenu key={href}>
                <DropdownMenuTrigger asChild>
                  <Button
                    variant="ghost"
                    size="sm"
                    aria-current={window.location.pathname.startsWith(href) ? "page" : undefined}
                  >
                    {label}
                    <ChevronDown />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent
                  align="center"
                  sideOffset={12}
                  className="grid w-[min(620px,92vw)] grid-cols-2 gap-0.5 p-2"
                >
                  {PRODUCTS.items.map((p) => (
                    <DropdownMenuItem
                      key={p.id}
                      asChild
                      className="nav-product grid h-auto cursor-pointer items-start gap-0.5 p-3"
                    >
                      <a
                        href={`/products/${p.id}/`}
                        aria-current={window.location.pathname === `/products/${p.id}/` ? "page" : undefined}
                      >
                        <strong>{p.name}</strong>
                        <span>{p.text}</span>
                      </a>
                    </DropdownMenuItem>
                  ))}
                  <DropdownMenuSeparator className="col-span-2" />
                  <DropdownMenuItem asChild className="col-span-2">
                    <a href={href}>
                      {PRODUCTS.all}
                      <ArrowRight />
                    </a>
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            ) : (
              <Button key={href} variant="ghost" size="sm" asChild>
                <a
                  href={href}
                  aria-current={
                    href === `/#${here}` && window.location.pathname === "/"
                      ? "location"
                      : href === window.location.pathname
                        ? "page"
                        : undefined
                  }
                >
                  {label}
                </a>
              </Button>
            ),
          )}
        </nav>
        <div className="nav-end">
          {/* Below the desktop width the links are in a menu. It is first here so a screen reader meets it
              before the theme, and last on the bar (site.css). */}
          <Sheet>
            <SheetTrigger asChild>
              <Button variant="outline" size="icon" className="nav-menu min-[1280px]:hidden" aria-label="Menu">
                <Menu />
              </Button>
            </SheetTrigger>
            <SheetContent side="right" className="nav-sheet">
              <SheetHeader>
                <SheetTitle>Menu</SheetTitle>
              </SheetHeader>
              <SheetClose asChild>
                <Button asChild className="btn nav-sheet-action">
                  <a href="#join">
                    {ACTION}
                    <ArrowRight />
                  </a>
                </Button>
              </SheetClose>
              <nav aria-label="Sections">
                {LINKS.map(([label, href]) => (
                  <SheetClose key={href} asChild>
                    <a href={href}>{label}</a>
                  </SheetClose>
                ))}
              </nav>
              <p className="nav-sheet-label" aria-hidden="true">
                Products
              </p>
              <nav aria-label="Products" className="nav-sheet-products">
                {PRODUCTS.items.map((p) => (
                  <a key={p.id} href={`/products/${p.id}/`}>
                    {p.name}
                  </a>
                ))}
              </nav>
              <AppearanceToggle className="nav-sheet-theme" />
            </SheetContent>
          </Sheet>
          <div className="nav-appearance">
            <AppearanceToggle />
          </div>
          <Button asChild className="btn max-[559px]:hidden">
            <a
              href="#join"
              onClick={(e) => {
                // On the home page the form is in the first screen: go there and put the caret in its field.
                // Elsewhere the link goes to the form in the footer.
                if (!document.getElementById(FIELD)) return;
                e.preventDefault();
                window.scrollTo({ top: 0 });
                document.getElementById(FIELD)?.focus({ preventScroll: true });
              }}
            >
              {ACTION}
              <ArrowRight />
            </a>
          </Button>
        </div>
      </div>
    </header>
  );
}
