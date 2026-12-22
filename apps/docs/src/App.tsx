// The docs site: header, sidebar, page, table of contents. Every page is prerendered to HTML by build.mjs and
// hydrated in the browser, so the site works with scripts off and search, theme, tabs and copy work with them on.
import { useEffect, useState, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, FileText, Menu, Pencil } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";
import { Sheet, SheetBody, SheetContent, SheetHeader, SheetTitle, SheetTrigger } from "@locksmith-hq/ui/sheet";
import { SidebarProvider } from "@locksmith-hq/ui/sidebar";
import { Wordmark } from "@locksmith-hq/ui/wordmark";

import { Availability } from "./components/availability";
import { TabSync } from "./components/code";
import { Appearance, HeaderTools, Version } from "./components/header-tools";
import { Home } from "./components/home";
import { DocsSidebar } from "./components/sidebar";
import { Toc, TocInline } from "./components/toc";
import { Markdown } from "./markdown";
import { pageAt } from "./pages";
import { SECTIONS, locate, readingOrder } from "./nav";
import { EDIT_BASE, HOME, REPO, href } from "./site";
import type { PageMeta } from "./types";

export const NOT_FOUND = "/404/";

function TopNav({ route, className }: { route: string; className?: string }) {
  const current = locate(route)?.section.id;
  return (
    <nav aria-label="Sections" className={className}>
      {SECTIONS.map((s) => {
        const first = s.groups[0]!.items[0]!.route;
        return (
          <a
            key={s.id}
            href={href(first)}
            className="doc-topnav-link"
            aria-current={s.id === current ? "true" : undefined}
          >
            {s.title}
          </a>
        );
      })}
    </nav>
  );
}

function Header({ route }: { route: string }) {
  const [open, setOpen] = useState(false);
  return (
    <header className="doc-header">
      <div className="doc-header-inner">
        <Sheet open={open} onOpenChange={setOpen}>
          <SheetTrigger asChild>
            <Button variant="ghost" size="icon-sm" className="xl:hidden" aria-label="Open navigation">
              <Menu />
            </Button>
          </SheetTrigger>
          <SheetContent side="left" className="w-[min(320px,88vw)]">
            <SheetHeader>
              <SheetTitle>
                <Wordmark size={15} mark="left" />
                <span className="sr-only">Docs navigation</span>
              </SheetTitle>
            </SheetHeader>
            <SheetBody>
              <TopNav route={route} className="doc-mobile-sections" />
              <DocsSidebar route={route} />
              <div className="doc-mobile-tools">
                <Appearance />
                <Version />
              </div>
            </SheetBody>
          </SheetContent>
        </Sheet>
        <a href={href("/")} className="doc-brand" aria-label="Locksmith docs home">
          <Wordmark size={16} mark="left" />
          <span className="doc-brand-docs">Docs</span>
        </a>
        <TopNav route={route} className="doc-topnav" />
        <HeaderTools />
      </div>
    </header>
  );
}

function PrevNext({ route }: { route: string }) {
  const order = readingOrder();
  const at = order.indexOf(route);
  if (at < 0) return null;
  const prev = at > 0 ? pageAt(order[at - 1]!) : undefined;
  const next = at < order.length - 1 ? pageAt(order[at + 1]!) : undefined;
  return (
    <nav aria-label="Previous and next page" className="doc-prevnext">
      {prev ? (
        <a href={href(prev.route)} rel="prev">
          <span className="doc-prevnext-dir">
            <ArrowLeft aria-hidden /> Previous
          </span>
          <span className="doc-prevnext-title">{prev.nav}</span>
        </a>
      ) : (
        <span />
      )}
      {next ? (
        <a href={href(next.route)} rel="next" className="text-right">
          <span className="doc-prevnext-dir justify-end">
            Next <ArrowRight aria-hidden />
          </span>
          <span className="doc-prevnext-title">{next.nav}</span>
        </a>
      ) : null}
    </nav>
  );
}

function Updated({ iso }: { iso: string }) {
  const date = new Date(iso);
  return (
    <span>
      Updated{" "}
      <time dateTime={iso}>
        {date.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" })}
      </time>
    </span>
  );
}

function Article({ page, source }: { page: PageMeta; source: string }) {
  const where = locate(page.route);
  const markdownHref = href(page.route === "/" ? "/index.md" : `${page.route.replace(/\/$/, "")}.md`);
  return (
    <>
      <article className="doc-article" data-route={page.route}>
        {where ? (
          <Breadcrumb className="mb-4">
            <BreadcrumbList>
              <BreadcrumbItem>
                <BreadcrumbLink href={href(where.section.groups[0]!.items[0]!.route)}>
                  {where.section.title}
                </BreadcrumbLink>
              </BreadcrumbItem>
              {where.group.title !== where.section.title ? (
                <>
                  <BreadcrumbSeparator />
                  <BreadcrumbItem>{where.group.title}</BreadcrumbItem>
                </>
              ) : null}
              <BreadcrumbSeparator />
              <BreadcrumbItem>
                <BreadcrumbPage>{page.nav}</BreadcrumbPage>
              </BreadcrumbItem>
            </BreadcrumbList>
          </Breadcrumb>
        ) : null}
        <h1 className="doc-title">{page.title}</h1>
        <p className="doc-lead">{page.description}</p>
        <Availability page={page} />
        <TocInline headings={page.headings} />
        <div className="doc-prose">
          <Markdown source={source} file={page.file} />
        </div>
        <footer className="doc-page-footer">
          <a href={`${EDIT_BASE}${page.file}`} rel="noopener noreferrer">
            <Pencil aria-hidden /> Edit this page
          </a>
          <a href={markdownHref}>
            <FileText aria-hidden /> View as Markdown
          </a>
          {page.updated ? <Updated iso={page.updated} /> : null}
        </footer>
        <PrevNext route={page.route} />
      </article>
      <Toc headings={page.headings} />
    </>
  );
}

function NotFound() {
  return (
    <article className="doc-article doc-notfound">
      <h1 className="doc-title">Page not found</h1>
      <p className="doc-lead">
        It may have moved when the docs were reorganised. Search the docs from the top of the page, or start from a
        section.
      </p>
      <ul className="doc-notfound-links">
        <li>
          <Button size="sm" asChild>
            <a href={href("/")}>Docs home</a>
          </Button>
        </li>
        {SECTIONS.map((s) => (
          <li key={s.id}>
            <Button variant="outline" size="sm" asChild>
              <a href={href(s.groups[0]!.items[0]!.route)}>{s.title}</a>
            </Button>
          </li>
        ))}
      </ul>
    </article>
  );
}

function SiteFooter() {
  return (
    <footer className="doc-site-footer">
      <Wordmark size={13} variant="plain" />
      <nav aria-label="Footer">
        <a href={HOME}>withlocksmith.com</a>
        <a href={REPO} rel="noopener noreferrer">
          GitHub
        </a>
        <a href={href("/security/report-a-vulnerability/")}>Report a vulnerability</a>
        <a href={href("/reference/licensing/")}>Licensing</a>
        <a href={href("/llms.txt")}>llms.txt</a>
      </nav>
    </footer>
  );
}

/** Jumps to the address's #anchor once the page is drawn (a prerendered page does this by itself). */
function useHashScroll() {
  useEffect(() => {
    if (location.hash) {
      // A malformed escape in a shared link must not take the page down.
      let id = location.hash.slice(1);
      try {
        id = decodeURIComponent(id);
      } catch {}
      document.getElementById(id)?.scrollIntoView();
    }
  }, []);
}

export function App({ route, source }: { route: string; source: string | null }) {
  useHashScroll();
  const page = pageAt(route);
  let body: ReactNode;
  if (!page || source === null) body = <NotFound />;
  else if (page.layout === "home") body = <Home page={page} />;
  else body = <Article page={page} source={source} />;
  const withSidebar = Boolean(page && page.layout !== "home");
  return (
    <SidebarProvider className="doc-root flex-col">
      <TabSync>
        <a href="#main" className="doc-skip">
          Skip to content
        </a>
        <Header route={route} />
        <div className={withSidebar ? "doc-shell" : "doc-shell doc-shell-wide"}>
          {withSidebar ? (
            <aside className="doc-sidebar" aria-label="Pages in this section">
              <DocsSidebar route={route} />
            </aside>
          ) : null}
          <main id="main" className="doc-main">
            {body}
          </main>
        </div>
        <SiteFooter />
      </TabSync>
    </SidebarProvider>
  );
}
