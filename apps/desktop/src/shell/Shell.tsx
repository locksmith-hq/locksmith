import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { CloudOff } from "lucide-react";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
} from "@locksmith-hq/ui/sidebar";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { on, type Session } from "../lib/bridge";
import { fromRecorder, type Topic } from "../lib/read";
import { isPage, PAGES, type PageEntry, type PageId } from "./pages";
import { Computer } from "./Computer";
import { PageError } from "./PageError";
import { UserMenu } from "./UserMenu";
import { WorkspaceSwitcher } from "./workspaces";

function NavItem({ page, open, go }: { page: PageEntry; open: boolean; go: (id: PageId) => void }) {
  const count = page.useCount();
  const Icon = page.icon;
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        type="button"
        isActive={open}
        aria-current={open ? "page" : undefined}
        onClick={() => go(page.id)}
      >
        <Icon />
        {page.name}
        {count ? <span className="ml-auto text-xs text-muted-foreground tabular-nums">{count}</span> : null}
      </SidebarMenuButton>
    </SidebarMenuItem>
  );
}

/** The signed-in window: laid out like the console: the sidebar with the user at its foot, the workspace at the top right. */
export function Shell({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const [route, setRoute] = useState<PageId>("home");
  const cut = route.indexOf("/");
  const [id, item] = cut < 0 ? [route] : [route.slice(0, cut), route.slice(cut + 1)];
  // Back from one thing, a list is where the user left it.
  const main = useRef<HTMLElement>(null);
  const tops = useRef(new Map<PageId, number>());
  const now = useRef(route);
  const go = useCallback((next: PageId) => {
    if (main.current) tops.current.set(now.current, main.current.scrollTop);
    now.current = next;
    setRoute(next);
  }, []);
  useLayoutEffect(() => {
    if (main.current) main.current.scrollTop = item === undefined ? (tops.current.get(route) ?? 0) : 0;
  }, [route, item]);
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    const stops = [
      on("offline", () => setOffline(true)),
      on<Topic[]>("live", (topics) => fromRecorder(topics) || setOffline(false)),
      // The menu bar opens a page.
      on<string>("open-page", (page) => isPage(page) && go(page)),
    ];
    return () => stops.forEach((stop) => stop());
  }, [go]);

  // `PAGES` always has Home and Settings, so the fallback is never undefined.
  const page = (PAGES.find((p) => p.id === id) ?? PAGES[0])!;
  return (
    <div className="flex h-svh flex-col">
      {PAGES.map(
        (p) => p.Banner && <p.Banner key={`${p.id} ${session.workspace}`} page={page.id} item={item} go={go} />,
      )}
      <SidebarProvider className="min-h-0 flex-1">
        <Sidebar collapsible="none" className="h-full border-r">
          <SidebarHeader>
            <Wordmark mark="left" size={18} className="px-2 py-2" />
          </SidebarHeader>
          {/* The keys: another workspace starts its pages and counts over, so nothing of the last one stays on screen. */}
          <SidebarContent key={session.workspace}>
            <nav aria-label="Main">
              <SidebarGroup>
                <SidebarGroupContent>
                  <SidebarMenu>
                    {/* Settings is reached from the user menu. */}
                    {PAGES.filter((p) => p.id !== "settings").map((p) => (
                      <NavItem key={p.id} page={p} open={p.id === id} go={go} />
                    ))}
                  </SidebarMenu>
                </SidebarGroupContent>
              </SidebarGroup>
            </nav>
          </SidebarContent>
          <SidebarFooter>
            <UserMenu workspace={session.workspace} current={id === "settings"} openSettings={() => go("settings")} />
          </SidebarFooter>
        </Sidebar>
        <div className="flex min-w-0 flex-1 flex-col">
          <header
            aria-label="This computer and workspace"
            className="flex h-[52px] shrink-0 items-center justify-between gap-4 border-b border-border pr-6 pl-5"
          >
            <Computer open={() => go("agents")} />
            <WorkspaceSwitcher session={session} onDone={onSession} />
          </header>
          {/* `relative`: what is placed absolutely in a page, such as a label for screen readers, scrolls with it. Without it
              that makes the window itself longer, and the whole app scrolls away.
              A page with `data-fill` is as high as this, and scrolls a part of itself. */}
          <main
            ref={main}
            className="relative min-h-0 flex-1 overflow-auto px-8 py-7 has-data-fill:flex has-data-fill:flex-col"
          >
            {offline && (
              <Alert className="mb-5">
                <CloudOff />
                <AlertDescription>Locksmith cannot be reached. This window updates when it can.</AlertDescription>
              </Alert>
            )}
            {(item === undefined || !page.Item) && (
              <PageHeader title={page.name}>{page.Tools && <page.Tools />}</PageHeader>
            )}
            <PageError key={`${route} ${session.workspace}`}>
              {item !== undefined && page.Item ? <page.Item go={go} item={item} /> : <page.Page go={go} item={item} />}
            </PageError>
          </main>
        </div>
      </SidebarProvider>
    </div>
  );
}
