import { useEffect, useState } from "react";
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
import { isPage, pages, type PageEntry, type PageId } from "./pages";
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

/** The signed-in window: the sidebar, and the open page under its title. */
export function Shell({ session, onSession }: { session: Session; onSession: (s: Session) => void }) {
  const [id, go] = useState<PageId>("home");
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    const stops = [
      on("offline", () => setOffline(true)),
      on("live", () => setOffline(false)),
      // The menu bar opens a page.
      on<string>("open-page", (page) => isPage(page) && go(page)),
    ];
    return () => stops.forEach((stop) => stop());
  }, []);

  const all = pages();
  // `all` always has Home and Settings, so the fallback is never undefined.
  const page = (all.find((p) => p.id === id) ?? all[0])!;
  const nav = (p: PageEntry) => <NavItem key={p.id} page={p} open={p.id === id} go={go} />;
  return (
    // The key: another workspace starts every page over, so nothing of the last one stays on screen.
    <SidebarProvider className="h-svh" key={session.workspace}>
      <Sidebar collapsible="none" className="h-svh border-r">
        <SidebarHeader className="gap-3">
          <Wordmark mark="left" size={18} className="px-2 pt-2" />
          <WorkspaceSwitcher session={session} onDone={onSession} />
        </SidebarHeader>
        <SidebarContent>
          <nav aria-label="Main">
            <SidebarGroup>
              <SidebarGroupContent>
                <SidebarMenu>{all.slice(0, -1).map(nav)}</SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          </nav>
        </SidebarContent>
        <SidebarFooter>
          <SidebarMenu>{all.slice(-1).map(nav)}</SidebarMenu>
        </SidebarFooter>
      </Sidebar>
      <main className="min-w-0 flex-1 overflow-auto px-8 py-7">
        {offline && (
          <Alert className="mb-5">
            <CloudOff />
            <AlertDescription>Locksmith cannot be reached. This window updates when it can.</AlertDescription>
          </Alert>
        )}
        <PageHeader title={page.name} />
        <page.Page go={go} />
      </main>
    </SidebarProvider>
  );
}
