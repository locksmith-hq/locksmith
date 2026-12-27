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

  // The open pages, any a paid build added, then Settings. Settings is reached from the user menu, not the sidebar body.
  const all = pages();
  // `all` always has Home and Settings, so the fallback is never undefined.
  const page = (all.find((p) => p.id === id) ?? all[0])!;
  return (
    <div className="flex h-svh flex-col">
      {all.map((p) => p.Banner && <p.Banner key={`${p.id} ${session.workspace}`} page={page.id} go={go} />)}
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
                    {all
                      .filter((p) => p.id !== "settings")
                      .map((p) => (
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
          <main className="min-h-0 flex-1 overflow-auto px-8 py-7">
            {offline && (
              <Alert className="mb-5">
                <CloudOff />
                <AlertDescription>Locksmith cannot be reached. This window updates when it can.</AlertDescription>
              </Alert>
            )}
            <PageHeader title={page.name}>{page.Tools && <page.Tools />}</PageHeader>
            <PageError key={`${page.id} ${session.workspace}`}>
              <page.Page go={go} />
            </PageError>
          </main>
        </div>
      </SidebarProvider>
    </div>
  );
}
