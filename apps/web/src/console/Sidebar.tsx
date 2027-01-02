// The sidebar.
import type { ConsoleShell } from "./useConsoleShell";
import { Fragment, useState } from "react";
import { Icon, Logo } from "./kit";
import { Word } from "./WorkspaceMenu";
import {
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuAction,
  SidebarMenuButton,
  SidebarMenuFlyout,
  SidebarMenuFlyoutButton,
  SidebarMenuFlyoutContent,
  SidebarMenuFlyoutItem,
  SidebarMenuFlyoutTrigger,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
} from "@locksmith-hq/ui/sidebar";
import { menuOf, topIsCurrent } from "./nav";
import { selfHosted } from "./runtimeSettings";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { ChevronRight } from "lucide-react";
import { Chevrons, Selector, viewerRow } from "./Selector";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Badge } from "@locksmith-hq/ui/badge";
import { AppearanceToggle } from "@locksmith-hq/ui/appearance";
import { Button } from "@locksmith-hq/ui/button";
import { signOut } from "./auth";

/** How many rows a page has, at the end of its link. */
const count = (n?: number) =>
  n !== undefined && <span className="count ml-auto text-xs font-medium text-muted-foreground">{n}</span>;

/** The sidebar's content: drawn in the sidebar, and on a phone in the menu sheet the top bar's menu button opens. */
export function Sidebar({ shell }: { shell: ConsoleShell }) {
  const { nav, here, unread, unfolded, openMenu, countOf, route, planOf, at, appearance, setAppearance } = shell;
  const [brandHover, setBrandHover] = useState(false);
  return (
    <>
      <a
        className="brand flex h-7 items-center gap-2.5 px-1.5 text-[15px] font-bold tracking-[-0.01em]"
        href="#/home"
        aria-label="Locksmith home"
        onMouseEnter={() => setBrandHover(true)}
        onMouseLeave={() => setBrandHover(false)}
      >
        <Logo size={36} open={brandHover} />
        <Word />
      </a>
      <nav className="nav flex flex-col gap-0.5" aria-label="Console">
        <SidebarMenu>
          {nav.top.map((t) => (
            <SidebarMenuItem key={t.id}>
              {/* Folded, the label comes back as a tooltip on hover and keyboard focus. */}
              <SidebarMenuButton asChild tooltip={t.label}>
                <a href={t.href} aria-current={topIsCurrent(nav, here, t) ? "page" : undefined}>
                  <Icon name={t.icon} />
                  <span className="min-w-0 flex-1 truncate">{t.label}</span>
                  {count(t.id === "notifications" ? unread || undefined : undefined)}
                </a>
              </SidebarMenuButton>
            </SidebarMenuItem>
          ))}
          {(
            [
              // Administration is live, so it sits with the products under its own heading; Coming holds only what is not built yet.
              ["Products", nav.products],
              ["Workspace", [nav.workspace]],
              // A self-hosted install shows what it has, not what the hosted product plans.
              ["Coming", selfHosted() ? [] : nav.planned],
            ] as const
          ).map(([group, list]) => (
            <Fragment key={group}>
              {list.length > 0 && (
                // Folded, a heading becomes a thin divider between its groups.
                <SidebarGroupLabel asChild>
                  <li className="nav-h">{group}</li>
                </SidebarGroupLabel>
              )}
              {list.map((p) => {
                const open = (pg: (typeof p.pages)[number]) => (here?.page === pg ? "page" : undefined);
                return (
                  // One product is unfolded at a time: opening another folds it, both animated.
                  <Collapsible
                    key={p.id}
                    asChild
                    open={unfolded.open === p.id}
                    onOpenChange={(o) => openMenu(o ? p.id : undefined)}
                  >
                    <SidebarMenuItem data-open={here?.product === p || undefined}>
                      {/* Folded, hovering or focusing a product shows its name and pages beside the rail. */}
                      <SidebarMenuFlyout>
                        <SidebarMenuFlyoutTrigger>
                          <SidebarMenuButton asChild>
                            <a href={p.href} onClick={() => openMenu(p.id)}>
                              <Icon name={p.icon} />
                              <span className="min-w-0 flex-1 truncate">{p.name}</span>
                            </a>
                          </SidebarMenuButton>
                        </SidebarMenuFlyoutTrigger>
                        <SidebarMenuFlyoutContent title={p.name}>
                          {p.pages.map((pg) => (
                            <SidebarMenuFlyoutItem key={pg.id}>
                              <SidebarMenuFlyoutButton href={pg.sections[0]!.href} aria-current={open(pg)}>
                                <span className="min-w-0 flex-1 truncate">{pg.label}</span>
                                {count(countOf(p.id, pg.id))}
                              </SidebarMenuFlyoutButton>
                            </SidebarMenuFlyoutItem>
                          ))}
                        </SidebarMenuFlyoutContent>
                      </SidebarMenuFlyout>
                      {/* Folds and unfolds the pages without leaving the open one. */}
                      <CollapsibleTrigger asChild>
                        <SidebarMenuAction className="chev" aria-label={`${p.name} pages`}>
                          <ChevronRight aria-hidden="true" />
                        </SidebarMenuAction>
                      </CollapsibleTrigger>
                      <CollapsibleContent className="nav-pages">
                        <SidebarMenuSub>
                          {p.pages.map((pg) => (
                            <SidebarMenuSubItem key={pg.id}>
                              <SidebarMenuSubButton asChild>
                                <a href={pg.sections[0]!.href} aria-current={open(pg)}>
                                  <span className="min-w-0 flex-1 truncate">{pg.label}</span>
                                  {count(countOf(p.id, pg.id))}
                                </a>
                              </SidebarMenuSubButton>
                            </SidebarMenuSubItem>
                          ))}
                        </SidebarMenuSub>
                      </CollapsibleContent>
                    </SidebarMenuItem>
                  </Collapsible>
                );
              })}
            </Fragment>
          ))}
        </SidebarMenu>
      </nav>
      <div className="side-foot mt-auto flex flex-col gap-3">
        <Selector
          className="user"
          current={menuOf(route) === "user"}
          title={`${viewerRow().name}, your account`}
          summary={
            <>
              <PictureAvatar
                name={viewerRow().name}
                src={viewerRow().avatar}
                className="size-[26px] *:data-[slot=avatar-fallback]:text-foreground"
              />
              <span className="min-w-0 flex-1">
                <span className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate">{viewerRow().name.split(" ")[0]}</span>
                  {/* A self-hosted install has no plan to buy here: its plan comes with a licence, if any. */}
                  {(!selfHosted() || planOf[at] !== "Free") && <Badge className="tier shrink-0">{planOf[at]}</Badge>}
                </span>
                <small>{viewerRow().email}</small>
              </span>
              <Chevrons />
            </>
          }
        >
          {(shut) => (
            <>
              <a href="#/account" onClick={shut}>
                <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="sessions" />
                </span>
                User settings
              </a>
              <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
              <Button variant="ghost" type="button" onClick={signOut}>
                <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
                  <Icon name="power" />
                </span>
                Sign out
              </Button>
            </>
          )}
        </Selector>
      </div>
    </>
  );
}
