// The top bar.
import type { ConsoleShell } from "./useConsoleShell";
import { Button } from "@locksmith-hq/ui/button";
import { Menu as MenuIcon } from "lucide-react";
import { SidebarTrigger } from "@locksmith-hq/ui/sidebar";
import { ScopeSwitch } from "./ScopeSwitch";
import { Fragment } from "react";
import { Icon } from "./kit";
import { PageSearch } from "./PageSearch";
import { searchEntries } from "./page-search";
import { selfHosted } from "./runtimeSettings";
import { LiveNotice } from "./LiveNotice";
import { paid } from "./paid";
import { AnnouncementMenu } from "./Announcements";
import { NoticeMenu } from "./Notices";
import { Workspace } from "./WorkspaceMenu";
import { menuOf } from "./nav";

/** The top bar: where you are, what is paused, and the menus. */
export function TopBar({ shell }: { shell: ConsoleShell }) {
  const {
    proj,
    paused,
    setMenu,
    nav,
    everyProject,
    visible,
    workspaceWide,
    lobby,
    only,
    scope,
    here,
    detail,
    otherStop,
    viewerAt,
    viewer,
    preview,
    acl,
    resume,
    at,
    wsLimit,
    route,
  } = shell;
  return (
    <header
      className="sticky top-0 z-[2] flex min-h-[60px] flex-wrap items-center gap-3 border-b border-border bg-[color-mix(in_srgb,var(--background)_92%,transparent)] px-7 py-2.5 backdrop-blur-[8px] min-[861px]:flex-nowrap max-[860px]:px-4"
      aria-label={proj ? "Project" : "Workspace"}
      data-paused={paused}
    >
      <Button
        variant="ghost"
        type="button"
        className="fold menu-btn"
        aria-label="Menu"
        title="Menu"
        onClick={() => setMenu(true)}
      >
        <MenuIcon className="size-[18px]" aria-hidden="true" />
      </Button>
      <SidebarTrigger className="fold" />
      <nav className="crumbbar" aria-label="Breadcrumb">
        {/* Workspace / project: the project scope comes first, then the product. */}
        {/* The project switcher only on pages a project scopes: Administration is about the whole workspace (UX review L1). */}
        {(everyProject || visible.length > 0) && !workspaceWide && (
          <ScopeSwitch
            // The all-projects pages are about every project, whatever project was picked last.
            shown={lobby && !only ? "all" : scope}
            projects={visible}
            all={!only}
            canCreate={everyProject}
          />
        )}
        {here && "sections" in here.page && (
          <>
            {here.product && (
              <>
                {(everyProject || visible.length > 0) && !workspaceWide && <i aria-hidden="true">/</i>}
                <span>{here.product.name}</span>
              </>
            )}
            {/* The page, then a detail's trail: the list links back, the item is where you are. The list's
                        name is left out when it only repeats the page's. */}
            {(!detail || detail[0]![0] !== here.page.label) && (
              <>
                <i aria-hidden="true">/</i>
                {detail ? (
                  <a className="crumb-link" href={here.page.sections[0]?.href}>
                    {here.page.label}
                  </a>
                ) : (
                  // The project switcher already names the project, so its page adds the open tab.
                  <span aria-current="page">
                    {here.page === nav.projectPage ? here.section.label : here.page.label}
                  </span>
                )}
              </>
            )}
            {detail?.map(([label, href], i) => (
              <Fragment key={`${i}:${label}`}>
                <i aria-hidden="true">/</i>
                {href && i < detail.length - 1 ? (
                  <a className="crumb-link" href={href}>
                    {label}
                  </a>
                ) : (
                  <span aria-current={i === detail.length - 1 ? "page" : undefined}>{label || "…"}</span>
                )}
              </Fragment>
            ))}
          </>
        )}
      </nav>
      <div
        className="top-notes m-0 flex min-w-0 flex-1 flex-wrap items-baseline justify-start gap-x-3 gap-y-1 max-[860px]:basis-full min-[861px]:justify-end"
        aria-live="polite"
        aria-atomic="true"
      >
        {paused && (
          <b className="inline-flex items-center gap-[7px] font-semibold text-[var(--destructive-text)]">
            <span
              className="size-2 -translate-y-px rounded-full border-[1.5px] border-[var(--destructive)] bg-[var(--destructive)]"
              aria-hidden="true"
            />
            {otherStop ? "Agents stopped" : "Agents paused"}
          </b>
        )}
        {paused && (
          <span className="text-[13px] text-muted-foreground">
            <span>
              {otherStop ? "No token is issued until this pause ends" : "No token is issued until you resume"}
            </span>
          </span>
        )}
        {viewerAt !== 0 && (
          <span className="previewing">
            Previewing as {viewer.name} · {viewer.role}
          </span>
        )}
      </div>
      <div className="top-tools flex flex-none items-center gap-1.5">
        {viewerAt !== 0 && (
          <Button variant="outline" size="sm" type="button" onClick={() => preview(0)}>
            Stop preview
          </Button>
        )}
        {paused && !otherStop && acl.can("holds.manage") && (
          <Button type="button" onClick={resume}>
            <Icon name="unlock" />
            Resume agents
          </Button>
        )}
        <PageSearch
          entries={searchEntries(nav, {
            planned: !selfHosted(),
            canDelete: !selfHosted() && acl.can("workspace.delete"),
          })}
        />
        <LiveNotice />
        {paid.topBar?.map((Item, i) => (
          <Item key={i} />
        ))}
        <AnnouncementMenu />
        <NoticeMenu />
        <Workspace at={at} limit={wsLimit} current={menuOf(route) === "workspace"} />
      </div>
    </header>
  );
}
