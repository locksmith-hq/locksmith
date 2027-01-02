import "./settings.css";
import { useConsoleShell } from "./useConsoleShell";
import { SidebarProvider } from "@locksmith-hq/ui/sidebar";
import { Sidebar } from "./Sidebar";
import { TopBar } from "./TopBar";
import { Fragment, type CSSProperties } from "react";
import { paid } from "./paid";
import { HoldNotice } from "./Notices";
import { UpdateNotice } from "./UpdateNotice";
import { PageHeader } from "@locksmith-hq/ui/page-header";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { DetailTrail, UnderTabs } from "./kit";
import { OpenPage } from "./OpenPage";
import { Sheet, SheetContent, SheetTitle } from "@locksmith-hq/ui/sheet";
import { MemberOnboarding, OnboardingDock } from "./OnboardingDock";
import { memberTrackOf } from "./Onboarding";
import * as seed from "./data";
import { StepUpDialog } from "./stepUp";
import { stepUpCodes } from "./live";
import { Toaster } from "@locksmith-hq/ui/sonner";
import { PlanContext, type PlanId } from "./plans";
import { ScopeContext, type Scope } from "./scope";

export function Console() {
  const shell = useConsoleShell();
  const {
    planOf,
    at,
    scoped,
    folded,
    fold,
    onbHeight,
    seesBilling,
    viewer,
    page,
    holds,
    acl,
    here,
    tabs,
    detail,
    setTrail,
    whole,
    menu,
    setMenu,
    isAdmin,
    ws,
    db,
    setOnbHeight,
    appearance,
  } = shell;
  return (
    <Shell plan={planOf[at]!} scope={scoped}>
      {/* The sidebar's fold state is the kit's (tooltips, flyouts, the toggle and its ⌘B shortcut follow it). */}
      <SidebarProvider className="contents" open={!folded} onOpenChange={(o) => o === folded && fold()}>
        <div className="app grid h-screen grid-cols-[236px_minmax(0,1fr)]" data-folded={folded || undefined}>
          <aside className="side flex flex-col gap-5 overflow-auto border-r border-border bg-sidebar px-3 py-3.5">
            <Sidebar shell={shell} />
          </aside>

          <div className="work min-w-0 overflow-auto">
            <TopBar shell={shell} />
            <main
              className="mx-auto w-full max-w-[1240px] px-7 pt-7 pb-[calc(40px+var(--onb-h,0px))]"
              // The page can scroll past Locksmith Setup's panel or pill, so it never hides the last row for good.
              style={{ "--onb-h": `${onbHeight}px` } as CSSProperties}
            >
              {/* A paid build's notice for owners and admins on every page, such as a licence that ends soon. */}
              {paid.Banner && (
                <paid.Banner
                  isAdmin={seesBilling}
                  owner={viewer.role === "Owner"}
                  compact={page !== "home" && page !== "billing"}
                />
              )}
              {/* Why changes are stopped, when a hold stops them (a quarantine, a quota, an admin). */}
              <HoldNotice holds={holds} />
              {/* A self-hosted install's owners and admins: a newer release is out. */}
              <UpdateNotice asked={acl.can("workspace.settings")} />
              {/* A page with tabs: its title, then the tabs, then the open tab's own header and data (UnderTabs). */}
              {here && tabs.length > 0 && !detail && (
                <>
                  <PageHeader title={here.page.label} />
                  <div className="page-tabs mb-6 border-b border-border">
                    {/* A tab never repeats the page title above it: the first tab of Secrets is "All secrets" (an acronym keeps its case: "All MCP servers"). */}
                    <PageTabs
                      label={here.page.label}
                      current={here.section.id}
                      items={tabs.map((t) => ({
                        id: t.id,
                        href: t.href,
                        label:
                          t.label === here.page.label
                            ? `All ${t.label.replace(/^[A-Z][a-z]/, (c) => c.toLowerCase())}`
                            : t.label,
                      }))}
                    />
                  </div>
                </>
              )}
              <DetailTrail.Provider value={setTrail}>
                <UnderTabs.Provider
                  value={here && tabs.length > 0 && !detail ? [here.page.label, here.section.label] : null}
                >
                  <Fragment key={whole}>
                    <OpenPage shell={shell} />
                  </Fragment>
                </UnderTabs.Provider>
              </DetailTrail.Provider>
            </main>
          </div>
        </div>
      </SidebarProvider>
      <Sheet open={menu} onOpenChange={setMenu}>
        <SheetContent side="left" className="side-sheet gap-5 overflow-auto bg-sidebar px-3 py-3.5">
          <SheetTitle className="sr-only">Menu</SheetTitle>
          {/* The phone menu is never folded, whatever the desktop sidebar is. */}
          <SidebarProvider className="contents" open onOpenChange={() => {}}>
            <Sidebar shell={shell} />
          </SidebarProvider>
        </SheetContent>
      </Sheet>
      {isAdmin ? (
        <OnboardingDock workspace={ws.name} db={db} onHeight={setOnbHeight} />
      ) : (
        <MemberOnboarding
          workspace={ws.name}
          email={viewer.email}
          track={memberTrackOf(seed.projects.map((p) => acl.roleIn(p.id)))}
          db={db}
          onHeight={setOnbHeight}
        />
      )}
      <StepUpDialog api={stepUpCodes()} />
      <Toaster
        theme={appearance}
        position="bottom-right"
        // Toasts rise above Locksmith Setup (its panel or pill) in the same corner.
        offset={{ bottom: onbHeight ? onbHeight + 32 : 24 }}
        mobileOffset={{ bottom: onbHeight ? onbHeight + 24 : 16 }}
      />
    </Shell>
  );
}

/** What the shell gives every page: the workspace's plan and the project scope. */
function Shell({ plan, scope, children }: { plan: PlanId; scope: Scope; children: React.ReactNode }) {
  return (
    <PlanContext value={plan}>
      <ScopeContext value={scope}>{children}</ScopeContext>
    </PlanContext>
  );
}
