import { Badge } from "@locksmith-hq/ui/badge";
import { PlanBadge } from "@locksmith-hq/ui/plan-badge";
import { CalendarClock, Cloud, FlaskConical, Server } from "lucide-react";

import { PLANS, isUpcoming } from "../../lib/core.mjs";
import { LATEST_RELEASE } from "../site";
import type { PageMeta } from "../types";

const PLAN_NAMES = { free: "Free", team: "Team", business: "Business", enterprise: "Enterprise" } as const;

/** The lowest plan a page's feature is on, when it is not on every plan; null when it is on every plan. */
export function lowestPlan(page: Pick<PageMeta, "plans">): string | null {
  if (!page.plans.length || page.plans.includes("free")) return null;
  return PLAN_NAMES[PLANS.find((p) => page.plans.includes(p)) ?? "enterprise"];
}

/** Where a page's feature runs, when that is only one place. */
function onlyRuns(page: Pick<PageMeta, "runs">): "Cloud only" | "Self-hosted only" | null {
  if (page.runs.length !== 1) return null;
  return page.runs[0] === "cloud" ? "Cloud only" : "Self-hosted only";
}

/**
 * Under the title: which plan has this, where it runs, whether it is in beta and the release it waits for, from the page's front matter. A page
 * on every plan and everywhere shows nothing.
 */
export function Availability({ page }: { page: PageMeta }) {
  const plan = lowestPlan(page);
  const runs = onlyRuns(page);
  const upcoming = isUpcoming(page.since, LATEST_RELEASE);
  if (!plan && !runs && !page.status && !upcoming) return null;
  return (
    <div className="doc-availability" aria-label="Availability">
      {plan ? <PlanBadge plan={plan} /> : null}
      {runs ? (
        <Badge variant="secondary">
          {runs === "Cloud only" ? <Cloud aria-hidden /> : <Server aria-hidden />}
          {runs}
        </Badge>
      ) : null}
      {page.status ? (
        <Badge variant="outline" className="capitalize">
          <FlaskConical aria-hidden />
          {page.status}
        </Badge>
      ) : null}
      {upcoming ? (
        <Badge variant="outline">
          <CalendarClock aria-hidden />
          Coming in {page.since}
        </Badge>
      ) : null}
    </div>
  );
}
