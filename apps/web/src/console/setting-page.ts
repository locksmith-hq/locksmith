import type { ComponentType } from "react";
import { paid } from "./paid";
import { opensPaid } from "./permissions";
import { lacks, type PlanId } from "./plans";

/**
 * The page behind a provider's row ("settings/<feature>/page", at #/settings/<feature>/<tab>), when this build has it,
 * the plan includes it and the viewer's role opens it. Otherwise the address opens Authentication (`movedSetting`).
 */
export function settingPage(route: string[], plan: PlanId): ComponentType<{ tab?: string }> | undefined {
  const [page, feature] = route;
  if (page !== "settings" || (feature !== "sso" && feature !== "scim")) return undefined;
  if (lacks(plan, feature) || opensPaid(`settings/${feature}`) === false) return undefined;
  return paid.pages[`settings/${feature}/page`];
}
