import type { ComponentType } from "react";
import { paid } from "./paid";
import type { Member } from "./data";
import { can, opensPaid } from "./permissions";
import { lacks, type PlanId } from "./plans";

/**
 * The page behind a provider's row ("settings/<feature>/page", at #/settings/<feature>/<tab>), when this build has it,
 * the plan includes it and the viewer's role opens it. Otherwise the address opens Authentication (`movedSetting`).
 */
export function settingPage(
  route: string[],
  plan: PlanId,
  viewer?: Member,
): ComponentType<{ tab?: string }> | undefined {
  const [page, feature] = route;
  if (page !== "settings" || (feature !== "sso" && feature !== "scim")) return undefined;
  // A page whose build names no permission opens for whoever opens Authentication.
  const opens = opensPaid(`settings/${feature}`, viewer) ?? can("sign_in.rules", viewer);
  if (lacks(plan, feature) || !opens) return undefined;
  return paid.pages[`settings/${feature}/page`];
}
