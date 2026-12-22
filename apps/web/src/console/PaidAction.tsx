// A paid feature's action in a page header (Activity's Audit streaming, Projects' Deleted projects). The paid build's
// setup control takes the button's place; on a plan without the feature the button leads to the upgrade or to sales,
// with the plan's badge beside it, so the action is still found where people look for it.
import { Button } from "@locksmith-hq/ui/button";
import { paid } from "./paid";
import { opensPaid } from "./permissions";
import { GateBadge, offersUpgrade, salesLink, useLocked, FEATURES, type Feature } from "./plans";
import { selfHosted } from "./runtimeSettings";

export function PaidAction({ feature, label }: { feature: Feature; label: string }) {
  const locked = useLocked(feature);
  // Not for a viewer whose role does not open it, whatever the plan.
  if (opensPaid(`settings/${feature}`) === false) return null;
  if (!locked) {
    const Setup = paid.pages[`settings/${feature}`];
    return Setup ? <Setup action={label} /> : null;
  }
  const href = selfHosted()
    ? paid.billing && "#/billing"
    : FEATURES[feature].plan !== "Enterprise" && offersUpgrade()
      ? "#/upgrade"
      : salesLink();
  // A link to the upgrade or to sales when there is one; otherwise the label and its plan, with no dead button.
  return href ? (
    <Button asChild variant="outline" size="sm">
      <a href={href}>
        {label}
        <GateBadge feature={feature} />
      </a>
    </Button>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
      {label}
      <GateBadge feature={feature} />
    </span>
  );
}
