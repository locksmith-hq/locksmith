import { unwrap, type components } from "@locksmith/sdk";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { api, call, messageOf, session } from "../../lib/bridge";
import { useRead } from "../../lib/read";

type Entitlements = components["schemas"]["EntitlementsResponse"];

/** What the workspace uses of each limit its plan has. */
function used({ limits, usage }: Entitlements): string {
  const counts: [number, number | null, string][] = [
    [usage.users, limits.users, "user"],
    [usage.projects, limits.projects, "project"],
    [usage.agents, limits.agents, "agent"],
  ];
  return counts
    .flatMap(([n, max, what]) => (max === null ? [] : [`${n} of ${max} ${what}${max === 1 ? "" : "s"}`]))
    .join(", ");
}

const day = (at: string) => new Date(at).toLocaleDateString(undefined, { dateStyle: "long" });

function about(plan: Entitlements): string {
  const end = plan.ends_at && `${plan.source === "trial" ? "Trial until" : "Until"} ${day(plan.ends_at)}`;
  return [end, used(plan)].filter(Boolean).join(". ");
}

/** The user runs the workspace, so its bill is theirs to open. */
async function runsWorkspace(): Promise<boolean> {
  const [{ workspace }, orgs] = await Promise.all([
    session(),
    api.GET("/v1/orgs", { params: { query: { limit: 100 } } }),
  ]);
  const role = unwrap(orgs).items.find((o) => o.id === workspace)?.role;
  return role === "owner" || role === "admin";
}

/**
 * The workspace's plan. Changing it happens in the console, in the browser: no price is shown and no payment taken here.
 * On Free the button opens the plans to choose from; on a paid plan, the bill.
 * A self-hosted server has no bill, and only owners and admins get the button.
 */
export function Plan({ onError }: { onError: (message: string) => void }) {
  const { data, error } = useRead(async () => unwrap(await api.GET("/v1/entitlements")), []);
  const billing = useRead(async () => (await runsWorkspace()) && call<boolean>("plugin:settings|has_billing"), []);
  if (!data) return error ? <SettingRow title="Plan" about={error} /> : null;
  const free = data.plan.id === "free";
  const open = () => {
    onError("");
    call("plugin:settings|open_billing", { plans: free }).catch((e: unknown) => onError(messageOf(e)));
  };
  return (
    <SettingRow
      title={`${data.plan.name} plan`}
      about={[about(data), !billing.data && billing.error].filter(Boolean).join(". ")}
    >
      {billing.data && (
        <Button type="button" variant="outline" onClick={open}>
          {free ? "Upgrade" : "Manage plan"}
        </Button>
      )}
    </SettingRow>
  );
}
