import { useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { Power, Settings } from "lucide-react";
import { AppearanceToggle } from "@locksmith-hq/ui/appearance";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Badge } from "@locksmith-hq/ui/badge";
import { useSharedAppearance } from "../lib/appearance";
import { api, call, messageOf, signOut } from "../lib/bridge";
import { useRead } from "../lib/read";
import { Choice, Problem, Selector, Tile } from "./Selector";

/** The open workspace's plan. A self-hosted server on Free has no plan to name. */
function PlanName() {
  const { data } = useRead(async () => {
    const { plan } = unwrap(await api.GET("/v1/entitlements"));
    return plan.id !== "free" || (await call<boolean>("plugin:settings|has_billing")) ? plan.name : "";
  }, []);
  return data ? <Badge className="h-4 shrink-0 pr-[5px] pl-[11px] text-[11px] [--hole:5.5px]">{data}</Badge> : null;
}

interface Props {
  workspace: string | null;
  /** Settings is the open page. */
  current: boolean;
  openSettings: () => void;
}

/** The signed-in user, at the foot of the sidebar. Works before the profile is read, so signing out always can. */
export function UserMenu({ workspace, current, openSettings }: Props) {
  const [appearance, setAppearance] = useSharedAppearance();
  const { data: me } = useRead(async () => unwrap(await api.GET("/v1/me")), []);
  const [failed, setFailed] = useState("");
  const name = me?.display_name || me?.email || "Your account";
  return (
    <Selector
      title={me ? `${name}, your account` : name}
      current={current}
      className="h-12 w-full"
      summary={
        <>
          <PictureAvatar name={name} src={me?.avatar} className="size-[26px] text-xs" />
          <span className="min-w-0 flex-1">
            <span className="flex min-w-0 items-center gap-1.5">
              <span className="truncate">{me?.display_name?.split(" ")[0] || name}</span>
              <PlanName key={workspace} />
            </span>
            {me?.display_name && me.email && (
              <small className="block truncate text-[11.5px] font-medium text-muted-foreground">{me.email}</small>
            )}
          </span>
        </>
      }
    >
      {(shut) => (
        <>
          <Choice
            aria-current={current || undefined}
            onClick={() => {
              openSettings();
              shut();
            }}
          >
            <Tile>
              <Settings />
            </Tile>
            Settings
          </Choice>
          <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
          {/* The app shows the sign-in page once Rust says that nobody is signed in. */}
          <Choice
            onClick={() => {
              setFailed("");
              signOut().catch((e: unknown) => setFailed(messageOf(e)));
            }}
          >
            <Tile>
              <Power />
            </Tile>
            Sign out
          </Choice>
          <Problem>{failed}</Problem>
        </>
      )}
    </Selector>
  );
}
