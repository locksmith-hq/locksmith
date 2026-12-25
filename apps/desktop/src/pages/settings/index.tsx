import { useState } from "react";
import { AppearanceToggle, useAppearance } from "@locksmith-hq/ui/appearance";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { messageOf, session, signOut } from "../../lib/bridge";
import { useRead } from "../../lib/read";

export const useCount = (): number | undefined => undefined;

export function Page() {
  const [appearance, setAppearance] = useAppearance({ storageKey: "locksmith.appearance" });
  const { data } = useRead(session, []);
  const [error, setError] = useState("");
  return (
    <div className="max-w-2xl">
      <SettingRow title="Appearance">
        <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
      </SettingRow>
      <SettingRow title="Server" about={error || data?.server}>
        {/* The shell shows the sign-in page once Rust says that nobody is signed in. */}
        <Button
          type="button"
          variant="outline"
          onClick={() => void signOut().catch((e: unknown) => setError(messageOf(e)))}
        >
          Sign out
        </Button>
      </SettingRow>
    </div>
  );
}
