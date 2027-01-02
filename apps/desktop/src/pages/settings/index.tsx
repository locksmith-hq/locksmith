import { useState } from "react";
import { unwrap } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { AppearanceToggle } from "@locksmith-hq/ui/appearance";
import { Button } from "@locksmith-hq/ui/button";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { useSharedAppearance } from "../../lib/appearance";
import { api, call, messageOf, session, signOut } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { KeepRecording } from "../recordings/after-quit";
import { AgentHooks } from "../agents/hooks";
import { usePlanKeeps } from "../recordings/opened";
import { Plan } from "./Plan";
import { AgentSandbox } from "./Sandbox";

export const useCount = (): number | undefined => undefined;

const COMMAND = "plugin:settings|";

export function Page() {
  const [appearance, setAppearance] = useSharedAppearance();
  const server = useRead(session, []).data?.server;
  const email = useRead(async () => unwrap(await api.GET("/v1/me")).email, []).data;
  const login = useRead(() => call<boolean>(`${COMMAND}starts_at_login`), []);
  const always = usePlanKeeps();
  const [error, setError] = useState("");
  const run = (action: Promise<unknown>, then = login.again) => {
    setError("");
    action.then(then, (e: unknown) => setError(messageOf(e)));
  };
  const problem = error || login.error;
  return (
    <div className="max-w-2xl">
      {problem && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{problem}</AlertDescription>
        </Alert>
      )}
      <SettingRow title="Account" about={[email, server].filter(Boolean).join(" on ")}>
        {/* The shell shows the sign-in page once Rust says that nobody is signed in. */}
        <Button type="button" variant="outline" onClick={() => run(signOut())}>
          Sign out
        </Button>
      </SettingRow>
      <Plan onError={setError} />
      <SettingRow title="Open at login" about="Starts in the menu bar when you sign in to this computer.">
        <Switch
          aria-label="Open at login"
          checked={login.data ?? false}
          disabled={login.data === undefined}
          onCheckedChange={(on) => run(call(`${COMMAND}set_starts_at_login`, { on }))}
        />
      </SettingRow>
      {/* The key: it is asked again once the plan is known. */}
      <KeepRecording key={String(always)} always={always} run={run} />
      <AgentHooks run={run} />
      <AgentSandbox run={run} />
      <SettingRow title="Appearance">
        <AppearanceToggle labels value={appearance} onValueChange={setAppearance} />
      </SettingRow>
    </div>
  );
}
