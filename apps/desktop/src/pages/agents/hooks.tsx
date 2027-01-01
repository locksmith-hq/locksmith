// Whether Locksmith may put its hook and MCP server into the settings of the agents here (`src-tauri/src/agents`). Off
// until the user turns it on: the Agents page asks, as Recordings does for Agent Audit, and Settings has the switch.
import { useEffect, useState } from "react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { TriangleAlert } from "lucide-react";
import { call, messageOf, on as hear } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { StepButton, YELLOW } from "../recordings/this-computer";

export interface Hooks {
  on: boolean;
  /** The workspace that keeps them on: the user cannot turn them off. */
  kept_by: string | null;
}

/** Fresh whenever Rust says so, which it also does when the choice changed. */
function useHooks() {
  const read = useRead(() => call<Hooks>("plugin:agents|hooks"), []);
  const { again } = read;
  useEffect(() => hear("agents", again), [again]);
  return read;
}

const setHooks = (on: boolean) => call("plugin:agents|set_hooks", { on });

/** On the Agents page until the hooks are on. */
export function HooksOff() {
  const { data, again } = useHooks();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  if (data?.on !== false) return null;
  const turnOn = async () => {
    setFailed("");
    setBusy(true);
    await setHooks(true).catch((e: unknown) => setFailed(messageOf(e)));
    setBusy(false);
    again();
  };
  return (
    <Alert variant="warning" role="status" className={`mb-5 px-4 py-3 ${YELLOW}`}>
      <TriangleAlert />
      <AlertTitle>Agent hooks are off</AlertTitle>
      <AlertDescription className="text-current/80">
        {failed ||
          "Locksmith can add its hook, which blocks reads of secret files, and its MCP server to the settings of each agent. Turning it off in Settings takes both out again."}
      </AlertDescription>
      <AlertAction>
        <StepButton busy={busy} onClick={() => void turnOn()}>
          Turn on
        </StepButton>
      </AlertAction>
    </Alert>
  );
}

/** In Settings. */
export function AgentHooks({ run }: { run: (action: Promise<unknown>, then: () => void) => void }) {
  const { data, error, again } = useHooks();
  const keeper = data?.kept_by;
  const set = (on: boolean) =>
    // Turned off, it can fail for one agent's file only: what the switch shows is asked again in any case.
    run(
      setHooks(on).catch((e: unknown) => {
        again();
        throw e;
      }),
      again,
    );
  return (
    <SettingRow
      title="Agent hooks"
      about={
        error ??
        (data?.on
          ? `${keeper ? `${keeper} keeps this on. ` : ""}Locksmith's hook, which blocks reads of secret files, and its MCP server are in the settings of each agent here.${keeper ? "" : " Turning this off takes them out."}`
          : "Adds Locksmith's hook, which blocks reads of secret files, and its MCP server to the settings of each agent here.")
      }
    >
      <Switch
        aria-label="Agent hooks"
        checked={data?.on ?? false}
        disabled={Boolean(keeper) || (data === undefined && !error)}
        onCheckedChange={set}
      />
    </SettingRow>
  );
}
