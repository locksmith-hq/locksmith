// The sandbox of the agents that have one, with Locksmith's list of secret files (`src-tauri/src/sandbox`).
import { useEffect } from "react";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { call, on as hear } from "../../lib/bridge";
import { useRead } from "../../lib/read";

interface InAgent {
  id: string;
  name: string;
  state: "off" | "on" | "off_by_user" | "own_settings" | "no_tools" | "failed";
  /** Settings Locksmith could not change, and why. */
  problem: string | null;
}

interface Sandbox {
  on: boolean;
  /** Also the `.env` files of projects. */
  env: boolean;
  agents: InAgent[];
}

/** Why the switch is on and this agent has no sandbox, or none that is ours. */
function missing({ name, state, problem }: InAgent): string {
  switch (state) {
    case "off_by_user":
      return `${name}: its sandbox is switched off in its own settings. Type /sandbox there to switch it on.`;
    case "own_settings":
      return `${name}: it has sandbox settings of your own, so Locksmith left them as they are.`;
    case "no_tools":
      return `${name}: install bubblewrap and socat on this computer first.`;
    case "failed":
      return `${name}: Locksmith could not change a settings file. ${problem ?? ""}`;
    default:
      return "";
  }
}

export function AgentSandbox({ run }: { run: (action: Promise<unknown>, then: () => void) => void }) {
  const { data, again } = useRead(() => call<Sandbox>("plugin:sandbox|sandbox"), []);
  useEffect(() => hear("sandbox", again), [again]);
  // No agent here has a sandbox to switch on.
  if (!data || (!data.agents.length && !data.on)) return null;
  const set = (next: { on: boolean; env: boolean }) => run(call("plugin:sandbox|set_sandbox", next), again);
  // Once it is on, only the agents that really have it.
  const names = data.agents
    .filter((a) => !data.on || a.state === "on")
    .map((a) => a.name)
    .join(" and ");
  const problems = data.agents.map(missing).filter(Boolean);
  return (
    <>
      <SettingRow
        title="Agent sandbox"
        about={
          <>
            {names
              ? `Commands run by ${names} cannot read SSH keys or sign-in files. One that needs them, such as git push over SSH, asks you first.`
              : "No agent on this computer has it yet."}
            {data.on && names && " Restart agents that are open now."}
            {problems.map((text) => (
              <span key={text} className="mt-1 block text-foreground">
                {text}
              </span>
            ))}
          </>
        }
      >
        <Switch aria-label="Agent sandbox" checked={data.on} onCheckedChange={(on) => set({ on, env: data.env })} />
      </SettingRow>
      {data.on && (
        <SettingRow
          title="Block .env files too"
          about="A program that loads its settings from one then fails, until you let it run outside the sandbox."
        >
          <Switch
            aria-label="Block .env files too"
            checked={data.env}
            onCheckedChange={(env) => set({ on: true, env })}
          />
        </SettingRow>
      )}
    </>
  );
}
