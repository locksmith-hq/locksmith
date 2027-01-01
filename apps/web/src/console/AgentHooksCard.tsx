// Whether the desktop app of everyone in the workspace keeps agent hooks on (owner decision 2027-01-01). Off, each user
// decides in the app; on, the app adds them and its switch is locked.
import { Card } from "@locksmith-hq/ui/card";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { warn } from "./kit";
import { send } from "./live";

const TITLE = "Require agent hooks";

export function AgentHooksCard({ canManage }: { canManage: boolean }) {
  const [required, setRequired] = useState(false);
  // Until it is known, the switch must not offer to change it.
  const [known, setKnown] = useState(false);
  useEffect(() => {
    let live = true;
    send((r) => r.agentHooks()).then(
      (h) => {
        if (!live) return;
        setRequired(h?.required ?? false);
        setKnown(true);
      },
      () => {},
    );
    return () => {
      live = false;
    };
  }, []);
  const set = (on: boolean) => {
    setKnown(false);
    send((r) => r.setAgentHooks(on))
      .then(
        (h) => {
          setRequired(h?.required ?? on);
          toast.success(on ? "Agent hooks are required" : "Each user decides about agent hooks");
        },
        (e: Error) => warn(e.message),
      )
      .finally(() => setKnown(true));
  };
  return (
    <Card variant="panel" className="panel block" role="region" aria-labelledby="gw-desktop">
      <h2 id="gw-desktop">Desktop app</h2>
      <SettingRow
        title={TITLE}
        about={`${
          required
            ? "On for everyone in this workspace, and they cannot turn it off: the desktop app adds Locksmith's hook, which blocks reads of secret files, and its MCP server to the agents on their computer."
            : "Off: each user decides in the desktop app whether it adds Locksmith's hook, which blocks reads of secret files, and its MCP server to the agents on their computer."
        }${canManage ? "" : " Only owners and admins change this."}`}
      >
        <Switch
          data-plain=""
          aria-label={TITLE}
          checked={required}
          disabled={!canManage || !known}
          onCheckedChange={set}
        />
      </SettingRow>
    </Card>
  );
}
