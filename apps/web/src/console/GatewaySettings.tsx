// Agent Gateway > Settings: only what the gateway really does, so nothing here is a switch that changes nothing.
// Pausing is real (the control plane's agent pause); token length and response redaction are fixed by the gateway;
// how access is decided is shown with a way to where it is changed.
import { useState } from "react";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Switch } from "@locksmith-hq/ui/switch";
import { toast } from "sonner";
import { blockOf } from "./AgentBlock";
import { AgentHooksCard } from "./AgentHooksCard";
import { AgentSignInCard } from "./AgentSignInCard";
import { policies, type Agent, type PolicyState, type Secret } from "./data";
import { Head, Icon, plural, warn } from "./kit";
import { write } from "./live";
import "./settings.css";

export interface GatewaySettingsDb {
  agents: Agent[];
  secrets: Secret[];
  paused: boolean;
  pause: () => void;
  resume: () => void;
}

/** What each built-in policy does, in the words the Settings page uses. */
const POLICY_TEXT: Record<PolicyState["policy"], { title: string; on: string; off: string }> = {
  protect_production: {
    title: "Protect production",
    on: "Members and their agents do not use or change secrets in production environments. Workspace owners and admins and a project's admins can, and they give production access to others on the project's Access > Production access tab. A user's access applies to all of their agents.",
    off: "Off: everyone who can use a project's secrets can use and change its production secrets too.",
  },
  agent_identity_grants_expire: {
    title: "Agent identity grants expire",
    on: "A grant lasts as long as chosen when it is given (7 days unless you pick another time). A grant to an agent identity given with no end (Until removed) lasts 6 months instead, then is renewed in one click on the Grants page.",
    off: "Off: a grant to an agent identity given with no end (Until removed) lasts until it is revoked.",
  },
};

export function GatewaySettings({
  db,
  owner = false,
  admin = owner,
  canPause = admin,
}: {
  db: GatewaySettingsDb;
  owner?: boolean;
  /** Owners and admins change how long an agent's sign-in lasts. */
  admin?: boolean;
  /** Whoever places and lifts holds: pausing every agent is one. */
  canPause?: boolean;
}) {
  const [asking, setAsking] = useState(false);
  const [rules, setRules] = useState<PolicyState[]>(() => policies.items.map((p) => ({ ...p })));
  const turn = (policy: PolicyState["policy"], enabled: boolean) =>
    write(
      (r) => r.setPolicy(policy, enabled),
      () => {
        const at = policies.items.find((p) => p.policy === policy);
        if (at) at.enabled = enabled;
        setRules(policies.items.map((p) => ({ ...p })));
        toast.success(`${POLICY_TEXT[policy].title} is ${enabled ? "on" : "off"}`);
      },
      warn,
    );
  const isPerson = (name: string) => db.agents.find((a) => a.name === name)?.profile?.type === "person";
  const people = db.agents.filter((a) => isPerson(a.name)).length;
  const identities = db.agents.length - people;
  const blocked = db.agents.filter((a) => blockOf(a)).length;
  // Grants given to agent identities: a user's agent mostly uses its user's access instead.
  const grants = db.secrets.reduce((n, s) => n + s.grants.filter((g) => !isPerson(g.agent)).length, 0);
  return (
    <section className="settings">
      <Head title="Policies" />

      <Card variant="panel" className="panel block" role="region" aria-labelledby="gw-access">
        <h2 id="gw-access">Who can use what</h2>
        <SettingRow
          title="A user's agent"
          about="Claude Code, Cursor and other tools a user connects use what that user may use, through their projects and role. A viewer's agent sees secret names only."
        >
          {/* A count that opens the list it counts: a link, read the same way as "None" below, not a button. */}
          <a
            href="#/access/agents"
            className="text-[13px] font-medium whitespace-nowrap underline decoration-border underline-offset-4 hover:decoration-foreground"
          >
            {plural(people, "agent")}
          </a>
        </SettingRow>
        <SettingRow
          title="An agent identity"
          about="CI jobs and services you enroll use only the secrets they are given on the Grants page."
        >
          <a
            href="#/access/grants"
            className="text-[13px] font-medium whitespace-nowrap underline decoration-border underline-offset-4 hover:decoration-foreground"
          >
            {plural(identities, "agent")}, {plural(grants, "grant")}
          </a>
        </SettingRow>
        <SettingRow
          title="Blocked agents"
          about="Block one agent from its menu on the Agents page, for a while or until you unblock it. It stays signed in."
        >
          {blocked ? <Badge variant="destructive">{blocked} blocked</Badge> : <span className="set-fixed">None</span>}
        </SettingRow>
      </Card>

      <Card variant="panel" className="panel block" role="region" aria-labelledby="gw-policies">
        <h2 id="gw-policies">Built-in rules</h2>
        <p className="m-0 mb-2 text-[13px] text-muted-foreground">
          On for every workspace from the start, for users and their agents alike.
          {owner ? "" : " Only the workspace owner can turn one off."}
        </p>
        {rules.map((p) => {
          const text = POLICY_TEXT[p.policy];
          return (
            <SettingRow key={p.policy} title={text.title} about={p.enabled ? text.on : text.off}>
              <Switch
                data-plain=""
                checked={p.enabled}
                disabled={!owner}
                aria-label={text.title}
                onCheckedChange={(on) => turn(p.policy, on)}
              />
            </SettingRow>
          );
        })}
      </Card>

      <Card variant="panel" className="panel block" role="region" aria-labelledby="gw-tokens">
        <h2 id="gw-tokens">Sign-in and tokens</h2>
        {/* How long an agent signed in from an MCP client stays signed in, next to how long its token lasts: where an
            admin looks for how long agents keep access. It used to sit on Settings > Authentication, with people's sign-in. */}
        <AgentSignInCard bare canManage={admin} say={(note) => toast.success(note)} />
        <SettingRow
          title="Session length"
          about="An agent's token lasts 15 minutes. A short token limits what a stolen one can do, and the agent gets a new one with no extra step."
        >
          <span className="set-fixed">15 minutes, fixed</span>
        </SettingRow>
        <SettingRow
          title="Remove the credential from responses"
          about="Locksmith strips the credential and its common encodings from every response before the agent sees it. If it cannot be sure, it withholds the response."
        >
          <span className="set-fixed">Always on</span>
        </SettingRow>
        <SettingRow title="Values" about="No agent is ever handed a secret value, whatever its grant.">
          <span className="set-fixed">Never sent</span>
        </SettingRow>
      </Card>

      <AgentHooksCard canManage={admin} />

      <Card variant="panel" className="panel danger-zone block" role="region" aria-labelledby="gw-pause">
        <h2 id="gw-pause">Pause all agents</h2>
        <SettingRow
          title={db.paused ? "Agents are paused" : "Stop every agent at once"}
          about={
            db.paused
              ? "No agent can use Locksmith until you resume. Grants and sign-ins are kept."
              : "Use it if you think an agent is doing something it should not. Within 10 seconds every agent is refused until you resume. Secrets, grants and sign-ins are kept, and users can still unlock and export."
          }
        >
          {!canPause ? (
            <span className="set-fixed">{db.paused ? "Paused" : "Owners and admins"}</span>
          ) : db.paused ? (
            <Button type="button" onClick={db.resume}>
              <Icon name="unlock" />
              Resume agents
            </Button>
          ) : (
            <Button variant="destructive" type="button" onClick={() => setAsking(true)}>
              <Icon name="lock" />
              Pause all agents
            </Button>
          )}
        </SettingRow>
      </Card>

      <ConfirmDialog
        danger
        open={asking}
        onClose={() => setAsking(false)}
        onConfirm={db.pause}
        title="Pause every agent?"
        confirmLabel="Pause agents"
      >
        Within 10 seconds every agent in this workspace is refused, including new ones and live database sessions, until
        you resume. Unlocking and exporting your own secrets is not affected.
      </ConfirmDialog>
    </section>
  );
}
