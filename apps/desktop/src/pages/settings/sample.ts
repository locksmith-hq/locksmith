let atLogin = true;
let sandbox = { on: false, env: false };

/** Claude Code takes it, and Codex has sandbox settings of the user's own. */
const sandboxed = () => ({
  ...sandbox,
  agents: [
    { id: "claude-code", name: "Claude Code", state: sandbox.on ? "on" : "off", problem: null },
    { id: "codex", name: "Codex", state: sandbox.on ? "own_settings" : "off", problem: null },
  ],
});

export default {
  "GET /v1/entitlements": {
    plan: location.search.includes("free")
      ? { id: "free", name: "Free", rank: 0 }
      : { id: "team", name: "Team", rank: 1 },
    source: "default",
    seats: null,
    ends_at: null,
    features: [],
    limits: { users: 5, projects: 3, agents: 10 },
    usage: { users: 2, projects: 3, agents: 4 },
  },
  "plugin:settings|computer_name": "Dana's MacBook Pro",
  "plugin:settings|managed_server": null,
  "plugin:settings|has_billing": true,
  "plugin:settings|starts_at_login": () => atLogin,
  "plugin:settings|set_starts_at_login": ({ on }: { on: boolean }) => (atLogin = on),
  "plugin:sandbox|sandbox": sandboxed,
  "plugin:sandbox|set_sandbox": ({ on, env }: { on: boolean; env: boolean }) => {
    sandbox = { on, env };
    return sandboxed();
  },
};
