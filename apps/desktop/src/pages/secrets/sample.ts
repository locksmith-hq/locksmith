const at = "2026-12-20T09:00:00Z";
const project = (id: string, name: string) => ({
  id,
  name,
  description: "",
  avatar: null,
  created_at: at,
  updated_at: at,
});
const environment = (id: string, project_id: string, name: string, production = false) => ({
  id,
  project_id,
  name,
  description: "",
  production,
  restricted: false,
  require_approval: false,
  agent_limits: { agent_identities: false, limits: null },
  created_at: at,
  updated_at: at,
});
const secret = (id: string, name: string, environment_id: string, project_id = "prj_api") => ({
  id,
  name,
  environment_id,
  project_id,
  description: "",
  cloud_role: false,
  decoy: false,
  dynamic: false,
  restricted: false,
  seal_ref: "",
  version_count: 1,
  last_used_at: null,
  created_at: at,
  updated_at: at,
});
const grant = (agent_id: string, secret_id: string, limits: object | null = null) => ({
  id: `gr_${agent_id}_${secret_id}`,
  agent_id,
  secret_id,
  secret_name: "",
  mode: "relay",
  created_at: at,
  expires_at: null,
  limits,
});

export default {
  "GET /v1/me": { user_id: "usr_dana", email: "dana@acme.example", display_name: "Dana Reyes", live_updates: null },
  "GET /v1/agents": {
    items: [
      { id: "agt_claude", name: "Claude Code", owner_user_id: "usr_dana" },
      { id: "agt_codex", name: "Codex", owner_user_id: "usr_dana" },
    ],
  },
  "GET /v1/projects": { items: [project("prj_api", "acme-api"), project("prj_web", "acme-web")] },
  "GET /v1/projects/prj_api/environments": {
    items: [environment("env_dev", "prj_api", "development"), environment("env_prod", "prj_api", "production", true)],
  },
  "GET /v1/projects/prj_web/environments": { items: [environment("env_web", "prj_web", "development")] },
  "GET /v1/secrets": {
    items: [
      secret("sec_1", "STRIPE_SECRET_KEY", "env_dev"),
      secret("sec_2", "GITHUB_TOKEN", "env_dev"),
      secret("sec_3", "DATABASE_URL", "env_dev"),
      secret("sec_4", "STRIPE_SECRET_KEY", "env_prod"),
      secret("sec_5", "DATABASE_URL", "env_prod"),
      secret("sec_6", "SENTRY_TOKEN", "env_web", "prj_web"),
    ],
  },
  "GET /v1/agent-grants": {
    items: [
      grant("agt_claude", "sec_1", { v: 2, rules: [{ effect: "approve", methods: ["POST"], paths: ["/v1/refunds"] }] }),
      grant("agt_claude", "sec_2"),
      grant("agt_codex", "sec_2"),
      grant("agt_claude", "sec_3"),
      grant("agt_codex", "sec_4", { v: 2, rules: [{ effect: "approve" }] }),
    ],
  },
};
