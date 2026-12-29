---
name: domain-model
description: What Locksmith's entities are (workspace, user, project, environment, secret, version, agent, grant, binding, MCP server, hold), what each belongs to, the rules that surprise people, and the ready-made way to create them in a Rust test, a Playwright test, a running stack or the console's sample data. Load before writing a test that needs any of them, before a change that adds or joins one, and instead of reading migrations or other tests to learn how they fit together.
---

# The domain model

Every row belongs to one workspace. The code and the tables call a workspace `org`.

```text
workspace (orgs) ─┬─ membership ─ user            owner | admin | member
                  ├─ project ─ environment ─ secret ─ version 1, 2, …
                  ├─ agent ─ grant ─→ one secret, one environment or one project
                  ├─ binding ─→ where a secret may be sent, and in which header
                  └─ MCP server ─→ the secret it signs in with
```

An agent's call goes through the gateway when all of these hold: its token is valid, no hold stops agents, a **grant**
covers the secret, and a **binding** allows that secret at that address. A grant without a binding relays nothing.

## What each one is

| Entity | Table | Is | Watch out for |
| --- | --- | --- | --- |
| Workspace | `orgs` | The account. Row-level security keeps every query inside one | Deleted by `deleted_at`, its rows stay |
| User | `users` | A person, once across workspaces | The role is on `memberships`, not here |
| Project | `projects` | Holds environments | `POST /v1/projects` also adds the default environments; a planted row has none |
| Environment | `environments` | Holds secrets; `production` is a flag, not a name | `restricted` (secrets have it too): a grant on the whole environment or project covers it only when `includes_restricted` is set |
| Secret | `secrets` | A name. Kind `standard`, `honey` (a decoy) or `dynamic` | It has no value until it has a version; a dynamic one never has versions |
| Version | `secret_versions` | One sealed value | Append-only. The API stores ciphertext and cannot open it |
| Agent | `agents` | `user` (belongs to a user), `agent_identity` (belongs to none) or `platform` | `owner_user_id` is set exactly when the kind is `user`. The name is unique in the workspace |
| Grant | `agent_grants` | What an agent may use. Mode `relay` or `delegate` (a delegate grant names one secret and a `scope`) | With no `secret_id` it covers the environment, with no `environment_id` the project, later secrets included |
| Users' access | `access_grants`, `project_members` | The same idea for users and groups | Names one user or one group, never both |
| Access request | `access_requests` | An ask for up to ten secrets of one environment, for all of it, or for an MCP server's tools up to a risk, with a reason and an end | A yes writes grants (for a server one access rule, read last) that carry its `request_id`; an agent's asks its own user first (`draft`) |
| Binding | `gateway_binding_defs` | Kind `http`, `git`, `aws`, `gcp`, `ssh` or `pg`, with a `spec` naming the secret | `http` ones: `https` origins only |
| MCP server | `mcp_servers` | An outside server agents reach through the gateway | A tool nobody has reviewed is hidden by default |
| Hold | `workspace_holds` | Stops `changes`, `agents` or `relay` | Never stops sign-in, reading, unlock or export |

- **Ids.** The API shows public ids only (`prj_…`, `sec_…`, `agt_…`; all prefixes in `src/public_id.rs`). The uuid is
  for foreign keys, agent tokens and seal keys.
- **Another workspace's row is a `404`**, the same as one that does not exist, and so is a project the user cannot open.
- **Deleting** copies the row to `deleted_rows`. A new product table needs that trigger (AGENTS.md, Data rules).
- **Changes reach a gateway in seconds, not at once.** Wait with `expect.poll`, never with a fixed delay.
- Roles are checked by permission name (`src/authz.rs`), never by role name.

Paths are in `services/control-plane`. When this page and a migration disagree, the migration is right: fix this page
in the same pull request. For columns, open the area's diagram, `docs/architecture-schema-<area>.html`.

## Create them

| Where | Use |
| --- | --- |
| Rust API test | `w.pg.make(org)` in `tests/common/entities.rs` |
| Rust API test, through the routes as a user | `w.person("alice")`, `w.as_("alice").org(org).post(…)` in `tests/common/people.rs` |
| Rust MCP server test | `workspace`, `member`, `agent`, `connect`, `rule` in `tests/common/mcp.rs` |
| Playwright test | the `workspace` and `bound` fixtures (`e2e-playwright` skill) |
| A running stack | the saved setups, then the hub's MCP tools (`run-e2e` skill, `--explore`) |
| The console without an API | sample data in `apps/web/src/console/data.ts` |

```rust
let mut m = w.pg.make(org).await;
let env = m.place("shop", "dev").await.env;      // a project and an environment
let key = m.secret(env, "PAY_KEY").await;
m.version(key, 1).await;                         // only when the test needs a stored version
let agent = m.agent("bot").await;                // or m.user_agent("laptop", alice.id)
m.grant(agent, key).await;
```

- Do not write `INSERT INTO projects`, `environments`, `secrets`, `agents` or `agent_grants` in a new test. If the
  builder lacks something, add a method to it. When you change an older test that has its own inserts, move it over.
- Planting skips permission checks, limits and audit events, so a test about creating one of these calls the route.
- **The MCP tools are not enough on their own.** The hub's tools make projects, environments and secret names. They do
  not make values, agents, grants or bindings: the saved setups and `w.call` do.
