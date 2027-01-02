use super::Code;
pub const RELAY_ATTEMPT: Code = Code::new("relay.attempt");
pub const RELAY_OUTCOME: Code = Code::new("relay.outcome");
pub const RELAY_DENIED: Code = Code::new("relay.denied");
pub const GIT_FETCH: Code = Code::new("git.fetch");
pub const GIT_PUSH: Code = Code::new("git.push");
pub const GIT_DENIED: Code = Code::new("git.denied");
/// Short-lived AWS credentials issued by the gateway (D2).
pub const AWS_CREDENTIALS_ISSUED: Code = Code::new("aws.credentials.issued");
/// A refused or failed AWS credential request (D2).
pub const AWS_CREDENTIALS_DENIED: Code = Code::new("aws.credentials.denied");
/// A Google Cloud access token handed to an agent by the gateway.
pub const GCP_CREDENTIALS_ISSUED: Code = Code::new("gcp.credentials.issued");
/// A refused or failed request for one.
pub const GCP_CREDENTIALS_DENIED: Code = Code::new("gcp.credentials.denied");
/// The gateway signed an agent's login to an SSH server (`host`, `port`).
pub const SSH_LOGIN_SIGNED: Code = Code::new("ssh.login.signed");
/// A login the gateway did not sign.
pub const SSH_LOGIN_DENIED: Code = Code::new("ssh.login.denied");
/// A refused session on the gateway's Postgres listener (D3).
pub const DB_SESSION_DENIED: Code = Code::new("db.session.denied");
/// A relayed Postgres session was established (D3).
pub const DB_SESSION_OPENED: Code = Code::new("db.session.opened");
/// A relayed Postgres session ended (D3): `reason`, duration and byte counts.
pub const DB_SESSION_CLOSED: Code = Code::new("db.session.closed");
pub const AGENT_CREATED: Code = Code::new("agent.created");
pub const AGENT_ROTATED: Code = Code::new("agent.rotated");
pub const AGENT_DELETED: Code = Code::new("agent.deleted");
pub const GRANT_CREATED: Code = Code::new("grant.created");
pub const GRANT_REVOKED: Code = Code::new("grant.revoked");
/// Limits were set on, changed on or taken off an agent or one of its grants (agent data model v2, V5).
pub const AGENT_LIMITED: Code = Code::new("agent.limited");
pub const GRANT_LIMITED: Code = Code::new("grant.limited");
/// An agent's call waits for a person's yes (agent data model v2, V6), and a person decided it, or nobody did in
/// time (`decision`).
pub const AGENT_APPROVAL_REQUESTED: Code = Code::new("agent.approval_requested");
pub const AGENT_APPROVAL_DECIDED: Code = Code::new("agent.approval_decided");
/// One of the approvals that an agent's call needs was given, and it still waits for more.
pub const AGENT_APPROVAL_GIVEN: Code = Code::new("agent.approval_given");
/// A workload identity trust policy was created or deleted (D4 task 1.3).
pub const WORKLOAD_IDENTITY_CREATED: Code = Code::new("workload_identity.created");
pub const WORKLOAD_IDENTITY_DELETED: Code = Code::new("workload_identity.deleted");
/// An external workload token was exchanged for an agent token, or refused (D4 task 3.2).
pub const WORKLOAD_IDENTITY_EXCHANGED: Code = Code::new("workload_identity.exchanged");
pub const WORKLOAD_IDENTITY_DENIED: Code = Code::new("workload_identity.denied");
/// A service account, the identity of a CI job or a server, was made, renamed, paused, resumed or deleted.
pub const SERVICE_ACCOUNT_CREATED: Code = Code::new("service_account.created");
pub const SERVICE_ACCOUNT_RENAMED: Code = Code::new("service_account.renamed");
pub const SERVICE_ACCOUNT_PAUSED: Code = Code::new("service_account.paused");
pub const SERVICE_ACCOUNT_RESUMED: Code = Code::new("service_account.resumed");
pub const SERVICE_ACCOUNT_DELETED: Code = Code::new("service_account.deleted");
/// A way for a service account to sign in was added or removed.
pub const SERVICE_ACCOUNT_TRUST_ADDED: Code = Code::new("service_account.trust_added");
pub const SERVICE_ACCOUNT_TRUST_REMOVED: Code = Code::new("service_account.trust_removed");
/// What a service account may read was given (or renewed) or taken away.
pub const SERVICE_ACCOUNT_READ_GIVEN: Code = Code::new("service_account.read_given");
pub const SERVICE_ACCOUNT_READ_REMOVED: Code = Code::new("service_account.read_removed");
/// A CI job or a server signed in as a service account, or was refused.
pub const SERVICE_ACCOUNT_SIGNED_IN: Code = Code::new("service_account.signed_in");
pub const SERVICE_ACCOUNT_SIGN_IN_REFUSED: Code = Code::new("service_account.sign_in_refused");
/// What an account may do in the management API changed: `access` is what it is now.
pub const SERVICE_ACCOUNT_ACCESS_CHANGED: Code = Code::new("service_account.access_changed");
/// A service account asked for a secret it may not read.
pub const SERVICE_ACCOUNT_READ_REFUSED: Code = Code::new("service_account.read_refused");
/// A service account was given a secret's value, sealed to its job.
pub const SECRET_READ: Code = Code::new("secret.read");
/// A user asked to export every value of the workspace, then approved or denied it with a fresh code.
pub const WORKSPACE_EXPORT_REQUESTED: Code = Code::new("workspace.export_requested");
pub const WORKSPACE_EXPORT_APPROVED: Code = Code::new("workspace.export_approved");
pub const WORKSPACE_EXPORT_DENIED: Code = Code::new("workspace.export_denied");
/// A secret's value left with an approved export, sealed to the user's command.
pub const SECRET_EXPORTED: Code = Code::new("secret.exported");
/// A human signed in (T1 task 5.1). Actor `user:<id>`.
pub const AUTH_SIGN_IN: Code = Code::new("auth.sign_in");
pub const AUTH_SIGN_OUT: Code = Code::new("auth.sign_out");
/// A verified identity was refused (e.g. unverified email); `reason` says why.
pub const AUTH_VERIFY_FAILED: Code = Code::new("auth.verify_failed");
/// A code to finish signing in was emailed to the user. Never records the code.
pub const AUTH_EMAIL_CODE_SENT: Code = Code::new("auth.email_code.sent");
/// The user entered the right code: this sign-in is proven.
pub const AUTH_EMAIL_CODE_PASSED: Code = Code::new("auth.email_code.passed");
/// The last allowed wrong code was entered: the code is used up.
pub const AUTH_EMAIL_CODE_FAILED: Code = Code::new("auth.email_code.failed");
/// The user turned asking for a code at every sign-in on or off (`enabled`).
pub const AUTH_EMAIL_CODE_SWITCHED: Code = Code::new("auth.email_code.switched");
/// The user set up an authenticator app: its codes prove a sign-in in place of a code by email.
pub const AUTH_AUTHENTICATOR_ADDED: Code = Code::new("auth.authenticator.added");
/// The user removed their authenticator app, or `locksmith sign-in-rules reset` did.
pub const AUTH_AUTHENTICATOR_REMOVED: Code = Code::new("auth.authenticator.removed");
/// The user entered a right code from their authenticator app.
pub const AUTH_AUTHENTICATOR_PASSED: Code = Code::new("auth.authenticator.passed");
/// Too many wrong codes for the authenticator app: none is taken for a while.
pub const AUTH_AUTHENTICATOR_FAILED: Code = Code::new("auth.authenticator.failed");
/// The user signed in with a recovery code, which no longer works.
pub const AUTH_RECOVERY_CODE_USED: Code = Code::new("auth.recovery_code.used");
/// The user signed in to the console from a browser that was not on their list of devices.
pub const AUTH_DEVICE_ADDED: Code = Code::new("auth.device.added");
/// The user signed out another device of theirs, or all the others (`count`: the sessions this ended).
pub const AUTH_DEVICE_SIGNED_OUT: Code = Code::new("auth.device.signed_out");
/// An owner or admin let a member sign in without a code for 24 hours (`member_id`), for a
/// member who cannot reach their email.
pub const AUTH_SIGN_IN_PASS_GIVEN: Code = Code::new("auth.sign_in_pass.given");
/// An owner or admin made a password reset link for a member (`member_id`), on a self-hosted install.
pub const AUTH_PASSWORD_RESET_LINK_MADE: Code = Code::new("auth.password_reset.link_made");
/// A user asked for a password reset link by email, and it was sent.
pub const AUTH_PASSWORD_RESET_EMAILED: Code = Code::new("auth.password_reset.emailed");
/// A user chose a new password with a reset link; their sessions at the sign-in service ended.
pub const AUTH_PASSWORD_RESET_DONE: Code = Code::new("auth.password_reset.done");
/// A new way to sign in was added to an existing user, by its verified email (`method`: `password`, `google`,
/// `github` or `other`). The user is told by email.
pub const AUTH_IDENTITY_LINKED: Code = Code::new("auth.identity_linked");
/// A signed-in user created a team org and became its owner (T6).
pub const ORG_CREATED: Code = Code::new("org.created");
/// An owner or admin renamed the org (T6). The name itself is not recorded.
pub const ORG_RENAMED: Code = Code::new("org.renamed");
/// An owner deleted the org (T6).
pub const ORG_DELETED: Code = Code::new("org.deleted");
/// An owner undid the org's deletion in time, or its only member undid their account's.
pub const ORG_RESTORED: Code = Code::new("org.restored");
/// The data of a deleted org was erased for good; only this ledger is left.
pub const ORG_ERASED: Code = Code::new("org.erased");
/// A user asked to delete their account. It is erased later unless they undo it.
pub const ACCOUNT_DELETION_REQUESTED: Code = Code::new("account.deletion_requested");
/// The user kept the account they had asked to delete.
pub const ACCOUNT_DELETION_CANCELLED: Code = Code::new("account.deletion_cancelled");
/// The account was suspended by whoever runs the service: its user is refused everywhere until it is lifted.
pub const ACCOUNT_SUSPENDED: Code = Code::new("account.suspended");
/// The account's suspension was lifted.
pub const ACCOUNT_REINSTATED: Code = Code::new("account.reinstated");
/// An owner or admin changed how people sign in to the org: `allow` (the methods it accepts)
/// and `enabled` (whether an email code is required).
pub const ORG_SIGN_IN_RULES_CHANGED: Code = Code::new("org.sign_in_rules_changed");
/// `locksmith sign-in-rules reset` on the server turned every method back on and stopped
/// requiring a code (a self-hosted install that lost its mail server).
pub const ORG_SIGN_IN_RULES_RESET: Code = Code::new("org.sign_in_rules_reset");
/// An owner or admin invited an email address (T6). Records the invite id and role, never
/// the token, the link or the address.
pub const MEMBER_INVITED: Code = Code::new("member.invited");
/// A verified user accepted an invite and joined the org (T6).
pub const INVITE_ACCEPTED: Code = Code::new("invite.accepted");
/// An open invite was revoked (T6).
pub const INVITE_REVOKED: Code = Code::new("invite.revoked");
/// A member's role changed (T6).
pub const MEMBER_ROLE_CHANGED: Code = Code::new("member.role_changed");
/// A member was removed by an owner or admin (T6).
pub const MEMBER_REMOVED: Code = Code::new("member.removed");
/// A member left the org themselves (T6).
pub const MEMBER_LEFT: Code = Code::new("member.left");
/// A remote MCP tool call (allowed, refused or failed). Records the layer, the tool name and
/// the outcome only, never the call's arguments or result.
pub const MCP_CALL: Code = Code::new("mcp.call");
/// A call through the gateway's MCP upstream proxy (change m2-mcp-gateway), recorded before it
/// is forwarded (outcome `pending`), or alone with outcome `denied` when it is refused. Records
/// the upstream's configured name, the tool, the decision and a static reason; never arguments,
/// results or the upstream credential.
pub const MCP_UPSTREAM_CALL: Code = Code::new("mcp.upstream_call");
/// How a forwarded MCP upstream call ended (`ok` or `error`), linked by `attempt_id`.
pub const MCP_UPSTREAM_OUTCOME: Code = Code::new("mcp.upstream_outcome");
/// An upstream tool call asked the agent's user a question through Smith MCP (MCP `input_required`): outcome
/// `ok` when relayed, `denied` when refused. Records the round, how many forms, links and fields it held and the
/// first link's host; never the question's words or the answers.
pub const MCP_INPUT_REQUIRED: Code = Code::new("mcp.input_required");
/// The agent's client came back with answers to a relayed question: outcome `ok` with the user's action
/// (`accept`, `decline`, `cancel`), or `denied` when the answers were refused. Never the answers.
pub const MCP_INPUT_ANSWERED: Code = Code::new("mcp.input_answered");
/// An agent loaded an upstream server's skill through Smith MCP (`skills/get`): `ok`, or `denied` when the rules
/// hide or deny it. Records the skill as `skill.<name>` in `tool`; never its content.
pub const MCP_SKILL_LOAD: Code = Code::new("mcp.skill_load");
/// An agent read one of a skill's files through Smith MCP: `ok`, `denied` (not an allowed skill's file, a file
/// that is not what its digest says, or one holding the server's credential), or `error`. Never the content.
pub const MCP_SKILL_FILE_READ: Code = Code::new("mcp.skill_file_read");
/// The gateway issued a short-lived credential to an agent (MCP
/// `issue_short_lived_credential`, decision H1-2). Records the credential's id, the secret it
/// is scoped to and its expiry, never the credential.
pub const CREDENTIAL_ISSUED: Code = Code::new("credential.issued");
/// After a hub MCP client was revoked, the control plane asked the OIDC issuer to revoke the
/// person's consent for it (m1-remote-mcp task 4.2). Outcome `ok`, or `error` when the issuer
/// call failed (the database revoke still stands). Records the layer and a static reason only.
pub const MCP_ISSUER_REVOKE: Code = Code::new("mcp.issuer_revoke");
/// A member revoked one live agent session, or all of them (T8). Target the agent and
/// `session_id` for one; target the org and `sessions_revoked` for all. Never the token.
pub const SESSION_REVOKED: Code = Code::new("session.revoked");
/// A member paused every agent of the org (T8): the gateway refuses them all until resumed.
pub const AGENTS_PAUSED: Code = Code::new("agents.paused");
/// A member resumed the org's agents (T8).
pub const AGENTS_RESUMED: Code = Code::new("agents.resumed");
/// A hold was placed on the workspace (`hold`, `stops`): the parts it names refuse work until
/// it is lifted. Targets the org. Never the hold's reason text.
pub const WORKSPACE_HELD: Code = Code::new("workspace.held");
/// A workspace hold was lifted (`hold`).
pub const WORKSPACE_RELEASED: Code = Code::new("workspace.released");
/// One agent was blocked from the console: the gateway refuses its every request until
/// `until` (`indefinite` when it lasts until someone unblocks it).
pub const AGENT_BLOCKED: Code = Code::new("agent.blocked");
/// A blocked agent was unblocked before its block ended.
pub const AGENT_UNBLOCKED: Code = Code::new("agent.unblocked");
/// An owner or admin blocked a person's agents: the gateway refuses every agent the person connected, and the
/// Connect page makes no new one for them, until the block ends. Targets the org and records `member_id`.
pub const MEMBER_AGENTS_BLOCKED: Code = Code::new("member.agents_blocked");
/// A person's agents were unblocked before the block ended: `member_id`.
pub const MEMBER_AGENTS_UNBLOCKED: Code = Code::new("member.agents_unblocked");
/// A secret was created (its name and description only; a value is a version). Targets the secret and records
/// `project_id` and `environment_id`; never its name.
pub const SECRET_CREATED: Code = Code::new("secret.created");
/// A secret got another name, which breaks whatever reads the old one. Targets the secret and records `project_id`
/// and `environment_id`; never the old or the new name.
pub const SECRET_RENAMED: Code = Code::new("secret.renamed");
/// A new version of a secret's value was saved: sealed in the person's browser from the console (T7), or sent to
/// the API and encrypted there. Targets the secret and records the version number; never the value or its
/// ciphertext.
pub const SECRET_VERSION_CREATED: Code = Code::new("secret.version_created");
/// A secret was deleted (with all its versions). Targets the secret and records `project_id` and
/// `environment_id`; never its name or value.
pub const SECRET_DELETED: Code = Code::new("secret.deleted");
/// A change to a secret waits for approval. Targets the secret and records `request_id` and `change`
/// (`value`, `restore`, `rename` or `delete`); never a name or anything of the value.
pub const SECRET_CHANGE_REQUESTED: Code = Code::new("secret.change_requested");
/// A waiting change was decided or closed: as above, with `decision` (`approved`, `denied`, `withdrawn`, `expired` or
/// `outdated`). An approved change also writes its own event, in the name of the user who asked.
pub const SECRET_CHANGE_DECIDED: Code = Code::new("secret.change_decided");
/// One of the approvals that a waiting change needs was given: as above, with `decision` (`next_step` when other users
/// approve next, `more_needed`, or `last`, which `secret.change_decided` follows). Written by a paid build.
pub const SECRET_CHANGE_APPROVAL_GIVEN: Code = Code::new("secret.change_approval_given");
/// The user who asked for a change applied it without the approvals it needs, in an emergency. `secret.change_decided`
/// follows. Never the reason they gave: the change keeps it. Written by a paid build.
pub const SECRET_CHANGE_BYPASSED: Code = Code::new("secret.change_bypassed");
/// A user or an agent asked for access: `request_id`, `project_id`, `environment_id`, `member_id` (who it is for)
/// and `agent_id` (when an agent asked). Never a name or the reason they gave: the request keeps them.
pub const ACCESS_REQUEST_OPENED: Code = Code::new("access_request.opened");
/// An agent's user sent its request on to whoever may give the access: as above.
pub const ACCESS_REQUEST_SENT: Code = Code::new("access_request.sent");
/// A request was decided or closed: as above, with `decision` (`approved`, `denied`, `withdrawn` or `expired`). An
/// approved one also records `basis`, why that user was allowed to say yes, and `expires_at`; the grants it made
/// write their own events with the same `request_id`.
pub const ACCESS_REQUEST_DECIDED: Code = Code::new("access_request.decided");
/// The access a request gave was ended before its time: as above.
pub const ACCESS_REQUEST_ENDED: Code = Code::new("access_request.ended");
/// The gateway refused an agent's request because the org's agents are paused (T8). Targets the agent;
/// `reason` names the refusal. Never the token or anything of the request.
pub const AGENT_REFUSED: Code = Code::new("agent.refused");
/// An owner changed the org's notification rules or turned email alerts on or off (N1).
pub const NOTIFICATION_RULES_CHANGED: Code = Code::new("notification.rules_changed");
/// A notification could not be delivered after its retries (N1 decision 7): `channel` and a
/// static `reason` only, never the address or the provider's answer.
pub const NOTIFICATION_DELIVERY_FAILED: Code = Code::new("notification.delivery_failed");
/// An owner or admin created, renamed or deleted a group (Team: groups and project roles). Targets the org
/// and records `group_id`; never the group's name.
pub const GROUP_CREATED: Code = Code::new("group.created");
pub const GROUP_CHANGED: Code = Code::new("group.changed");
pub const GROUP_DELETED: Code = Code::new("group.deleted");
/// An owner or admin created, changed or deleted a custom role (a paid build has them). Targets the org and
/// records `role_id` and the permissions; never the role's name.
pub const ROLE_CREATED: Code = Code::new("role.created");
pub const ROLE_CHANGED: Code = Code::new("role.changed");
pub const ROLE_DELETED: Code = Code::new("role.deleted");
/// A member got a custom role, another one, or lost it: `member_id`, `role_id` and `change` (`given`, `changed`
/// or `removed`).
pub const MEMBER_CUSTOM_ROLE_CHANGED: Code = Code::new("member.custom_role_changed");
/// A user asked for a change that needs a permission they do not hold: `permission`, its key. Targets the org;
/// nothing of the request. Not more than a few dozen for one user in a few minutes.
pub const MEMBER_PERMISSION_REFUSED: Code = Code::new("member.permission_refused");
/// A member was added to or removed from a group: `group_id` and `member_id`.
pub const GROUP_MEMBER_ADDED: Code = Code::new("group.member_added");
pub const GROUP_MEMBER_REMOVED: Code = Code::new("group.member_removed");
/// A member or a group was given a role on a project, or lost it: `project_id`, `member_id` or
/// `group_id`, and `role` (`admin`, `developer`, `viewer`).
pub const PROJECT_ROLE_SET: Code = Code::new("project_role.set");
pub const PROJECT_ROLE_REMOVED: Code = Code::new("project_role.removed");
/// A project was created (its default environments each get `environment.created`). Targets
/// the org and records `project_id`; never its name.
pub const PROJECT_CREATED: Code = Code::new("project.created");
/// A project admin renamed a project. Targets the org and records `project_id`; never the
/// old or the new name.
pub const PROJECT_RENAMED: Code = Code::new("project.renamed");
/// A project was deleted with its environments. Targets the org and records `project_id`; never its name.
pub const PROJECT_DELETED: Code = Code::new("project.deleted");
/// Someone previewed restoring a project to an earlier moment (point-in-time recovery). Targets the org and records
/// `project_id`, `restore_at` and `changes`; never a name or a value.
pub const PROJECT_RESTORE_PREVIEWED: Code = Code::new("project.restore_previewed");
/// A project was restored to an earlier moment. Targets the org and records `project_id`, `restore_id`,
/// `restore_at` and `changes`; each change it made is its own event with `restore_id`.
pub const PROJECT_RESTORED: Code = Code::new("project.restored");
/// An environment was created, changed (renamed, or tagged or untagged production) or deleted. Targets the org
/// and records `project_id` and `environment_id`, and `production` (`on` or `off`) when the tag is set or
/// changed; never the environment's name.
pub const ENVIRONMENT_CREATED: Code = Code::new("environment.created");
pub const ENVIRONMENT_CHANGED: Code = Code::new("environment.changed");
pub const ENVIRONMENT_DELETED: Code = Code::new("environment.deleted");
/// A member created, changed or deleted one of the org's gateway bindings (GW-1): which secret may go to
/// which upstream. Targets the org and records `binding_id`, `binding_kind` and `secret_id`; never the
/// binding's origin, header template or rules.
pub const BINDING_CREATED: Code = Code::new("binding.created");
pub const BINDING_UPDATED: Code = Code::new("binding.updated");
pub const BINDING_DELETED: Code = Code::new("binding.deleted");
/// A user tested a database's saved user: the gateway signed in once. Records `binding_id` and `secret_id`, and
/// `reason` when it did not get in; never the user's name or what it may do.
pub const BINDING_TESTED: Code = Code::new("binding.tested");
/// The shared gateway pinned a secret that had no binding to the first host an agent relayed it to (GW-2).
/// The actor is the agent; records `binding_id`, `binding_kind`, `secret_id` and `host`, never the template.
pub const BINDING_PINNED: Code = Code::new("binding.pinned");
/// An owner turned one of the workspace's built-in policies on or off (GP-1 to GP-7). Targets the org and
/// records `policy` (its key) and `enabled` (`on` or `off`).
pub const POLICY_CHANGED: Code = Code::new("policy.changed");
/// Production access was given on a project to a member or a group, or removed (GP-2): `project_id`, and
/// `member_id` or `group_id`; `expires_at` when it ends by itself. Never the reason text.
pub const PRODUCTION_ACCESS_GIVEN: Code = Code::new("production_access.given");
pub const PRODUCTION_ACCESS_REMOVED: Code = Code::new("production_access.removed");
/// A key or a whole environment was given to a member or a group (PK-1 to PK-7), changed (its expiry or
/// whether it writes) or removed. Targets the grant and records `project_id`, `environment_id`, `secret_id`
/// for one key, `member_id` or `group_id`, `mode` (`use` or `use_and_write`) and `expires_at` when it ends by
/// itself. Never the reason text.
pub const ACCESS_GRANT_GIVEN: Code = Code::new("access_grant.given");
pub const ACCESS_GRANT_CHANGED: Code = Code::new("access_grant.changed");
pub const ACCESS_GRANT_REMOVED: Code = Code::new("access_grant.removed");
/// A secret or a whole environment was restricted or opened again (PK-3): `project_id`, `environment_id`,
/// `secret_id` for one secret, and `enabled` (`on` restricted, `off` not).
pub const RESTRICTION_CHANGED: Code = Code::new("restriction.changed");
/// A share link was made (secret sharing), opened by whoever holds it, or revoked. Records `share_id`, and for
/// a saved secret `project_id`, `environment_id`, `secret_id` and `version`; `expires_at` on creation. Never
/// the label, the link, its key or the value.
pub const SHARE_CREATED: Code = Code::new("share.created");
pub const SHARE_OPENED: Code = Code::new("share.opened");
pub const SHARE_REVOKED: Code = Code::new("share.revoked");
/// A Kubernetes cluster that pulls an environment's secrets was added or removed: `project_id`, `environment_id`
/// and `cluster_id`. Never its name or token.
pub const KUBERNETES_CLUSTER_ADDED: Code = Code::new("kubernetes.cluster_added");
pub const KUBERNETES_CLUSTER_REMOVED: Code = Code::new("kubernetes.cluster_removed");
/// A cluster got a secret version for the first time: the ids above, `secret_id` and `version`. Never the value.
pub const KUBERNETES_DELIVERED: Code = Code::new("kubernetes.delivered");
/// Secret scanning: a repository was added or removed, a user closed or reopened a finding, the settings changed.
pub const SCAN_SOURCE_ADDED: Code = Code::new("scan.source_added");
pub const SCAN_SOURCE_REMOVED: Code = Code::new("scan.source_removed");
pub const SCAN_FINDING_DECIDED: Code = Code::new("scan.finding_decided");
pub const SCAN_SETTINGS_CHANGED: Code = Code::new("scan.settings_changed");
/// A key a scan found is the current value of a stored secret. Targets the secret and records `scan_source_id`,
/// `finding_id`, `project_id`, `environment_id`, `secret_id` and `version`. Never where it is.
pub const SCAN_STORED_SECRET_FOUND: Code = Code::new("scan.stored_secret_found");
/// A connection to another system (secrets-provider integrations) was added, changed or removed. Targets the
/// org and records `project_id`, `connection_id` and `provider`; never a sign-in value or the secrets it names.
pub const INTEGRATION_CONNECTION_CREATED: Code = Code::new("integration.connection_created");
pub const INTEGRATION_CONNECTION_CHANGED: Code = Code::new("integration.connection_changed");
pub const INTEGRATION_CONNECTION_DELETED: Code = Code::new("integration.connection_deleted");
/// A connection was shared with another project of the workspace, or stopped being shared: `project_id` is the
/// project it was shared with (or taken from), `connection_id` and `provider` as above.
pub const INTEGRATION_CONNECTION_SHARED: Code = Code::new("integration.connection_shared");
pub const INTEGRATION_CONNECTION_UNSHARED: Code = Code::new("integration.connection_unshared");
/// A sync of an environment to another system was added, changed or removed: `project_id`, `environment_id`,
/// `connection_id`, `sync_id` and `provider`.
/// An owner or admin started making the install's own GitHub App (GitHub's manifest flow). Targets the org and
/// records nothing else; never the app's key or secrets, which the API never sees.
pub const GITHUB_APP_SETUP: Code = Code::new("integration.github_app_setup_started");
pub const INTEGRATION_SYNC_CREATED: Code = Code::new("integration.sync_created");
pub const INTEGRATION_SYNC_CHANGED: Code = Code::new("integration.sync_changed");
pub const INTEGRATION_SYNC_DELETED: Code = Code::new("integration.sync_deleted");
/// A sync ran (outcome `ok` or `error`): the ids above, the counts written (`created`, `updated`, `deleted`,
/// `failed`) and, when it failed, `reason`. Never a key name or a value.
pub const INTEGRATION_SYNC_RAN: Code = Code::new("integration.sync_ran");
/// A person imported a sync's keys from the other system into its environment (outcome `ok` or `error`): the ids
/// above, the counts (`created`, `updated`, `failed`) and, when it failed, `reason`. Each value stored also has
/// its own `secret.created` and `secret.version_created`. Never a key name or a value.
pub const INTEGRATION_SYNC_IMPORTED: Code = Code::new("integration.sync_imported");
/// A sync failed and Locksmith will not try it again on its own (outcome `error`): the ids above, the provider
/// and `reason`. Written once until a run works again, so the workspace's owners and admins are told once.
pub const INTEGRATION_SYNC_FAILING: Code = Code::new("integration.sync_failing");
/// A sync wrote one secret's value to another system (security review 2026-12-11, M2). Targets the secret;
/// records the version sent, `change` (`created` or `updated` there), the sync's ids, the provider and the `host`
/// written to. Never the key's name or its value.
pub const SECRET_SYNCED: Code = Code::new("secret.synced");
/// Security watch: a decoy secret was made (its template in `reason`; never its value).
pub const DECOY_CREATED: Code = Code::new("decoy.created");
/// Security watch: someone or something reached for a decoy secret. Always refused.
pub const HONEY_TRIGGERED: Code = Code::new("honey.triggered");
/// Security watch: a detection found a pattern in the ledger (`rule`, `count`, `window_minutes`).
pub const SECURITY_ALERT: Code = Code::new("security.alert");
/// Security watch: a detection's threshold, window or switch changed (`rule`).
pub const SECURITY_RULES_CHANGED: Code = Code::new("security.rules_changed");
/// Security watch: a signed security hook was added or removed (`hook`: its name).
pub const SECURITY_HOOK_ADDED: Code = Code::new("security.hook_added");
pub const SECURITY_HOOK_REMOVED: Code = Code::new("security.hook_removed");
/// Security watch: an automatic response blocked an agent and ended its sessions (`rule`,
/// `sessions_revoked`).
pub const AGENT_QUARANTINED: Code = Code::new("agent.quarantined");
/// A key in the key management service (KMS) was created, changed (description, rotation schedule, state
/// or the oldest version still usable), given a new version, scheduled for deletion or had its deletion
/// cancelled. Targets the org and records `project_id`, `kms_key_id`, `spec`, `version` where one is
/// meant, and `state` for a change of state. Never key material.
pub const KMS_KEY_CREATED: Code = Code::new("kms.key_created");
pub const KMS_KEY_CHANGED: Code = Code::new("kms.key_changed");
pub const KMS_KEY_ROTATED: Code = Code::new("kms.key_rotated");
pub const KMS_KEY_DELETION_SCHEDULED: Code = Code::new("kms.key_deletion_scheduled");
pub const KMS_KEY_DELETION_CANCELLED: Code = Code::new("kms.key_deletion_cancelled");
/// The workspace's KMS defaults changed: `rotation_days` a new key starts with (0: by hand only) and `days` a
/// scheduled deletion waits. Targets the org.
pub const KMS_DEFAULTS_CHANGED: Code = Code::new("kms.defaults_changed");
/// An agent was given a key, its grant changed or removed: `project_id`, `kms_key_id`, `kms_grant_id`,
/// `agent_id`, `operations` and `expires_at` when it ends by itself.
pub const KMS_GRANT_GIVEN: Code = Code::new("kms.grant_given");
pub const KMS_GRANT_CHANGED: Code = Code::new("kms.grant_changed");
pub const KMS_GRANT_REMOVED: Code = Code::new("kms.grant_removed");
/// An agent used a key through the gateway (outcome `ok`, `denied` or `error`): `kms_key_id`, `operation`,
/// `version` when one was used and `reason` when refused. Never the data, the context or a key.
pub const KMS_USED: Code = Code::new("kms.used");
/// An MCP server was connected, changed (its name, URL, credential, ceiling or on/off) or removed. Targets the
/// org and records `server_id` and `secret_id` when it has one; never its URL, header or template.
pub const MCP_SERVER_ADDED: Code = Code::new("mcp.server_added");
/// A person authorized an app on the hub MCP (Authorize page; again, to add access), changed what it may do, or
/// removed it (they or an owner or admin). Targets the org and records `connection_id`; never a token or code.
pub const MCP_CONNECTION_AUTHORIZED: Code = Code::new("mcp.connection_authorized");
pub const MCP_CONNECTION_CHANGED: Code = Code::new("mcp.connection_changed");
pub const MCP_CONNECTION_REMOVED: Code = Code::new("mcp.connection_removed");
/// A hub app's refresh token was used again after it was replaced, so a copy may be in someone else's hands: every
/// token of that sign-in was revoked, and the app must be authorized again. Targets the org and records
/// `connection_id`; never a token.
pub const MCP_CONNECTION_TOKEN_REUSED: Code = Code::new("mcp.connection_token_reused");
/// An owner or admin changed the workspace's limits on what authorized hub apps may have (paid
/// `mcp_app_limits`). Targets the org; the limits themselves are on the page, not in the event.
pub const MCP_LIMITS_CHANGED: Code = Code::new("mcp.limits_changed");
/// A change by an authorized hub app waited for approval (`held`), and a person approved or denied it (paid
/// `mcp_change_approvals`). Targets the org and records the approval (`hap_`) as `request_id`, plus `connection_id`
/// and `tool`; never the call's arguments.
pub const MCP_CALL_HELD: Code = Code::new("mcp.call_held");
pub const MCP_CALL_APPROVED: Code = Code::new("mcp.call_approved");
pub const MCP_CALL_DENIED: Code = Code::new("mcp.call_denied");
/// Such a change ended with no decision: nobody answered in time, or its app was disconnected. As `mcp.call_held`.
pub const MCP_CALL_EXPIRED: Code = Code::new("mcp.call_expired");
pub const MCP_SERVER_CHANGED: Code = Code::new("mcp.server_changed");
pub const MCP_SERVER_REMOVED: Code = Code::new("mcp.server_removed");
/// A user signed in to an MCP server with an account of theirs, or disconnected one: the server's id only, never
/// the account's name.
pub const MCP_ACCOUNT_CONNECTED: Code = Code::new("mcp.account_connected");
pub const MCP_ACCOUNT_REMOVED: Code = Code::new("mcp.account_removed");
/// The gateway tried an MCP server with its credential before it was saved (Connect) or to check it: outcome
/// `ok` or `error`, `secret_id` when the credential has one, `server_id` once saved, and `reason` (the gateway's
/// fixed slug) when it failed. Never the URL, header or template.
pub const MCP_SERVER_CHECKED: Code = Code::new("mcp.server_checked");
/// An MCP server stopped working for a reason someone must fix: `server_id` and `reason` (`secret_deleted`, with
/// `secret_id`, when the secret it signed in with was deleted; `disconnected` when agents with access kept failing to reach it; the
/// server's page says what the last check found). Owners and admins are told.
pub const MCP_SERVER_NEEDS_ATTENTION: Code = Code::new("mcp.server_needs_attention");
/// A disconnected MCP server works again: `server_id`. Owners and admins are told in the inbox.
pub const MCP_SERVER_RECONNECTED: Code = Code::new("mcp.server_reconnected");
/// An admin or steward set a tool's risk: `server_id`, `tool` and `risk`.
pub const MCP_TOOL_REVIEWED: Code = Code::new("mcp.tool_reviewed");
/// An access rule was added or removed: `server_id`, `rule_id`, `subject` (its kind), the subject's id
/// (`member_id`, `group_id`, `project_id` or `agent_id`), `effect` and `expires_at` when it ends by itself.
/// Never the reason text or the tool names.
pub const MCP_RULE_ADDED: Code = Code::new("mcp.rule_added");
pub const MCP_RULE_REMOVED: Code = Code::new("mcp.rule_removed");
/// A server's steward group was set or cleared (Enterprise): `server_id`, and `group_id` when set.
pub const MCP_STEWARD_CHANGED: Code = Code::new("mcp.steward_changed");
/// A member asked for a server or for access, or the ask was decided (approved, denied, withdrawn or expired,
/// in `decision`) (Enterprise): `request_id`, `server_id` and, when approval wrote one, `rule_id`. Never the
/// reason or the note.
pub const MCP_REQUEST_OPENED: Code = Code::new("mcp.request_opened");
pub const MCP_REQUEST_DECIDED: Code = Code::new("mcp.request_decided");
/// An agent's sign-in by an MCP client ends soon (`agent_id` as target, `days_left`): written once per sign-in,
/// 7 days before it ends, and told to the agent's person.
pub const AGENT_SIGN_IN_ENDING: Code = Code::new("agent.sign_in_ending");
/// An owner or admin changed how long an MCP client's agent sign-in lasts (`days`).
pub const ORG_AGENT_SIGN_IN_CHANGED: Code = Code::new("org.agent_sign_in_changed");
/// An owner or admin changed after how many idle days an MCP client's agent sign-in ends (`days`, 0: off).
pub const ORG_AGENT_IDLE_CHANGED: Code = Code::new("org.agent_idle_changed");
/// An owner or admin decided whether agent hooks stay on in every member's desktop app (`enabled`).
pub const ORG_AGENT_HOOKS_CHANGED: Code = Code::new("org.agent_hooks_changed");
/// An API key was made, for a user or, when the target is one, a service account (`api_key_id`, `expires_at`).
pub const API_KEY_CREATED: Code = Code::new("api_key.created");
/// A user replaced their API key (`api_key_id`) with a new one (`new_api_key_id`).
pub const API_KEY_REPLACED: Code = Code::new("api_key.replaced");
/// A user's (`member_id`) API key was revoked by them, or by whoever manages keys.
pub const API_KEY_REVOKED: Code = Code::new("api_key.revoked");
/// Somebody who found a user's (`member_id`) API key ended it.
pub const API_KEY_REPORTED: Code = Code::new("api_key.reported");
/// Whether users may have API keys (`enabled`) and the longest a new one lasts (`days`) changed.
pub const API_KEY_SETTINGS_CHANGED: Code = Code::new("api_key.settings_changed");
/// A key now ends sooner, because the workspace's longest expiration became shorter.
pub const API_KEY_SHORTENED: Code = Code::new("api_key.shortened");
/// An API key ends in `days_left` days: a user's (`member_id`) or a service account's (the target).
pub const API_KEY_ENDING: Code = Code::new("api_key.ending");
/// An owner or admin changed how long an agent identity's enrollment secret lasts (`days`).
pub const ORG_CREDENTIAL_DAYS_CHANGED: Code = Code::new("org.credential_days_changed");

/// A certificate authority was made (`ca_id`, `algorithm`, `parent_id` for an intermediate), took the
/// certificate an outside root signed for it, or was turned off. Never a key.
pub const CERTIFICATE_AUTHORITY_CREATED: Code = Code::new("certificate_authority.created");
pub const CERTIFICATE_AUTHORITY_ACTIVATED: Code = Code::new("certificate_authority.activated");
pub const CERTIFICATE_AUTHORITY_DISABLED: Code = Code::new("certificate_authority.disabled");
/// A certificate was issued (`ca_id`, `certificate_id`, `serial`, `algorithm` of its key) or revoked
/// (`reason`).
pub const CERTIFICATE_ISSUED: Code = Code::new("certificate.issued");
pub const CERTIFICATE_REVOKED: Code = Code::new("certificate.revoked");
/// A certificate or an authority comes to the end of its validity soon (`certificate_id` or `ca_id`,
/// `days_left`): the expiry alerts of a paid plan write it once for each threshold it crosses.
pub const CERTIFICATE_EXPIRING: Code = Code::new("certificate.expiring");
/// Audit streaming: a destination that receives the ledger was added, changed (its address, credential, or
/// switched on or off) or removed. Targets the org and records `stream_id`, `host` and `secret_id` (the
/// credential it sends with). Never the credential's value.
pub const AUDIT_STREAM_ADDED: Code = Code::new("audit_stream.added");
pub const AUDIT_STREAM_CHANGED: Code = Code::new("audit_stream.changed");
pub const AUDIT_STREAM_REMOVED: Code = Code::new("audit_stream.removed");
/// Audit streaming: one batch of ledger lines reached a destination, sent with its credential. Targets the
/// credential's secret and records `stream_id`, `host`, `from_seq`, `to_seq` and `status`. It is streamed like any
/// other line, but never starts a batch: a sender stays idle while every new line is `audit_stream.sent`, so an
/// idle workspace sends nothing and destinations never feed each other.
pub const AUDIT_STREAM_SENT: Code = Code::new("audit_stream.sent");
/// Audit streaming: a destination has refused or missed every batch for an hour (`stream_id`, `host`,
/// `status` when it answered); it is retried until it is paused.
pub const AUDIT_STREAM_FAILING: Code = Code::new("audit_stream.failing");
/// Audit streaming: a destination failed for a week and was paused, or took batches again after failing
/// (`stream_id`, `host`). A paused one resumes from where it stopped.
pub const AUDIT_STREAM_PAUSED: Code = Code::new("audit_stream.paused");
pub const AUDIT_STREAM_RECOVERED: Code = Code::new("audit_stream.recovered");
/// A chat channel that gets the workspace's alerts was connected, changed (`change`: `events`, `paused`, `resumed`
/// or `reconnected`), removed, or sent a test message. Targets the org and records `channel_id` and `channel` (the
/// app: `slack` or `teams`); never the channel's name or its address.
pub const NOTIFICATION_CHANNEL_ADDED: Code = Code::new("notification_channel.added");
pub const NOTIFICATION_CHANNEL_CHANGED: Code = Code::new("notification_channel.changed");
pub const NOTIFICATION_CHANNEL_REMOVED: Code = Code::new("notification_channel.removed");
pub const NOTIFICATION_CHANNEL_TESTED: Code = Code::new("notification_channel.tested");
/// Alerts no longer reach a chat channel (`channel_id`, `channel` and `reason`, a static code), written once until
/// one gets through again. A channel that failed for a week is paused.
pub const NOTIFICATION_CHANNEL_FAILING: Code = Code::new("notification_channel.failing");
pub const NOTIFICATION_CHANNEL_PAUSED: Code = Code::new("notification_channel.paused");
pub const NOTIFICATION_CHANNEL_RECOVERED: Code = Code::new("notification_channel.recovered");
/// A dynamic secret (one whose credential is made when it is used) was set up, changed or deleted. Targets the
/// secret and records `project_id` and `environment_id`; never the connection it uses.
pub const DYNAMIC_SECRET_CREATED: Code = Code::new("dynamic_secret.created");
pub const DYNAMIC_SECRET_CHANGED: Code = Code::new("dynamic_secret.changed");
pub const DYNAMIC_SECRET_DELETED: Code = Code::new("dynamic_secret.deleted");
/// A dynamic secret's credential was made for an agent. The actor is the agent; targets the secret and records
/// `lease_id`, `session_id` and `expires_at`. Never the credential.
pub const LEASE_STARTED: Code = Code::new("lease.started");
/// That credential is confirmed removed: `lease_id` and `reason` (why it ended).
pub const LEASE_ENDED: Code = Code::new("lease.ended");
/// That credential could not be removed after several tries, and removing it is still tried: `lease_id` and
/// `reason` (a short error code).
pub const LEASE_CLEANUP_FAILED: Code = Code::new("lease.cleanup_failed");
/// A schedule that replaces a stored secret, or reminds of it, was set up, changed or deleted. Rotation events
/// target the first secret the rotation writes and record `rotation_id`, `project_id` and `environment_id`; never
/// a value.
pub const ROTATION_CREATED: Code = Code::new("rotation.created");
pub const ROTATION_CHANGED: Code = Code::new("rotation.changed");
pub const ROTATION_DELETED: Code = Code::new("rotation.deleted");
/// A new value was made, tested and saved as the secret's next version (`version`). The old one still works.
pub const ROTATION_SUCCEEDED: Code = Code::new("rotation.succeeded");
/// A rotation gave up (`reason`, a static code). The secret keeps the value it had.
pub const ROTATION_FAILED: Code = Code::new("rotation.failed");
/// The value a rotation replaced no longer works at its provider.
pub const ROTATION_OLD_VALUE_ENDED: Code = Code::new("rotation.old_value_ended");
/// The replaced value was due to end and still works (`reason`: `in_use`, `sync_failing`, `changed` or a
/// provider's error).
pub const ROTATION_OLD_VALUE_KEPT: Code = Code::new("rotation.old_value_kept");
/// A secret with a reminder is due to be replaced by hand.
pub const ROTATION_DUE: Code = Code::new("rotation.due");
/// Diagnostics: an owner or admin exported operational logs from the Diagnostics page or the export API.
/// Targets the org and records `format`, the time range (`from_time` and `to_time`, Unix seconds), `records`,
/// `bytes` and `redacted` (values the export's second redaction scan changed). Never a log line.
pub const DIAGNOSTICS_LOGS_EXPORTED: Code = Code::new("diagnostics.logs_exported");
/// Diagnostics: an owner or admin read operational logs on the Diagnostics page or through the search API.
/// Targets the org and records `records` (events in the first page read). Written at most once every ten
/// minutes per person and API process, so paging through the logs is one event. Never a log line.
pub const DIAGNOSTICS_LOGS_VIEWED: Code = Code::new("diagnostics.logs_viewed");

/// Every code in this module: the allow-list a request string is checked against.
pub const ALL: &[Code] = &[
    RELAY_ATTEMPT,
    RELAY_OUTCOME,
    RELAY_DENIED,
    GIT_FETCH,
    GIT_PUSH,
    GIT_DENIED,
    AWS_CREDENTIALS_ISSUED,
    AWS_CREDENTIALS_DENIED,
    GCP_CREDENTIALS_ISSUED,
    GCP_CREDENTIALS_DENIED,
    SSH_LOGIN_SIGNED,
    SSH_LOGIN_DENIED,
    DB_SESSION_DENIED,
    DB_SESSION_OPENED,
    DB_SESSION_CLOSED,
    AGENT_CREATED,
    AGENT_ROTATED,
    AGENT_DELETED,
    GRANT_CREATED,
    GRANT_REVOKED,
    AGENT_LIMITED,
    GRANT_LIMITED,
    AGENT_APPROVAL_REQUESTED,
    AGENT_APPROVAL_DECIDED,
    AGENT_APPROVAL_GIVEN,
    WORKLOAD_IDENTITY_CREATED,
    WORKLOAD_IDENTITY_DELETED,
    WORKLOAD_IDENTITY_EXCHANGED,
    WORKLOAD_IDENTITY_DENIED,
    AUTH_SIGN_IN,
    AUTH_SIGN_OUT,
    AUTH_VERIFY_FAILED,
    AUTH_EMAIL_CODE_SENT,
    AUTH_EMAIL_CODE_PASSED,
    AUTH_EMAIL_CODE_FAILED,
    AUTH_EMAIL_CODE_SWITCHED,
    AUTH_AUTHENTICATOR_ADDED,
    AUTH_AUTHENTICATOR_REMOVED,
    AUTH_AUTHENTICATOR_PASSED,
    AUTH_AUTHENTICATOR_FAILED,
    AUTH_RECOVERY_CODE_USED,
    AUTH_DEVICE_ADDED,
    AUTH_DEVICE_SIGNED_OUT,
    AUTH_SIGN_IN_PASS_GIVEN,
    AUTH_PASSWORD_RESET_LINK_MADE,
    AUTH_PASSWORD_RESET_EMAILED,
    AUTH_PASSWORD_RESET_DONE,
    AUTH_IDENTITY_LINKED,
    ORG_CREATED,
    ORG_RENAMED,
    ORG_DELETED,
    ORG_RESTORED,
    ORG_ERASED,
    ACCOUNT_DELETION_REQUESTED,
    ACCOUNT_DELETION_CANCELLED,
    ACCOUNT_SUSPENDED,
    ACCOUNT_REINSTATED,
    ORG_SIGN_IN_RULES_CHANGED,
    ORG_SIGN_IN_RULES_RESET,
    MEMBER_INVITED,
    INVITE_ACCEPTED,
    INVITE_REVOKED,
    MEMBER_ROLE_CHANGED,
    MEMBER_REMOVED,
    MEMBER_LEFT,
    MCP_CALL,
    MCP_UPSTREAM_CALL,
    MCP_UPSTREAM_OUTCOME,
    MCP_INPUT_REQUIRED,
    MCP_INPUT_ANSWERED,
    MCP_SKILL_LOAD,
    MCP_SKILL_FILE_READ,
    CREDENTIAL_ISSUED,
    MCP_ISSUER_REVOKE,
    SESSION_REVOKED,
    AGENTS_PAUSED,
    AGENTS_RESUMED,
    WORKSPACE_HELD,
    WORKSPACE_RELEASED,
    AGENT_BLOCKED,
    AGENT_UNBLOCKED,
    MEMBER_AGENTS_BLOCKED,
    MEMBER_AGENTS_UNBLOCKED,
    SECRET_CREATED,
    SECRET_VERSION_CREATED,
    SECRET_DELETED,
    SECRET_RENAMED,
    SECRET_CHANGE_REQUESTED,
    SECRET_CHANGE_DECIDED,
    SECRET_CHANGE_APPROVAL_GIVEN,
    SECRET_CHANGE_BYPASSED,
    ACCESS_REQUEST_OPENED,
    ACCESS_REQUEST_SENT,
    ACCESS_REQUEST_DECIDED,
    ACCESS_REQUEST_ENDED,
    AGENT_REFUSED,
    NOTIFICATION_RULES_CHANGED,
    NOTIFICATION_DELIVERY_FAILED,
    GROUP_CREATED,
    GROUP_CHANGED,
    GROUP_DELETED,
    ROLE_CREATED,
    ROLE_CHANGED,
    ROLE_DELETED,
    MEMBER_CUSTOM_ROLE_CHANGED,
    MEMBER_PERMISSION_REFUSED,
    GROUP_MEMBER_ADDED,
    GROUP_MEMBER_REMOVED,
    PROJECT_ROLE_SET,
    PROJECT_ROLE_REMOVED,
    PROJECT_CREATED,
    PROJECT_RENAMED,
    PROJECT_DELETED,
    PROJECT_RESTORE_PREVIEWED,
    PROJECT_RESTORED,
    ENVIRONMENT_CREATED,
    ENVIRONMENT_CHANGED,
    ENVIRONMENT_DELETED,
    BINDING_CREATED,
    BINDING_UPDATED,
    BINDING_DELETED,
    BINDING_PINNED,
    BINDING_TESTED,
    POLICY_CHANGED,
    PRODUCTION_ACCESS_GIVEN,
    PRODUCTION_ACCESS_REMOVED,
    ACCESS_GRANT_GIVEN,
    ACCESS_GRANT_CHANGED,
    ACCESS_GRANT_REMOVED,
    RESTRICTION_CHANGED,
    SHARE_CREATED,
    SHARE_OPENED,
    SHARE_REVOKED,
    SERVICE_ACCOUNT_CREATED,
    SERVICE_ACCOUNT_RENAMED,
    SERVICE_ACCOUNT_PAUSED,
    SERVICE_ACCOUNT_RESUMED,
    SERVICE_ACCOUNT_DELETED,
    SERVICE_ACCOUNT_TRUST_ADDED,
    SERVICE_ACCOUNT_TRUST_REMOVED,
    SERVICE_ACCOUNT_READ_GIVEN,
    SERVICE_ACCOUNT_READ_REMOVED,
    SERVICE_ACCOUNT_SIGNED_IN,
    SERVICE_ACCOUNT_SIGN_IN_REFUSED,
    SERVICE_ACCOUNT_ACCESS_CHANGED,
    SERVICE_ACCOUNT_READ_REFUSED,
    SECRET_READ,
    WORKSPACE_EXPORT_REQUESTED,
    WORKSPACE_EXPORT_APPROVED,
    WORKSPACE_EXPORT_DENIED,
    SECRET_EXPORTED,
    KUBERNETES_CLUSTER_ADDED,
    KUBERNETES_CLUSTER_REMOVED,
    KUBERNETES_DELIVERED,
    SCAN_SOURCE_ADDED,
    SCAN_SOURCE_REMOVED,
    SCAN_FINDING_DECIDED,
    SCAN_SETTINGS_CHANGED,
    SCAN_STORED_SECRET_FOUND,
    INTEGRATION_CONNECTION_CREATED,
    INTEGRATION_CONNECTION_CHANGED,
    INTEGRATION_CONNECTION_DELETED,
    INTEGRATION_CONNECTION_SHARED,
    INTEGRATION_CONNECTION_UNSHARED,
    GITHUB_APP_SETUP,
    INTEGRATION_SYNC_CREATED,
    INTEGRATION_SYNC_CHANGED,
    INTEGRATION_SYNC_DELETED,
    INTEGRATION_SYNC_RAN,
    INTEGRATION_SYNC_IMPORTED,
    INTEGRATION_SYNC_FAILING,
    SECRET_SYNCED,
    DECOY_CREATED,
    HONEY_TRIGGERED,
    SECURITY_ALERT,
    SECURITY_RULES_CHANGED,
    SECURITY_HOOK_ADDED,
    SECURITY_HOOK_REMOVED,
    AGENT_QUARANTINED,
    KMS_KEY_CREATED,
    KMS_KEY_CHANGED,
    KMS_KEY_ROTATED,
    KMS_KEY_DELETION_SCHEDULED,
    KMS_KEY_DELETION_CANCELLED,
    KMS_DEFAULTS_CHANGED,
    KMS_GRANT_GIVEN,
    KMS_GRANT_CHANGED,
    KMS_GRANT_REMOVED,
    KMS_USED,
    MCP_SERVER_ADDED,
    MCP_CONNECTION_AUTHORIZED,
    MCP_CONNECTION_CHANGED,
    MCP_CONNECTION_REMOVED,
    MCP_CONNECTION_TOKEN_REUSED,
    MCP_LIMITS_CHANGED,
    MCP_CALL_HELD,
    MCP_CALL_APPROVED,
    MCP_CALL_DENIED,
    MCP_CALL_EXPIRED,
    MCP_SERVER_CHANGED,
    MCP_SERVER_REMOVED,
    MCP_ACCOUNT_CONNECTED,
    MCP_ACCOUNT_REMOVED,
    MCP_SERVER_CHECKED,
    MCP_SERVER_NEEDS_ATTENTION,
    MCP_SERVER_RECONNECTED,
    MCP_TOOL_REVIEWED,
    MCP_RULE_ADDED,
    MCP_RULE_REMOVED,
    MCP_STEWARD_CHANGED,
    MCP_REQUEST_OPENED,
    MCP_REQUEST_DECIDED,
    AGENT_SIGN_IN_ENDING,
    ORG_AGENT_SIGN_IN_CHANGED,
    ORG_AGENT_IDLE_CHANGED,
    ORG_AGENT_HOOKS_CHANGED,
    API_KEY_CREATED,
    API_KEY_REPLACED,
    API_KEY_REVOKED,
    API_KEY_REPORTED,
    API_KEY_SETTINGS_CHANGED,
    API_KEY_SHORTENED,
    API_KEY_ENDING,
    ORG_CREDENTIAL_DAYS_CHANGED,
    CERTIFICATE_AUTHORITY_CREATED,
    CERTIFICATE_AUTHORITY_ACTIVATED,
    CERTIFICATE_AUTHORITY_DISABLED,
    CERTIFICATE_ISSUED,
    CERTIFICATE_REVOKED,
    CERTIFICATE_EXPIRING,
    AUDIT_STREAM_ADDED,
    AUDIT_STREAM_CHANGED,
    AUDIT_STREAM_REMOVED,
    AUDIT_STREAM_SENT,
    AUDIT_STREAM_FAILING,
    AUDIT_STREAM_PAUSED,
    AUDIT_STREAM_RECOVERED,
    NOTIFICATION_CHANNEL_ADDED,
    NOTIFICATION_CHANNEL_CHANGED,
    NOTIFICATION_CHANNEL_REMOVED,
    NOTIFICATION_CHANNEL_TESTED,
    NOTIFICATION_CHANNEL_FAILING,
    NOTIFICATION_CHANNEL_PAUSED,
    NOTIFICATION_CHANNEL_RECOVERED,
    DYNAMIC_SECRET_CREATED,
    DYNAMIC_SECRET_CHANGED,
    DYNAMIC_SECRET_DELETED,
    LEASE_STARTED,
    LEASE_ENDED,
    LEASE_CLEANUP_FAILED,
    ROTATION_CREATED,
    ROTATION_CHANGED,
    ROTATION_DELETED,
    ROTATION_SUCCEEDED,
    ROTATION_FAILED,
    ROTATION_OLD_VALUE_ENDED,
    ROTATION_OLD_VALUE_KEPT,
    ROTATION_DUE,
    DIAGNOSTICS_LOGS_EXPORTED,
    DIAGNOSTICS_LOGS_VIEWED,
];

/// The code spelled `s`, if it is on the allow-list.
pub fn lookup(s: &str) -> Option<Code> {
    ALL.iter().copied().find(|c| c.as_str() == s)
}
