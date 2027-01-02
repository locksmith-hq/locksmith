use super::Code;
pub const AGENT_ID: Code = Code::new("agent_id");
pub const SECRET_ID: Code = Code::new("secret_id");
pub const VERSION: Code = Code::new("version");
/// The older version whose value a restore brought back as `version` (point-in-time recovery).
pub const RESTORED_FROM: Code = Code::new("restored_from");
/// The secret whose version a copy brought into this one (restore into a new project).
pub const COPIED_FROM: Code = Code::new("copied_from");
/// The moment a project restore goes back to, in Unix seconds.
pub const RESTORE_AT: Code = Code::new("restore_at");
/// The restore a change belongs to, so Activity groups its events.
pub const RESTORE_ID: Code = Code::new("restore_id");
/// One use of a dynamic secret, from making its credential to removing it.
pub const LEASE_ID: Code = Code::new("lease_id");
/// One secret's rotation or reminder.
pub const ROTATION_ID: Code = Code::new("rotation_id");
/// How many changes a restore makes, or would make.
pub const CHANGES: Code = Code::new("changes");
pub const MODE: Code = Code::new("mode");
/// Unix seconds.
pub const EXPIRES_AT: Code = Code::new("expires_at");
pub const GRANTS_REVOKED: Code = Code::new("grants_revoked");
pub const HOST: Code = Code::new("host");
pub const PORT: Code = Code::new("port");
pub const METHOD: Code = Code::new("method");
pub const STATUS: Code = Code::new("status");
/// Links a relay `outcome` event to its `attempt` event.
pub const ATTEMPT_ID: Code = Code::new("attempt_id");
/// Host name of the OIDC issuer that vouched for a human identity (never a token).
pub const ISSUER: Code = Code::new("issuer");
/// Static reason code for a refusal.
pub const REASON: Code = Code::new("reason");
/// AWS region of vended credentials (D2), stored as a validated host label.
pub const REGION: Code = Code::new("region");
/// Lifetime of vended credentials in seconds (D2).
pub const DURATION_SECS: Code = Code::new("duration_secs");
/// Session length in milliseconds.
pub const DURATION_MS: Code = Code::new("duration_ms");
/// Bytes relayed from the client to the upstream.
pub const BYTES_IN: Code = Code::new("bytes_in");
/// Bytes relayed from the upstream to the client.
pub const BYTES_OUT: Code = Code::new("bytes_out");
/// The MCP server layer (`hub` or `agent`).
pub const LAYER: Code = Code::new("layer");
/// The MCP tool name: from the registry for the agent layer, a [`Text`](super::Text) that passed
/// the MCP tool-name rule for an upstream call; `unknown` for any other name.
pub const TOOL: Code = Code::new("tool");
/// The configured name of an MCP upstream (a [`Text`](super::Text) the control plane checks
/// against `[a-z0-9-]{1,32}`; a name has hyphens and may start with a digit, so it is not a
/// [`Code`]).
pub const UPSTREAM: Code = Code::new("upstream");
/// The tool decision applied to an MCP upstream call (`allow`, `hide`, `deny` or `hold`).
pub const DECISION: Code = Code::new("decision");
/// The id of a short-lived credential (never the credential itself).
pub const CREDENTIAL_ID: Code = Code::new("credential_id");
/// The `name=value` pairs of the verified external-token claims a workload identity policy
/// names (a [`Text`](super::Text)); nothing else from the token.
pub const CLAIMS: Code = Code::new("claims");
/// The levels of a service account as `area=level` pairs (a [`Text`](super::Text)).
pub const ACCESS: Code = Code::new("access");
/// The user a member event is about (T6).
pub const MEMBER_ID: Code = Code::new("member_id");
/// The id of an invite (never its token).
pub const INVITE_ID: Code = Code::new("invite_id");
/// A custom role of the org.
pub const ROLE_ID: Code = Code::new("role_id");
/// The key of a workspace permission (`members.invite`).
pub const PERMISSION: Code = Code::new("permission");
/// A member role (`owner`, `admin`, `member`).
pub const ROLE: Code = Code::new("role");
/// The trust a service account signs in through.
pub const TRUST_ID: Code = Code::new("trust_id");
/// The id of an agent session (T8), never its token or `jti`.
pub const SESSION_ID: Code = Code::new("session_id");
/// The API key an event is about.
pub const API_KEY_ID: Code = Code::new("api_key_id");
/// The API key that takes the place of `api_key_id`.
pub const NEW_API_KEY_ID: Code = Code::new("new_api_key_id");
/// The API key the actor did it with.
pub const VIA_KEY_ID: Code = Code::new("via_key_id");
/// The trust through which the actor, a service account, signed in to do it.
pub const VIA_TRUST_ID: Code = Code::new("via_trust_id");
/// How many live sessions a revoke-all ended (T8).
pub const SESSIONS_REVOKED: Code = Code::new("sessions_revoked");
/// The key of a workspace hold, such as `billing.suspension` (a [`Text`](super::Text)).
pub const HOLD: Code = Code::new("hold");
/// What a workspace hold stops, comma separated (a [`Text`](super::Text)).
pub const STOPS: Code = Code::new("stops");
/// A notification channel (`inbox`, `email`, `slack`, `teams`) (N1).
pub const CHANNEL: Code = Code::new("channel");
/// One of the org's chat channels for alerts.
pub const CHANNEL_ID: Code = Code::new("channel_id");
/// A group of an org's members (Team).
pub const GROUP_ID: Code = Code::new("group_id");
/// A project, for events about access to it (project roles).
pub const PROJECT_ID: Code = Code::new("project_id");
/// One of the org's gateway bindings (GW-1).
pub const BINDING_ID: Code = Code::new("binding_id");
/// A gateway binding's kind (`http`, `git`, `aws`, `mcp`).
pub const BINDING_KIND: Code = Code::new("binding_kind");
/// A built-in policy's key (`protect_production`, `agent_identity_grants_expire`).
pub const POLICY: Code = Code::new("policy");
/// Whether a policy is now on (`on`) or off (`off`).
pub const ENABLED: Code = Code::new("enabled");
/// An environment of a project, for events about access to it (PK-3, PK-5).
pub const ENVIRONMENT_ID: Code = Code::new("environment_id");
/// A share link (secret sharing).
pub const SHARE_ID: Code = Code::new("share_id");
/// A Kubernetes cluster that pulls an environment's secrets.
pub const CLUSTER_ID: Code = Code::new("cluster_id");
/// Secret scanning: a repository, and one key found in it.
pub const SCAN_SOURCE_ID: Code = Code::new("scan_source_id");
pub const FINDING_ID: Code = Code::new("finding_id");
/// An export of a workspace's values.
pub const EXPORT_ID: Code = Code::new("export_id");
/// A certificate authority, its parent, and a certificate it issued.
pub const CA_ID: Code = Code::new("ca_id");
pub const PARENT_ID: Code = Code::new("parent_id");
pub const CERTIFICATE_ID: Code = Code::new("certificate_id");
/// A certificate's serial number, in lower-case hex.
pub const SERIAL: Code = Code::new("serial");
/// A key's algorithm (`ml-dsa-65`, `ecdsa-p256`, ...).
pub const ALGORITHM: Code = Code::new("algorithm");
/// Whole days until a certificate's end (0 when it ends today or has ended).
pub const DAYS_LEFT: Code = Code::new("days_left");
/// Whether an environment is tagged production (`on`) or not (`off`).
pub const PRODUCTION: Code = Code::new("production");
/// Whether changes to an environment's secrets wait for approval (`on` or `off`).
pub const REQUIRE_APPROVAL: Code = Code::new("require_approval");
/// The sign-in methods a workspace accepts, joined with `.` (`google.password`).
pub const ALLOW: Code = Code::new("allow");
/// A connection to another system (secrets-provider integrations), or an app a person authorized on the hub MCP.
pub const CONNECTION_ID: Code = Code::new("connection_id");
/// A sync of an environment to another system.
pub const SYNC_ID: Code = Code::new("sync_id");
/// The provider of a connection (`github`, `vercel`, ...): a [`Text`](super::Text) the control plane checks
/// against the built-in provider list.
pub const PROVIDER: Code = Code::new("provider");
/// How many entries a sync run created, updated, deleted, or could not write.
pub const CREATED: Code = Code::new("created");
pub const UPDATED: Code = Code::new("updated");
pub const DELETED: Code = Code::new("deleted");
pub const FAILED: Code = Code::new("failed");
/// What a sync did to one entry on the other system: `created` or `updated`. For a member's custom role: `given`,
/// `changed` or `removed`.
pub const CHANGE: Code = Code::new("change");
/// Which network a relayed call went to: `internal` for one of a self-hosted install's
/// internal hosts (absent: the public internet, or a host the binding itself allows).
pub const NETWORK: Code = Code::new("network");
/// Security watch: the detection that raised an alert (`denied_burst`, `sign_in_failures`, `decoy`).
pub const RULE: Code = Code::new("rule");
/// Security watch: how many matching events an alert counted.
pub const COUNT: Code = Code::new("count");
/// Security watch: the window an alert counted over, in minutes.
pub const WINDOW_MINUTES: Code = Code::new("window_minutes");
/// Security watch: an alert's threshold.
pub const THRESHOLD: Code = Code::new("threshold");
/// Why whoever approved an access request was allowed to: `own_agent`, `manager`, `project_admin`,
/// `steward` or `owner`.
pub const BASIS: Code = Code::new("basis");
/// Security watch: the ledger kind of the event that reached for a decoy (`relay.attempt`,
/// `share.created`, ...), or `material` for the gateway's material fetch.
pub const VIA: Code = Code::new("via");
/// Security watch: the actor an alert is about (`agent:<uuid>`, `user:<uuid>`) as a
/// [`Text`](super::Text), so a burst by a service or a person is named the same way. On an MCP access
/// rule: its subject kind (`everyone`, `user_agents`, `agent_identities`, `user`, `group`, `project`,
/// `agent`).
pub const SUBJECT: Code = Code::new("subject");
/// Security watch: a security hook's name (a [`Text`](super::Text) the API checks against
/// `[a-z0-9][a-z0-9-]{0,39}`).
pub const HOOK: Code = Code::new("hook");
/// A key of the key management service (KMS).
pub const KMS_KEY_ID: Code = Code::new("kms_key_id");
/// An agent's grant on a KMS key.
pub const KMS_GRANT_ID: Code = Code::new("kms_grant_id");
/// A KMS key's spec (`aes-256-gcm`, `ml-dsa-65`, `ed25519+ml-dsa-65`, ...): a [`Text`](super::Text) the
/// control plane checks against the built-in list.
pub const SPEC: Code = Code::new("spec");
/// A KMS key's state (`enabled`, `disabled`, `pending_deletion`).
pub const STATE: Code = Code::new("state");
/// One KMS operation (`encrypt`, `sign`, ...) as a [`Text`](super::Text) from the built-in list.
pub const OPERATION: Code = Code::new("operation");
/// The operations a KMS grant allows, joined with `,`: a [`Text`](super::Text) from the built-in list.
pub const OPERATIONS: Code = Code::new("operations");
/// How many days until something happens (a KMS key's deletion), as an integer.
pub const DAYS: Code = Code::new("days");
/// Days between a KMS key's automatic rotations, as an integer (0: by hand only).
pub const ROTATION_DAYS: Code = Code::new("rotation_days");
/// One of the org's MCP servers (`mcp_servers`).
pub const SERVER_ID: Code = Code::new("server_id");
/// One MCP access rule; on an upstream call, the rule that decided it.
pub const RULE_ID: Code = Code::new("rule_id");
/// A member's ask for an MCP server or for access.
pub const REQUEST_ID: Code = Code::new("request_id");
/// The user who approved the call this event belongs to; `request_id` is the approval.
pub const APPROVED_BY: Code = Code::new("approved_by");
/// What an agent's limits say of each kind of access that is not an HTTP call: `allow`, `approve` or `deny`; for
/// Git also `approve_delete` and `approve_push`, for MCP servers `rules` or `deny`.
pub const LIMIT_GIT: Code = Code::new("limit_git");
pub const LIMIT_DATABASES: Code = Code::new("limit_databases");
pub const LIMIT_CLOUD: Code = Code::new("limit_cloud");
pub const LIMIT_MCP: Code = Code::new("limit_mcp");
/// An access rule's effect (`allow`, `approve`, `deny`).
pub const EFFECT: Code = Code::new("effect");
/// A tool's reviewed risk (`unreviewed`, `read`, `write`, `destructive`).
pub const RISK: Code = Code::new("risk");
/// One of the org's audit stream destinations.
pub const STREAM_ID: Code = Code::new("stream_id");
/// The first and last ledger `seq` a streamed batch held, as integers.
pub const FROM_SEQ: Code = Code::new("from_seq");
pub const TO_SEQ: Code = Code::new("to_seq");
/// A diagnostics export: its format (`ndjson`, `otlp_json`, `csv`), the time range it covers as Unix
/// seconds, how many records and bytes it held, and how many values its second redaction scan changed.
pub const FORMAT: Code = Code::new("format");
pub const FROM_TIME: Code = Code::new("from_time");
pub const TO_TIME: Code = Code::new("to_time");
pub const RECORDS: Code = Code::new("records");
pub const BYTES: Code = Code::new("bytes");
pub const REDACTED: Code = Code::new("redacted");
/// A relayed MCP question: its round (from 1) and how many forms, links and form fields it held, as integers.
pub const ROUND: Code = Code::new("round");
pub const FORMS: Code = Code::new("forms");
pub const LINKS: Code = Code::new("links");
pub const FIELDS: Code = Code::new("fields");
/// What the user did with a relayed question (`accept`, `decline`, `cancel`).
pub const ACTION: Code = Code::new("action");

/// Every code in this module: the allow-list a request string is checked against.
pub const ALL: &[Code] = &[
    AGENT_ID,
    SECRET_ID,
    VERSION,
    MODE,
    EXPIRES_AT,
    GRANTS_REVOKED,
    HOST,
    PORT,
    METHOD,
    STATUS,
    ATTEMPT_ID,
    ISSUER,
    REASON,
    REGION,
    DURATION_SECS,
    DURATION_MS,
    BYTES_IN,
    BYTES_OUT,
    LAYER,
    TOOL,
    CREDENTIAL_ID,
    UPSTREAM,
    DECISION,
    CLAIMS,
    ACCESS,
    MEMBER_ID,
    INVITE_ID,
    ROLE_ID,
    PERMISSION,
    ROLE,
    TRUST_ID,
    SESSION_ID,
    API_KEY_ID,
    NEW_API_KEY_ID,
    VIA_KEY_ID,
    VIA_TRUST_ID,
    SESSIONS_REVOKED,
    HOLD,
    STOPS,
    CHANNEL,
    GROUP_ID,
    PROJECT_ID,
    BINDING_ID,
    BINDING_KIND,
    POLICY,
    ENABLED,
    ENVIRONMENT_ID,
    SHARE_ID,
    CLUSTER_ID,
    SCAN_SOURCE_ID,
    FINDING_ID,
    EXPORT_ID,
    CA_ID,
    PARENT_ID,
    CERTIFICATE_ID,
    SERIAL,
    ALGORITHM,
    DAYS_LEFT,
    PRODUCTION,
    REQUIRE_APPROVAL,
    ALLOW,
    CONNECTION_ID,
    SYNC_ID,
    PROVIDER,
    CREATED,
    UPDATED,
    DELETED,
    FAILED,
    CHANGE,
    NETWORK,
    RULE,
    COUNT,
    WINDOW_MINUTES,
    THRESHOLD,
    BASIS,
    VIA,
    SUBJECT,
    HOOK,
    KMS_KEY_ID,
    KMS_GRANT_ID,
    SPEC,
    STATE,
    OPERATION,
    OPERATIONS,
    DAYS,
    ROTATION_DAYS,
    SERVER_ID,
    RULE_ID,
    REQUEST_ID,
    APPROVED_BY,
    RESTORED_FROM,
    COPIED_FROM,
    RESTORE_AT,
    RESTORE_ID,
    LEASE_ID,
    ROTATION_ID,
    CHANGES,
    LIMIT_GIT,
    LIMIT_DATABASES,
    LIMIT_CLOUD,
    LIMIT_MCP,
    EFFECT,
    RISK,
    STREAM_ID,
    CHANNEL_ID,
    FROM_SEQ,
    TO_SEQ,
    FORMAT,
    FROM_TIME,
    TO_TIME,
    RECORDS,
    BYTES,
    REDACTED,
    ROUND,
    FORMS,
    LINKS,
    FIELDS,
    ACTION,
];

/// The code spelled `s`, if it is on the allow-list.
pub fn lookup(s: &str) -> Option<Code> {
    ALL.iter().copied().find(|c| c.as_str() == s)
}
