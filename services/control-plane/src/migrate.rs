//! Schema migrations, run through the owner pool (design decision 4, A0-4): at startup by default,
//! or only by `locksmith-migrate` at deploy time when `LOCKSMITH_MIGRATE_ON_START=0`.
//!
//! The owner pool (`DATABASE_OWNER_URL`) exists only for the duration of [`run`] and is closed
//! before it returns; the request path never sees it. Migrations are embedded in the binary.
//! sqlx's migrator takes a Postgres advisory lock (`pg_advisory_lock`, keyed on the database name) around the whole
//! run, so replicas starting together do not race: the second waits, then finds nothing to apply. A test
//! (`services/server/tests/upgrades_pg.rs`) holds that lock and shows a run waits for it.
//!
//! An upgrade only ever moves the schema forward. When the database has a migration this binary does not know (a
//! newer version ran against it), [`run`] refuses with [`NewerSchema`] before applying anything: nothing is ever
//! rolled back, and the operator runs the newer image or restores the backup taken before the upgrade.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use sqlx_core::migrate::{MigrateError, Migration, MigrationType, Migrator};
use sqlx_core::sql_str::SqlSafeStr;
use sqlx_postgres::{PgConnectOptions, PgPoolOptions};

use crate::db::DbReadiness;

/// The embedded migrations, in `migrations/`. A test checks this list matches the directory.
const MIGRATIONS: &[(i64, &str, &str)] = &[
    (1, "roles", include_str!("../migrations/0001_roles.sql")),
    (
        2,
        "tenancy schema",
        include_str!("../migrations/0002_tenancy_schema.sql"),
    ),
    (
        3,
        "secret versions",
        include_str!("../migrations/0003_secret_versions.sql"),
    ),
    (
        4,
        "gateway audit",
        include_str!("../migrations/0004_gateway_audit.sql"),
    ),
    (
        5,
        "gateway audit version and caller",
        include_str!("../migrations/0005_gateway_audit_version_caller.sql"),
    ),
    (6, "agents", include_str!("../migrations/0006_agents.sql")),
    (
        7,
        "gateway audit agent id",
        include_str!("../migrations/0007_gateway_audit_agent.sql"),
    ),
    (
        8,
        "audit ledger",
        include_str!("../migrations/0008_audit_ledger.sql"),
    ),
    (
        9,
        "gateway audit read only",
        include_str!("../migrations/0009_gateway_audit_read_only.sql"),
    ),
    (
        10,
        "audit checkpoint jobs",
        include_str!("../migrations/0010_audit_checkpoint_jobs.sql"),
    ),
    (11, "users", include_str!("../migrations/0011_users.sql")),
    (12, "mcp", include_str!("../migrations/0012_mcp.sql")),
    (
        13,
        "workload_identities",
        include_str!("../migrations/0013_workload_identities.sql"),
    ),
    (
        14,
        "gateway bindings",
        include_str!("../migrations/0014_gateway_bindings.sql"),
    ),
    (
        15,
        "grant delegate",
        include_str!("../migrations/0015_grant_delegate.sql"),
    ),
    (
        16,
        "mcp upstream outcome unique",
        include_str!("../migrations/0016_mcp_upstream_outcome_unique.sql"),
    ),
    (
        17,
        "agent budget usage",
        include_str!("../migrations/0017_agent_budget_usage.sql"),
    ),
    (
        18,
        "audit stream",
        include_str!("../migrations/0018_audit_stream.sql"),
    ),
    (
        19,
        "oauth connections",
        include_str!("../migrations/0019_oauth_connections.sql"),
    ),
    (
        20,
        "notifications",
        include_str!("../migrations/0020_notifications.sql"),
    ),
    (
        21,
        "honey tokens",
        include_str!("../migrations/0021_honey_tokens.sql"),
    ),
    (
        22,
        "honey notification defaults",
        include_str!("../migrations/0022_honey_notification_defaults.sql"),
    ),
    (
        23,
        "memberships",
        include_str!("../migrations/0023_memberships.sql"),
    ),
    (
        24,
        "org member read",
        include_str!("../migrations/0024_org_member_read.sql"),
    ),
    (
        25,
        "member emails",
        include_str!("../migrations/0025_member_emails.sql"),
    ),
    (
        26,
        "agent sessions",
        include_str!("../migrations/0026_agent_sessions.sql"),
    ),
    (
        27,
        "org deleted at",
        include_str!("../migrations/0027_org_deleted_at.sql"),
    ),
    (
        28,
        "deleted rows",
        include_str!("../migrations/0028_deleted_rows.sql"),
    ),
    (
        29,
        "aws kms wrapped deks",
        include_str!("../migrations/0029_aws_kms_wrapped_deks.sql"),
    ),
    (
        30,
        "environment seal keys",
        include_str!("../migrations/0030_environment_seal_keys.sql"),
    ),
    (
        31,
        "default environments",
        include_str!("../migrations/0031_default_environments.sql"),
    ),
    (
        32,
        "production tag and default environments",
        include_str!("../migrations/0032_production_and_default_environments.sql"),
    ),
    (
        33,
        "workspace icon",
        include_str!("../migrations/0033_org_icon.sql"),
    ),
    (
        34,
        "notification agent controls",
        include_str!("../migrations/0034_notification_agent_controls.sql"),
    ),
    (
        35,
        "groups and project roles",
        include_str!("../migrations/0035_groups_and_project_roles.sql"),
    ),
    (
        36,
        "drop gateway role",
        include_str!("../migrations/0036_drop_gateway_role.sql"),
    ),
    (
        37,
        "gateway binding defs",
        include_str!("../migrations/0037_gateway_binding_defs.sql"),
    ),
    (
        38,
        "binding source",
        include_str!("../migrations/0038_binding_source.sql"),
    ),
    (
        39,
        "agent oauth codes",
        include_str!("../migrations/0039_agent_oauth_codes.sql"),
    ),
    (
        40,
        "agent profiles",
        include_str!("../migrations/0040_agent_profiles.sql"),
    ),
    (
        41,
        "agent blocks",
        include_str!("../migrations/0041_agent_blocks.sql"),
    ),
    (
        42,
        "plans and limits",
        include_str!("../migrations/0042_plans_and_limits.sql"),
    ),
    (
        43,
        "grant policies",
        include_str!("../migrations/0043_grant_policies.sql"),
    ),
    (
        44,
        "agent people",
        include_str!("../migrations/0044_agent_people.sql"),
    ),
    (
        45,
        "access grants",
        include_str!("../migrations/0045_access_grants.sql"),
    ),
    (
        46,
        "session events",
        include_str!("../migrations/0046_session_events.sql"),
    ),
    (
        47,
        "member agent blocks",
        include_str!("../migrations/0047_member_agent_blocks.sql"),
    ),
    (
        48,
        "post-quantum seal keys",
        include_str!("../migrations/0048_post_quantum_seal_keys.sql"),
    ),
    (
        49,
        "pictures",
        include_str!("../migrations/0049_pictures.sql"),
    ),
    (
        50,
        "reseal x25519 data keys",
        include_str!("../migrations/0050_reseal_x25519_deks.sql"),
    ),
    (
        51,
        "secret shares",
        include_str!("../migrations/0051_secret_shares.sql"),
    ),
    (
        52,
        "hybrid audit checkpoints",
        include_str!("../migrations/0052_hybrid_audit_checkpoints.sql"),
    ),
    (
        53,
        "secret shares per project",
        include_str!("../migrations/0053_secret_shares_per_project.sql"),
    ),
    (
        54,
        "announcements",
        include_str!("../migrations/0054_announcements.sql"),
    ),
    (
        55,
        "scope grants",
        include_str!("../migrations/0055_scope_grants.sql"),
    ),
    (
        56,
        "public ids",
        include_str!("../migrations/0056_public_ids.sql"),
    ),
    (
        57,
        "public id registry",
        include_str!("../migrations/0057_public_id_registry.sql"),
    ),
    (
        58,
        "install admission",
        include_str!("../migrations/0058_install_admission.sql"),
    ),
    (
        59,
        "workload authz grants",
        include_str!("../migrations/0059_workload_authz_grants.sql"),
    ),
    (
        60,
        "email codes",
        include_str!("../migrations/0060_email_codes.sql"),
    ),
    (
        61,
        "sign-in passes",
        include_str!("../migrations/0061_sign_in_passes.sql"),
    ),
    (
        62,
        "secret last used",
        include_str!("../migrations/0062_secret_last_used.sql"),
    ),
    (
        63,
        "password resets",
        include_str!("../migrations/0063_password_resets.sql"),
    ),
    (
        64,
        "platform agents",
        include_str!("../migrations/0064_platform_agents.sql"),
    ),
    (
        65,
        "integrations",
        include_str!("../migrations/0065_integrations.sql"),
    ),
    (
        66,
        "agent_grant_giver",
        include_str!("../migrations/0066_agent_grant_giver.sql"),
    ),
    (
        67,
        "binding_pinned_notification",
        include_str!("../migrations/0067_binding_pinned_notification.sql"),
    ),
    (
        68,
        "connection_target_by_admin",
        include_str!("../migrations/0068_connection_target_by_admin.sql"),
    ),
    (
        69,
        "users_links_by_email",
        include_str!("../migrations/0069_users_links_by_email.sql"),
    ),
    (
        70,
        "integration sync auto run",
        include_str!("../migrations/0070_integration_sync_auto_run.sql"),
    ),
    (
        71,
        "workspace_holds",
        include_str!("../migrations/0071_workspace_holds.sql"),
    ),
    (
        72,
        "workspace_hold_notifications",
        include_str!("../migrations/0072_workspace_hold_notifications.sql"),
    ),
    (
        73,
        "kms keys",
        include_str!("../migrations/0073_kms_keys.sql"),
    ),
    (
        74,
        "mcp_servers",
        include_str!("../migrations/0074_mcp_servers.sql"),
    ),
    (
        75,
        "security_alerts",
        include_str!("../migrations/0075_security_alerts.sql"),
    ),
    (
        76,
        "user_time_zones",
        include_str!("../migrations/0076_user_time_zones.sql"),
    ),
    (
        77,
        "certificates",
        include_str!("../migrations/0077_certificates.sql"),
    ),
    (
        78,
        "seats held elsewhere",
        include_str!("../migrations/0078_seats_held_elsewhere.sql"),
    ),
    (
        79,
        "drop_production_first_use_pins",
        include_str!("../migrations/0079_drop_production_first_use_pins.sql"),
    ),
    (
        80,
        "upgrade_bindings_and_connection_targets",
        include_str!("../migrations/0080_upgrade_bindings_and_connection_targets.sql"),
    ),
    (
        82,
        "mcp_tool_descriptions",
        include_str!("../migrations/0082_mcp_tool_descriptions.sql"),
    ),
    (
        83,
        "audit_stream_failing_notification",
        include_str!("../migrations/0083_audit_stream_failing_notification.sql"),
    ),
    (
        84,
        "mcp_tool_previous_description",
        include_str!("../migrations/0084_mcp_tool_previous_description.sql"),
    ),
    (
        85,
        "setup_progress",
        include_str!("../migrations/0085_setup_progress.sql"),
    ),
    (
        86,
        "mcp_server_checks",
        include_str!("../migrations/0086_mcp_server_checks.sql"),
    ),
    (
        87,
        "mcp_registry",
        include_str!("../migrations/0087_mcp_registry.sql"),
    ),
    (
        88,
        "mcp_server_status",
        include_str!("../migrations/0088_mcp_server_status.sql"),
    ),
    (
        89,
        "invite_access",
        include_str!("../migrations/0089_invite_access.sql"),
    ),
    (
        90,
        "invite_candidates",
        include_str!("../migrations/0090_invite_candidates.sql"),
    ),
    (
        91,
        "invite_open_unique",
        include_str!("../migrations/0091_invite_open_unique.sql"),
    ),
    (
        92,
        "certificate_and_quarantine_notifications",
        include_str!("../migrations/0092_certificate_and_quarantine_notifications.sql"),
    ),
    (
        93,
        "mcp_defaults_guardrails",
        include_str!("../migrations/0093_mcp_defaults_guardrails.sql"),
    ),
    (
        94,
        "mcp_server_attention_notifications",
        include_str!("../migrations/0094_mcp_server_attention_notifications.sql"),
    ),
    (
        95,
        "mcp_server_disconnects",
        include_str!("../migrations/0095_mcp_server_disconnects.sql"),
    ),
    (
        96,
        "delete_removed_members_agents",
        include_str!("../migrations/0096_delete_removed_members_agents.sql"),
    ),
    (
        97,
        "mcp_request_approvals",
        include_str!("../migrations/0097_mcp_request_approvals.sql"),
    ),
    (
        98,
        "user_identities",
        include_str!("../migrations/0098_user_identities.sql"),
    ),
    (
        99,
        "mcp_server_user_input",
        include_str!("../migrations/0099_mcp_server_user_input.sql"),
    ),
    (
        100,
        "workspace_limits",
        include_str!("../migrations/0100_workspace_limits.sql"),
    ),
    (
        101,
        "terms_acceptance",
        include_str!("../migrations/0101_terms_acceptance.sql"),
    ),
    (
        102,
        "integration_checks",
        include_str!("../migrations/0102_integration_checks.sql"),
    ),
    (
        103,
        "agent_kind_owner",
        include_str!("../migrations/0103_agent_kind_owner.sql"),
    ),
    (
        104,
        "integration_check_options",
        include_str!("../migrations/0104_integration_check_options.sql"),
    ),
    (
        105,
        "changed_rows",
        include_str!("../migrations/0105_changed_rows.sql"),
    ),
    (
        106,
        "version_restores",
        include_str!("../migrations/0106_version_restores.sql"),
    ),
    (
        107,
        "integration_credentials",
        include_str!("../migrations/0107_integration_credentials.sql"),
    ),
    (
        108,
        "agent_credentials",
        include_str!("../migrations/0108_agent_credentials.sql"),
    ),
    (
        109,
        "agent_credential_limits",
        include_str!("../migrations/0109_agent_credential_limits.sql"),
    ),
    (
        110,
        "agent_workload_credentials",
        include_str!("../migrations/0110_agent_workload_credentials.sql"),
    ),
    (
        111,
        "connection_status",
        include_str!("../migrations/0111_connection_status.sql"),
    ),
    (
        112,
        "connection_projects",
        include_str!("../migrations/0112_connection_projects.sql"),
    ),
    (
        113,
        "integration_oauth",
        include_str!("../migrations/0113_integration_oauth.sql"),
    ),
    (
        114,
        "agent_sessions_per_connection",
        include_str!("../migrations/0114_agent_sessions_per_connection.sql"),
    ),
    (
        115,
        "agent_grants_one_table",
        include_str!("../migrations/0115_agent_grants_one_table.sql"),
    ),
    (
        116,
        "agent_limits",
        include_str!("../migrations/0116_agent_limits.sql"),
    ),
    (
        117,
        "agent_approvals",
        include_str!("../migrations/0117_agent_approvals.sql"),
    ),
    (
        118,
        "agent_data_contract",
        include_str!("../migrations/0118_agent_data_contract.sql"),
    ),
    (
        119,
        "project_restored_notifications",
        include_str!("../migrations/0119_project_restored_notifications.sql"),
    ),
    (
        120,
        "version_copies",
        include_str!("../migrations/0120_version_copies.sql"),
    ),
    (
        121,
        "org_created_by",
        include_str!("../migrations/0121_org_created_by.sql"),
    ),
    (
        122,
        "account_log",
        include_str!("../migrations/0122_account_log.sql"),
    ),
    (
        123,
        "first_workspace",
        include_str!("../migrations/0123_first_workspace.sql"),
    ),
    (
        124,
        "drop_personal_org_id",
        include_str!("../migrations/0124_drop_personal_org_id.sql"),
    ),
    (
        125,
        "install_workspace_mark",
        include_str!("../migrations/0125_install_workspace_mark.sql"),
    ),
    (
        126,
        "share_link_limits",
        include_str!("../migrations/0126_share_link_limits.sql"),
    ),
    (
        127,
        "kms_defaults",
        include_str!("../migrations/0127_kms_defaults.sql"),
    ),
    (
        128,
        "agent_identity_names",
        include_str!("../migrations/0128_agent_identity_names.sql"),
    ),
    (
        129,
        "workspace_connections",
        include_str!("../migrations/0129_workspace_connections.sql"),
    ),
    (
        130,
        "sync_removal",
        include_str!("../migrations/0130_sync_removal.sql"),
    ),
    (
        131,
        "sync_import",
        include_str!("../migrations/0131_sync_import.sql"),
    ),
    (
        132,
        "sync_failure_alerts",
        include_str!("../migrations/0132_sync_failure_alerts.sql"),
    ),
    (
        133,
        "hub_connections",
        include_str!("../migrations/0133_hub_connections.sql"),
    ),
    (
        134,
        "hub_access_limits",
        include_str!("../migrations/0134_hub_access_limits.sql"),
    ),
    (
        135,
        "hub_call_approvals",
        include_str!("../migrations/0135_hub_call_approvals.sql"),
    ),
    (
        136,
        "dynamic_secret_kind",
        include_str!("../migrations/0136_dynamic_secret_kind.sql"),
    ),
    (
        137,
        "lease_cleanup_alerts",
        include_str!("../migrations/0137_lease_cleanup_alerts.sql"),
    ),
    (
        138,
        "hub_refresh_replacement",
        include_str!("../migrations/0138_hub_refresh_replacement.sql"),
    ),
    (
        139,
        "member_roles",
        include_str!("../migrations/0139_member_roles.sql"),
    ),
    (
        140,
        "workspace_connections",
        include_str!("../migrations/0140_workspace_connections.sql"),
    ),
    (
        141,
        "agent_approval_body",
        include_str!("../migrations/0141_agent_approval_body.sql"),
    ),
    (
        142,
        "kms_rsa_ecdsa",
        include_str!("../migrations/0142_kms_rsa_ecdsa.sql"),
    ),
    (
        143,
        "authenticators",
        include_str!("../migrations/0143_authenticators.sql"),
    ),
    (
        144,
        "open_tenant",
        include_str!("../migrations/0144_open_tenant.sql"),
    ),
    (
        145,
        "agent_session_indexes",
        include_str!("../migrations/0145_agent_session_indexes.sql"),
    ),
    (
        146,
        "secret_changes",
        include_str!("../migrations/0146_secret_changes.sql"),
    ),
    (
        147,
        "secret_change_deciders",
        include_str!("../migrations/0147_secret_change_deciders.sql"),
    ),
    (
        148,
        "mcp_server_skill_alerts",
        include_str!("../migrations/0148_mcp_server_skill_alerts.sql"),
    ),
    (
        149,
        "agent_deleted_index",
        include_str!("../migrations/0149_agent_deleted_index.sql"),
    ),
    (
        150,
        "checkpoint_jobs_idle",
        include_str!("../migrations/0150_checkpoint_jobs_idle.sql"),
    ),
    (
        151,
        "purge_kept_rows",
        include_str!("../migrations/0151_purge_kept_rows.sql"),
    ),
    (
        152,
        "kubernetes_clusters",
        include_str!("../migrations/0152_kubernetes_clusters.sql"),
    ),
    (
        153,
        "audit_event_links",
        include_str!("../migrations/0153_audit_event_links.sql"),
    ),
    (
        154,
        "sign_in_email_lookup",
        include_str!("../migrations/0154_sign_in_email_lookup.sql"),
    ),
    (
        155,
        "mcp_newest_secret_version",
        include_str!("../migrations/0155_mcp_newest_secret_version.sql"),
    ),
    (
        156,
        "rotation_alerts",
        include_str!("../migrations/0156_rotation_alerts.sql"),
    ),
    (
        157,
        "mcp_oauth",
        include_str!("../migrations/0157_mcp_oauth.sql"),
    ),
    (
        158,
        "agent_approval_target",
        include_str!("../migrations/0158_agent_approval_target.sql"),
    ),
    (
        159,
        "limits_beyond_http",
        include_str!("../migrations/0159_limits_beyond_http.sql"),
    ),
    (
        160,
        "environment_agent_limits",
        include_str!("../migrations/0160_environment_agent_limits.sql"),
    ),
    (
        161,
        "cloud_role_secret_kind",
        include_str!("../migrations/0161_cloud_role_secret_kind.sql"),
    ),
    (
        162,
        "grant_ends_with_giver",
        include_str!("../migrations/0162_grant_ends_with_giver.sql"),
    ),
    (
        163,
        "google_bindings",
        include_str!("../migrations/0163_google_bindings.sql"),
    ),
    (
        164,
        "authenticator_owners",
        include_str!("../migrations/0164_authenticator_owners.sql"),
    ),
    (
        165,
        "mcp_server_last_used",
        include_str!("../migrations/0165_mcp_server_last_used.sql"),
    ),
    (
        166,
        "mcp_install_app",
        include_str!("../migrations/0166_mcp_install_app.sql"),
    ),
    (
        167,
        "mcp_tool_changes",
        include_str!("../migrations/0167_mcp_tool_changes.sql"),
    ),
    (
        168,
        "connection_sign_ins_without_environment",
        include_str!("../migrations/0168_connection_sign_ins_without_environment.sql"),
    ),
    (
        169,
        "drop_connection_sign_in_environments",
        include_str!("../migrations/0169_drop_connection_sign_in_environments.sql"),
    ),
    (
        170,
        "user_devices",
        include_str!("../migrations/0170_user_devices.sql"),
    ),
    (
        171,
        "secret_write_refs",
        include_str!("../migrations/0171_secret_write_refs.sql"),
    ),
    (
        172,
        "secret_write_ref_indexes",
        include_str!("../migrations/0172_secret_write_ref_indexes.sql"),
    ),
    (
        173,
        "compare_environments",
        include_str!("../migrations/0173_compare_environments.sql"),
    ),
    (
        174,
        "service accounts",
        include_str!("../migrations/0174_service_accounts.sql"),
    ),
    (
        175,
        "secret_scanning",
        include_str!("../migrations/0175_secret_scanning.sql"),
    ),
    (
        176,
        "api_keys",
        include_str!("../migrations/0176_api_keys.sql"),
    ),
    (
        177,
        "notification_channel_failing",
        include_str!("../migrations/0177_notification_channel_failing.sql"),
    ),
    (
        179,
        "invite_reminders",
        include_str!("../migrations/0179_invite_reminders.sql"),
    ),
    (
        180,
        "service account trusts",
        include_str!("../migrations/0180_service_account_trusts.sql"),
    ),
    (
        181,
        "ssh_servers",
        include_str!("../migrations/0181_ssh_servers.sql"),
    ),
    (
        182,
        "service account read grants",
        include_str!("../migrations/0182_service_account_grants.sql"),
    ),
    (
        184,
        "service account keys",
        include_str!("../migrations/0184_service_account_keys.sql"),
    ),
    (
        185,
        "api_key_reminders",
        include_str!("../migrations/0185_api_key_reminders.sql"),
    ),
    (
        186,
        "scan_secret_marks",
        include_str!("../migrations/0186_scan_secret_marks.sql"),
    ),
    (
        187,
        "api_key_reads_production",
        include_str!("../migrations/0187_api_key_reads_production.sql"),
    ),
    (
        188,
        "workspace_exports",
        include_str!("../migrations/0188_workspace_exports.sql"),
    ),
    (
        189,
        "scan_secret_in_use",
        include_str!("../migrations/0189_scan_secret_in_use.sql"),
    ),
    (
        190,
        "account_deletion",
        include_str!("../migrations/0190_account_deletion.sql"),
    ),
    (
        191,
        "agent_call_approvers",
        include_str!("../migrations/0191_agent_call_approvers.sql"),
    ),
    (
        192,
        "approval_policies",
        include_str!("../migrations/0192_approval_policies.sql"),
    ),
    (
        193,
        "linked_workspaces",
        include_str!("../migrations/0193_linked_workspaces.sql"),
    ),
    (
        194,
        "postgres_bindings",
        include_str!("../migrations/0194_postgres_bindings.sql"),
    ),
    (
        195,
        "states_that_end",
        include_str!("../migrations/0195_states_that_end.sql"),
    ),
    (
        196,
        "sessions_by_conversation",
        include_str!("../migrations/0196_sessions_by_conversation.sql"),
    ),
    (
        197,
        "request_grants",
        include_str!("../migrations/0197_request_grants.sql"),
    ),
    (
        198,
        "access_requests",
        include_str!("../migrations/0198_access_requests.sql"),
    ),
    (
        199,
        "mcp_access_requests",
        include_str!("../migrations/0199_mcp_access_requests.sql"),
    ),
    (
        200,
        "longer group names",
        include_str!("../migrations/0200_longer_group_names.sql"),
    ),
    (
        201,
        "account suspension",
        include_str!("../migrations/0201_account_suspension.sql"),
    ),
    (
        202,
        "ask the manager first",
        include_str!("../migrations/0202_ask_the_manager_first.sql"),
    ),
    (
        203,
        "agent hooks required",
        include_str!("../migrations/0203_agent_hooks_required.sql"),
    ),
    (
        204,
        "business plan",
        include_str!("../migrations/0204_business_plan.sql"),
    ),
    (
        205,
        "directory attention notifications",
        include_str!("../migrations/0205_directory_attention_notifications.sql"),
    ),
];

/// The newest migration this binary carries.
pub fn latest_version() -> i64 {
    MIGRATIONS.last().map_or(0, |&(v, _, _)| v)
}

/// The database was migrated by a newer version than this binary: it holds migrations this binary does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewerSchema {
    /// The newest migration applied to the database.
    pub database: i64,
    /// The newest migration this binary carries.
    pub binary: i64,
}

impl std::fmt::Display for NewerSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the database schema is at migration {}, but this binary (version {}) knows migrations up to {}: \
             a newer Locksmith ran against this database. Run that newer image (or a later one), or restore the \
             database backup taken before the upgrade. Locksmith never downgrades a schema.",
            self.database,
            env!("CARGO_PKG_VERSION"),
            self.binary
        )
    }
}

/// Why [`run`] failed. Holds no connection detail.
#[derive(Debug)]
pub enum RunError {
    /// The database could not be reached or a migration failed (worth retrying while Postgres starts).
    Migrate(MigrateError),
    /// The database is newer than this binary. Never retried: the start is refused.
    NewerSchema(NewerSchema),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Migrate(e) => e.fmt(f),
            Self::NewerSchema(n) => n.fmt(f),
        }
    }
}

impl std::error::Error for RunError {}

impl From<MigrateError> for RunError {
    fn from(e: MigrateError) -> Self {
        Self::Migrate(e)
    }
}

impl From<sqlx_core::Error> for RunError {
    fn from(e: sqlx_core::Error) -> Self {
        Self::Migrate(MigrateError::from(e))
    }
}

/// Run the migrator on `pool` (one connection, so the advisory lock and the check below share a session). sqlx
/// refuses with `VersionMissing` when the database has a migration it does not carry; that is read back as
/// [`NewerSchema`] when the database's newest migration is past this binary's.
/// Migrations a paid build adds (locksmith-roadmap `sso-scim-audit-streaming.md`, decision EE-1): applied after the
/// public ones by every path that migrates (start, `locksmith migrate`, a self-hosted install), tracked in their own
/// table so the public history stays exactly the public migrations. The open build registers none.
pub struct ExtraMigrations {
    /// The table that records them. Never `_sqlx_migrations`.
    pub table: &'static str,
    /// `(version, description, sql)`, in order, as [`MIGRATIONS`] is. Each file sets its own role, as the public ones
    /// do (`SET LOCAL ROLE locksmith_owner`), and gives every product table RLS and the `keep_deleted_row` trigger.
    pub migrations: &'static [(i64, &'static str, &'static str)],
}

static EXTRA: std::sync::OnceLock<ExtraMigrations> = std::sync::OnceLock::new();

/// Registers a paid build's migrations, once per process, before anything migrates. `false` when some were already
/// registered or the table name is the public one (nothing is registered then).
pub fn register_extra(extra: ExtraMigrations) -> bool {
    let plain = !extra.table.is_empty()
        && extra
            .table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    plain && extra.table != "_sqlx_migrations" && EXTRA.set(extra).is_ok()
}

fn extra_migrator(extra: &ExtraMigrations) -> Migrator {
    let mut m = Migrator::with_migrations(
        extra
            .migrations
            .iter()
            .map(|&(version, description, sql)| {
                Migration::new(
                    version,
                    Cow::Borrowed(description),
                    MigrationType::Simple,
                    sql.into_sql_str(),
                    false,
                )
            })
            .collect(),
    );
    m.dangerous_set_table_name(extra.table);
    m
}

async fn apply(pool: &sqlx_postgres::PgPool) -> Result<(), RunError> {
    apply_public(pool).await?;
    let Some(extra) = EXTRA.get() else {
        return Ok(());
    };
    extra_migrator(extra).run(pool).await?;
    // As migration 0001 does for `_sqlx_migrations`: a first run as the bootstrap user created the table, and the
    // owner role must own it to migrate on the next start. The name is a checked identifier from code.
    let owner = sqlx_core::sql_str::AssertSqlSafe(format!(
        "DO $$ BEGIN \
           IF (SELECT relowner::regrole::text FROM pg_class WHERE oid = to_regclass('public.{t}')) \
              <> 'locksmith_owner' THEN \
             ALTER TABLE public.{t} OWNER TO locksmith_owner; \
           END IF; \
         END $$",
        t = extra.table
    ));
    sqlx_core::query::query(owner).execute(pool).await?;
    Ok(())
}

async fn apply_public(pool: &sqlx_postgres::PgPool) -> Result<(), RunError> {
    match migrator().run(pool).await {
        Ok(()) => Ok(()),
        Err(MigrateError::VersionMissing(missing)) => {
            let newest: Option<i64> = sqlx_core::query_scalar::query_scalar(
                "SELECT max(version) FROM _sqlx_migrations WHERE success",
            )
            .fetch_one(pool)
            .await?;
            let binary = latest_version();
            match newest {
                Some(database) if database > binary => {
                    Err(RunError::NewerSchema(NewerSchema { database, binary }))
                }
                _ => Err(RunError::Migrate(MigrateError::VersionMissing(missing))),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// The migrator over the embedded migrations.
pub fn migrator() -> Migrator {
    Migrator::with_migrations(
        MIGRATIONS
            .iter()
            .map(|&(version, description, sql)| {
                Migration::new(
                    version,
                    Cow::Borrowed(description),
                    MigrationType::Simple,
                    sql.into_sql_str(),
                    false,
                )
            })
            .collect(),
    )
}

/// Apply every pending migration as the owner role, then close the owner pool. Refuses ([`RunError::NewerSchema`])
/// when the database is newer than this binary.
pub async fn run(owner: PgConnectOptions) -> Result<(), RunError> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(owner)
        .await?;
    let result = apply(&pool).await;
    pool.close().await;
    result
}

/// Why [`run_and_harden`] failed. Holds no connection detail and no password.
#[derive(Debug)]
pub enum AppPasswordError {
    Migrate(MigrateError),
    /// The database is newer than this binary ([`NewerSchema`]): never retried.
    NewerSchema(NewerSchema),
    /// The password is not URL-safe base64 text of at least 32 characters.
    BadPassword,
    /// The owner URL's role may not change `locksmith_app` (it needs `CREATEROLE`, as the database's bootstrap user has).
    Alter(sqlx_core::Error),
    /// The roles could not be read or changed after the migrations.
    Roles(sqlx_core::Error),
}

impl std::fmt::Display for AppPasswordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Migrate(e) => write!(f, "migrations failed: {e}"),
            Self::NewerSchema(n) => n.fmt(f),
            Self::BadPassword => f.write_str("the app role password is not URL-safe base64"),
            Self::Alter(_) => f.write_str(
                "could not set the locksmith_app password: the owner URL's role needs CREATEROLE (use the database's bootstrap user)",
            ),
            Self::Roles(e) => write!(f, "could not check the database roles: {e}"),
        }
    }
}

/// A self-hosted start or `locksmith migrate` (gap C-7, [`crate::db_roles`]): make the missing roles without a login,
/// apply the migrations, give `locksmith_app` the install's own password when one is passed, and take the public
/// development logins away. Returns each role that still lets anyone in ([`crate::db_roles::Finding`]: this login may
/// not change it, no app password was passed and `locksmith_app` keeps the public one, or Postgres checks no
/// password): the caller refuses to start.
pub async fn run_and_harden(
    owner: PgConnectOptions,
    app_password: Option<&secrecy::SecretString>,
) -> Result<Vec<crate::db_roles::Finding>, AppPasswordError> {
    use secrecy::ExposeSecret as _;
    if let Some(password) = app_password {
        let pw = password.expose_secret();
        if pw.len() < 32
            || !pw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(AppPasswordError::BadPassword);
        }
    }
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        // Role statements hold password verifiers: no statement of this pool is ever logged.
        .connect_with(
            sqlx_core::connection::ConnectOptions::disable_statement_logging(owner.clone()),
        )
        .await
        .map_err(|e| AppPasswordError::Migrate(MigrateError::from(e)))?;
    let result = async {
        sqlx_core::query::query(crate::db_roles::PRE_CREATE)
            .execute(&pool)
            .await
            .map_err(AppPasswordError::Roles)?;
        apply(&pool).await.map_err(|e| match e {
            RunError::Migrate(e) => AppPasswordError::Migrate(e),
            RunError::NewerSchema(n) => AppPasswordError::NewerSchema(n),
        })?;
        if let Some(password) = app_password {
            crate::db_roles::set_password(&pool, crate::db_roles::APP, password)
                .await
                .map_err(AppPasswordError::Alter)?;
        }
        let mut found = crate::db_roles::harden(&pool, &owner)
            .await
            .map_err(AppPasswordError::Roles)?;
        if app_password.is_none() {
            let probe = crate::db_roles::probe(&owner, crate::db_roles::APP).await;
            if probe != crate::db_roles::Probe::Refused {
                found.push(crate::db_roles::Finding {
                    role: crate::db_roles::APP,
                    probe,
                    migrating_login: false,
                });
            }
        }
        Ok(found)
    }
    .await;
    pool.close().await;
    result
}

/// Retry [`run`] with backoff (1 s doubling to 30 s) until it succeeds, then mark `readiness`
/// migrated. Errors are logged without connection details. A database newer than this binary is
/// not retried: it is logged and returned, and the server stops.
pub async fn run_until_done(
    owner: PgConnectOptions,
    readiness: Arc<DbReadiness>,
) -> Result<(), NewerSchema> {
    let mut delay = Duration::from_secs(1);
    loop {
        match run(owner.clone()).await {
            Ok(()) => {
                readiness.set_migrated();
                tracing::info!("database migrations applied; owner pool closed");
                return Ok(());
            }
            Err(RunError::NewerSchema(n)) => {
                tracing::error!(
                    database_migration = n.database,
                    binary_migration = n.binary,
                    "cannot start: {n}"
                );
                return Err(n);
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in_s = delay.as_secs(), "database migrations failed");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migrations_match_the_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".sql"))
            .collect();
        on_disk.sort();
        assert_eq!(
            on_disk.len(),
            MIGRATIONS.len(),
            "embed every migration file"
        );
        for (name, &(version, _, sql)) in on_disk.iter().zip(MIGRATIONS) {
            assert!(name.starts_with(&format!("{version:04}_")), "{name}");
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("migrations")
                .join(name);
            assert_eq!(std::fs::read_to_string(path).unwrap(), sql, "{name}");
        }
    }

    /// No plaintext column anywhere. Only `secret_versions` (S2, decision 6) and the sealed tables named below may
    /// hold ciphertext, and only as `ciphertext` / `wrapped_dek` bytea.
    #[test]
    fn no_value_column_anywhere() {
        for &(version, _, sql) in MIGRATIONS {
            let code: String = sql
                .lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
                .to_lowercase();
            for banned in ["value ", "plaintext"] {
                assert!(!code.contains(banned), "migration defines `{banned}`");
            }
            // 19: C1 `oauth_token_material`, sealed OAuth token sets (gateway role only).
            // 51: `secret_shares`, values sealed to a link key only the link holds.
            // 107: `integration_credentials`, connection tokens sealed in the browser to an environment's key.
            // 146: `secret_changes`, a new value sealed in the browser, held until another user decides.
            if !matches!(version, 3 | 19 | 51 | 107 | 146) {
                assert!(!code.contains("ciphertext"), "migration {version}");
            }
        }
    }
}
