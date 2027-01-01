//! What each route of the API asks of its caller, and the check that runs before any handler.
//!
//! [`ROUTES`] names every operation of the API once. The check ([`gate`]) finds the operation a request is for and refuses
//! it when it is not in the list, for everyone, so a route added without saying who may call it does not work instead of
//! being open. A route with [`Need::Permission`] is refused by [`OrgBinding`](crate::auth::OrgBinding), which every
//! such handler takes, as soon as the caller's role is read.
//!
//! The handlers keep their own checks: they see what the request is about (whose agent, which project), and the MCP
//! tools call the same code without passing here.
//!
//! `authz.lock` lists what each permission opens. `UPDATE_AUTHZ_LOCK=1 cargo test -p ls-control-plane --test authz_routes`
//! rewrites it; a change there is a change in what a role may do, and the owner reviews it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::{MatchedPath, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::Permission;
use super::key_access;
use crate::api_keys::Asked;
use crate::problem::ApiError;

/// Who may call a route, before its handler looks at what the request is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Anyone: a health probe, a sign-in step, or a route whose own secret (a link, a code, a token) is the proof.
    Public,
    /// Another Locksmith service, by the service token.
    Service,
    /// A signed-in user, in any workspace or none.
    SignedIn,
    /// Any member of the workspace. The handler shows or changes what is theirs, and more with a permission.
    Member,
    /// A member; the handler asks for their role or grant on the project.
    Project,
    /// A holder of the permission.
    Permission(Permission),
}

/// Every operation of the API and its [`Need`].
pub const ROUTES: &[(Need, &[&str])] = &[
    (
        Need::Public,
        &[
            "auth_callback",
            "auth_login",
            "auth_logout",
            "auth_logout_all",
            "check_share",
            "claim_setup",
            "create_agent_token",
            "create_oauth_token",
            "create_service_account_token",
            "create_service_account_token_from_key",
            "create_scan_job",
            "create_scan_report",
            "create_workload_token",
            "get_healthz",
            "get_jwks",
            "get_oauth_jwks",
            "get_oauth_metadata",
            "get_oauth_metadata_inserted",
            "get_oauth_openid_configuration",
            "get_oauth_openid_configuration_inserted",
            "get_readyz",
            "open_share",
            "preview_invite",
            "pull_kubernetes_secrets",
            "read_service_account_secrets",
            "register_oauth_client",
            "request_password_reset",
            "reset_password",
            "revoke_found_api_key",
        ],
    ),
    (
        Need::Service,
        &[
            "agent_access_request",
            "append_agent_mcp_call",
            "append_agent_refusal",
            "append_audit_event",
            "append_kms_use",
            "append_mcp_upstream_call",
            "confirm_service_account_read",
            "confirm_workspace_export",
            "decide_mcp_tools",
            "end_mcp_account_sign_in",
            "exchange_oauth_flow",
            "finish_oauth_flow",
            "get_integration_check",
            "get_internal_agent_access",
            "get_internal_agent_grants",
            "get_internal_agent_tool_settings",
            "get_internal_kms_key_material",
            "get_internal_revoked_agent_clients",
            "get_internal_workspace_holds",
            "get_kubernetes_cluster_rewrap_target",
            "get_mcp_agent_account",
            "get_mcp_server_check",
            "get_org_bindings_document",
            "get_reseal_key",
            "get_secret_version_material",
            "get_share_rewrap_target",
            "get_sync_spec",
            "get_version_restore_target",
            "hold_mcp_call",
            "hold_relay_call",
            "lease_mcp_account_refresh",
            "lease_oauth_refresh",
            "list_reseal_pending",
            "list_scan_marks_pending",
            "name_agent_conversation",
            "pin_org_binding",
            "put_gateway_bindings",
            "put_resealed_dek",
            "put_restored_version",
            "put_scan_marks",
            "read_certificate_issuance",
            "read_relay_approval",
            "release_relay_pass",
            "report_agent_sessions",
            "report_mcp_link",
            "start_oauth_flow_internal",
            "store_imported_values",
            "store_mcp_oauth_client",
            "store_refreshed_mcp_account",
            "store_refreshed_oauth_credential",
            "upsert_agent_mcp_client",
        ],
    ),
    (
        Need::SignedIn,
        &[
            "accept_invite",
            "accept_terms",
            "auth_sign_in",
            "auth_sign_out",
            "confirm_my_authenticator",
            "create_org",
            "delete_my_account",
            "delete_my_authenticator",
            "delete_my_avatar",
            "delete_my_device",
            "get_me",
            "get_my_deletion",
            "get_sign_in_code",
            "keep_my_account",
            "list_deleted_orgs",
            "list_my_account_events",
            "list_my_devices",
            "mark_announcements_seen",
            "patch_me",
            "restore_org",
            "send_sign_in_code",
            "send_step_up_code",
            "set_my_avatar",
            "set_my_default_workspace",
            "set_sign_in_code_setting",
            "sign_out_my_other_devices",
            "start_my_authenticator",
            "verify_sign_in_code",
        ],
    ),
    (
        Need::Member,
        &[
            "approve_agent_approval",
            "authorize_hub_connection",
            "block_agent",
            "check_mcp_server_connection",
            "create_api_key",
            "create_my_agent_token",
            "delete_agent",
            "delete_mcp_account",
            "deny_agent_approval",
            "get_agent",
            "get_agent_pause",
            "get_agent_session",
            "get_agent_hooks",
            "get_agent_sign_in",
            "get_audit_status",
            "get_certificate",
            "get_certificate_authority",
            "get_certificate_authority_chain",
            "get_certificate_revocation_list",
            "get_api_key_settings",
            "get_current_api_key",
            "get_current_org",
            "get_default_environments",
            "get_entitlements",
            "get_hub_access_limits",
            "get_integration_aws_role",
            "get_integration_gcp_service_account",
            "get_kms_defaults",
            "get_mcp_server",
            "get_member",
            "get_my_permissions",
            "get_my_setup",
            "get_org",
            "get_org_icon",
            "get_sign_in_rules",
            "get_workload_identity",
            "list_agent_approvals",
            "list_agent_profiles",
            "list_agent_sessions",
            "list_agents",
            "list_announcements",
            "list_api_keys",
            "list_audit_events",
            "list_bindings",
            "list_certificate_authorities",
            "list_certificates",
            "list_flags",
            "list_gateway_bindings",
            "list_hub_call_approvals",
            "list_hub_connections",
            "list_integration_oauth_apps",
            "list_integration_providers",
            "list_mcp_accounts",
            "list_mcp_catalog",
            "list_mcp_clients",
            "list_mcp_registry",
            "list_mcp_rules",
            "list_mcp_server_tools",
            "list_mcp_servers",
            "list_mcp_tool_settings",
            "list_members",
            "list_notifications",
            "list_orgs",
            "list_policies",
            "list_workload_identities",
            "list_workspace_holds",
            "open_live_stream",
            "patch_my_setup",
            "read_all_notifications",
            "read_notification",
            "remove_member",
            "replace_api_key",
            "review_mcp_tool",
            "revoke_agent_session",
            "revoke_api_key",
            "revoke_hub_connection",
            "revoke_mcp_client",
            "rotate_agent_enrollment_secret",
            "set_agent_grant_limits",
            "set_agent_limits",
            "set_mcp_agent_account",
            "start_mcp_account_oauth_flow",
            "unblock_agent",
            "update_hub_connection",
            "update_mcp_account",
            "update_mcp_server",
        ],
    ),
    (
        Need::Project,
        &[
            "authorize_oauth_client",
            "cancel_kms_key_deletion",
            "change_access_grant",
            "check_connection",
            "check_mcp_access",
            "connection_options",
            "create_access_request",
            "create_agent_grant",
            "create_connection",
            "create_environment",
            "create_integration_credential",
            "create_kms_grant",
            "create_kms_key",
            "create_mcp_rule",
            "create_project",
            "create_sealed_secret_version",
            "create_secret",
            "create_secret_version",
            "create_share",
            "create_kubernetes_cluster",
            "create_sync",
            "decide_access_request",
            "delete_agent_grant",
            "delete_connection",
            "delete_environment",
            "delete_kms_grant",
            "delete_mcp_rule",
            "delete_project",
            "delete_secret",
            "delete_sync",
            "end_access_request",
            "extend_access_request",
            "get_access_request",
            "get_agent_mcp_access",
            "get_environment",
            "get_environment_comparison",
            "get_hub_consent",
            "get_kms_key",
            "get_kms_public_key",
            "get_mcp_access_map",
            "get_oauth_flow",
            "get_project",
            "get_project_integration_seal_key",
            "get_project_roles",
            "get_seal_key",
            "get_secret_write",
            "get_secret",
            "get_secret_aws_role",
            "get_secret_gcp_access",
            "give_access_grant",
            "give_grants",
            "give_production_access",
            "give_service_account_grant",
            "import_sync",
            "list_access_grants",
            "list_access_requests",
            "list_agent_grants",
            "list_agent_scope_grants",
            "list_all_agent_grants",
            "list_all_environments",
            "list_all_secrets",
            "list_connections",
            "list_environments",
            "list_kms_grants",
            "list_kms_key_versions",
            "list_kms_keys",
            "list_mcp_rules_across_servers",
            "list_production_access",
            "list_projects",
            "list_secret_usages",
            "list_secret_versions",
            "list_secrets",
            "list_service_account_grants",
            "list_shares",
            "list_kubernetes_clusters",
            "list_syncs",
            "preview_mcp_access",
            "remove_access_grant",
            "remove_production_access",
            "remove_service_account_grant",
            "restore_secret_version",
            "revoke_agent_scope_grant",
            "remove_kubernetes_cluster",
            "revoke_share",
            "rotate_kms_key",
            "run_sync",
            "schedule_kms_key_deletion",
            "send_access_request",
            "set_environment_restricted",
            "set_project_avatar",
            "set_secret_restricted",
            "share_connection",
            "start_oauth_flow",
            "update_connection",
            "update_environment",
            "update_environment_comparison",
            "update_kms_grant",
            "update_kms_key",
            "update_project",
            "update_secret",
            "update_sync",
            "verify_kms_signature",
            "withdraw_access_request",
        ],
    ),
    (
        Need::Permission(Permission::WorkspaceExport),
        &[
            "approve_workspace_export",
            "deny_workspace_export",
            "get_workspace_export",
            "read_workspace_export",
            "start_workspace_export",
        ],
    ),
    (
        Need::Permission(Permission::DiagnosticsExport),
        &["export_diagnostic_logs", "list_diagnostic_logs"],
    ),
    (
        Need::Permission(Permission::AgentsStop),
        &[
            "block_member_agents",
            "revoke_all_agent_sessions",
            "set_agent_pause",
            "unblock_member_agents",
        ],
    ),
    (
        Need::Permission(Permission::AgentsManage),
        &[
            "create_agent",
            "create_workload_identity",
            "delete_workload_identity",
            "set_agent_hooks",
            "set_agent_sign_in",
        ],
    ),
    (
        Need::Permission(Permission::ServiceAccountsManage),
        &[
            "create_service_account",
            "create_service_account_api_key",
            "create_service_account_trust",
            "delete_service_account",
            "delete_service_account_trust",
            "get_service_account",
            "get_service_account_access",
            "list_service_account_api_keys",
            "list_service_account_trusts",
            "list_service_accounts",
            "pause_service_account",
            "rename_service_account",
            "resume_service_account",
            "set_service_account_access",
        ],
    ),
    (
        Need::Permission(Permission::ScanningView),
        &[
            "get_scan_finding",
            "get_scan_settings",
            "list_scan_findings",
            "list_scan_sources",
        ],
    ),
    (
        Need::Permission(Permission::ScanningManage),
        &[
            "create_scan_source",
            "decide_scan_finding",
            "delete_scan_source",
            "set_scan_settings",
        ],
    ),
    (
        Need::Permission(Permission::AuditView),
        &["get_audit_ledger"],
    ),
    (
        Need::Permission(Permission::BindingsManage),
        &[
            "create_gateway_binding",
            "delete_gateway_binding",
            "replace_gateway_binding",
            "test_gateway_binding",
            "test_secret_aws_role",
            "test_secret_gcp_access",
        ],
    ),
    (
        Need::Permission(Permission::WorkspaceSettings),
        &[
            "get_install_update",
            "rename_org",
            "set_default_environments",
            "set_kms_defaults",
            "set_org_icon",
        ],
    ),
    (
        Need::Permission(Permission::WorkspaceDelete),
        &["delete_org"],
    ),
    (
        Need::Permission(Permission::ConnectionsManage),
        &[
            "create_workspace_integration_credential",
            "get_workspace_seal_key",
            "list_workspace_connections",
            "start_workspace_oauth_flow",
        ],
    ),
    (
        Need::Permission(Permission::GithubAppManage),
        &[
            "get_integration_github_app",
            "start_integration_github_app_setup",
        ],
    ),
    (
        Need::Permission(Permission::McpServers),
        &[
            "create_mcp_server",
            "delete_mcp_server",
            "probe_mcp_server",
            "set_mcp_server_icon",
            "start_mcp_server_oauth_flow",
        ],
    ),
    (
        Need::Permission(Permission::McpRules),
        &["update_mcp_tool_setting"],
    ),
    (
        Need::Permission(Permission::NotificationsManage),
        &[
            "get_notification_channels",
            "list_notification_rules",
            "set_notification_channels",
            "set_notification_rules",
            "test_notification_channels",
        ],
    ),
    (
        Need::Permission(Permission::HoldsManage),
        &["lift_workspace_hold", "place_workspace_hold"],
    ),
    (
        Need::Permission(Permission::MembersView),
        &["list_invite_candidates", "list_invites"],
    ),
    (
        Need::Permission(Permission::MembersInvite),
        &["create_invite", "revoke_invite"],
    ),
    (
        Need::Permission(Permission::MembersRoles),
        &["set_member_role"],
    ),
    (
        Need::Permission(Permission::SignInRecover),
        &["give_sign_in_pass", "make_password_reset_link"],
    ),
    (
        Need::Permission(Permission::SignInRules),
        &["set_sign_in_rules"],
    ),
    (
        Need::Permission(Permission::CertificatesManage),
        &[
            "create_certificate_authority",
            "disable_certificate_authority",
            "issue_certificate",
            "revoke_certificate",
        ],
    ),
    (
        Need::Permission(Permission::ApiKeysManage),
        &["set_api_key_settings"],
    ),
    (
        Need::Permission(Permission::PoliciesManage),
        &["set_policy"],
    ),
];

/// The parts of an answer that take a permission to see: the permission, the schema and its fields. The handler leaves
/// them out (`null`, or `false` for a flag) for anyone else, so the console never receives what it must hide. A user's
/// own agents are no exception for addresses.
pub const FIELDS: &[(Permission, &str, &[&str])] = &[
    (
        Permission::AgentsView,
        "AgentSession",
        &["ip", "user_agent"],
    ),
    (Permission::AgentsView, "ProfileMcp", &["ip", "user_agent"]),
    (
        Permission::AgentsView,
        "ProfileConnected",
        &["ip", "location", "user_agent"],
    ),
    (
        Permission::AgentsView,
        "ProfileUsage",
        &["last_ip", "last_user_agent"],
    ),
    (
        Permission::McpRules,
        "McpServer",
        &["header", "secret_id", "secret_version", "template"],
    ),
    (Permission::DecoysView, "Secret", &["decoy"]),
];

/// The need of one operation, by its operation id.
pub fn need_of(operation: &str) -> Option<Need> {
    ROUTES
        .iter()
        .find(|(_, ops)| ops.contains(&operation))
        .map(|(need, _)| *need)
}

/// The needs of the served routes, by path template and method.
#[derive(Debug, Clone, Default)]
pub struct Table(Arc<HashMap<String, Methods>>);

/// What each method of a path asks of a user, and of an API key.
type Methods = BTreeMap<String, (Option<Need>, Asked)>;

impl Table {
    /// Reads the operations of an OpenAPI document. An operation [`ROUTES`] does not name is kept as refused.
    pub fn of(api: &serde_json::Value) -> Self {
        let mut table: HashMap<String, Methods> = HashMap::new();
        for (path, item) in api["paths"].as_object().into_iter().flatten() {
            for (method, operation) in item.as_object().into_iter().flatten() {
                let Some(id) = operation["operationId"].as_str() else {
                    continue;
                };
                table.entry(path.clone()).or_default().insert(
                    method.to_ascii_uppercase(),
                    (need_of(id), Asked(key_access::rule_of(id))),
                );
            }
        }
        // The document itself is no operation of its own.
        table
            .entry("/openapi.json".to_owned())
            .or_default()
            .insert("GET".to_owned(), (Some(Need::Public), Asked(None)));
        Self(Arc::new(table))
    }

    /// What a request to `path` (the route's template) with `method` needs.
    fn find(&self, path: &str, method: &Method) -> Found {
        // A `GET` route answers `HEAD` too.
        let method = if method == Method::HEAD {
            "GET"
        } else {
            method.as_str()
        };
        let Some(methods) = self.0.get(path) else {
            return Found::Undeclared;
        };
        match methods.get(method) {
            Some((Some(need), asked)) => Found::Need(*need, *asked),
            Some((None, _)) => Found::Undeclared,
            None => Found::OtherMethods(methods.keys().cloned().collect::<Vec<_>>().join(",")),
        }
    }
}

enum Found {
    Need(Need, Asked),
    Undeclared,
    /// The path is served, by these methods only.
    OtherMethods(String),
}

/// Refuses a request to a route that does not say who may call it, and hands the route's [`Need`] to the extractors.
pub async fn gate(table: Table, mut request: Request, next: Next) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    // No route matched: the router's own `404`.
    let Some(path) = path else {
        return next.run(request).await;
    };
    match table.find(&path, request.method()) {
        Found::Need(need, asked) => {
            request.extensions_mut().insert(need);
            request.extensions_mut().insert(asked);
            next.run(request).await
        }
        Found::Undeclared => {
            tracing::error!(http.route = %path, "route refused: it declares no permission");
            ApiError::forbidden().into_response()
        }
        Found::OtherMethods(allow) => {
            let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
            if let Ok(allow) = HeaderValue::from_str(&allow) {
                response.headers_mut().insert(header::ALLOW, allow);
            }
            response
        }
    }
}

/// Every operation named in [`ROUTES`], and the ones named twice.
pub fn declared() -> (BTreeSet<&'static str>, Vec<&'static str>) {
    let mut seen = BTreeSet::new();
    let twice = ROUTES
        .iter()
        .flat_map(|(_, ops)| ops.iter().copied())
        .filter(|op| !seen.insert(*op))
        .collect();
    (seen, twice)
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;

    /// A router with one declared route and one whose operation [`ROUTES`] does not name, both answering `200`.
    fn app() -> Router {
        let table = Table::of(&serde_json::json!({"paths": {
            "/healthz": {"get": {"operationId": "get_healthz"}},
            "/new/{id}": {"get": {"operationId": "not_in_the_list"}},
        }}));
        Router::new()
            .route("/healthz", get(async || "ok"))
            .route("/new/{id}", get(async || "ok"))
            .route("/not-in-the-document", get(async || "ok"))
            .route_layer(axum::middleware::from_fn(move |request, next| {
                gate(table.clone(), request, next)
            }))
    }

    async fn status(method: &str, path: &str) -> u16 {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        app().oneshot(request).await.unwrap().status().as_u16()
    }

    #[tokio::test]
    async fn a_route_that_declares_nothing_is_refused_for_everyone() {
        assert_eq!(status("GET", "/healthz").await, 200);
        assert_eq!(status("HEAD", "/healthz").await, 200);
        assert_eq!(status("GET", "/new/1").await, 403);
        assert_eq!(status("GET", "/not-in-the-document").await, 403);
        assert_eq!(status("POST", "/healthz").await, 405);
        assert_eq!(status("GET", "/nowhere").await, 404);
    }
}
