//! The `/v1` resource API: orgs, projects, environments, secret metadata and write-only secret
//! versions.
//!
//! Handlers reach Postgres only through [`crate::db::Database::with_org`], bound to the org
//! from [`crate::auth::OrgBinding`]. Closures never set another org. Input types are all
//! `deny_unknown_fields`. Only `versions::NewSecretVersion` has a value field: it deserializes
//! straight into `SecretBytes` and has no `Debug`; no response type carries a value. The one
//! credential a response carries is an agent's enrollment secret (shown once, at registration or
//! rotation) and the short-lived agent token from `POST /v1/agent-tokens` (`agents.rs`).

pub(crate) mod access_grants;
pub(crate) mod access_requests;
pub(crate) mod account_deletion;
mod account_log;
pub(crate) mod agent_approvals;
mod agent_control;
pub(crate) mod agent_hooks;
mod agent_profiles;
pub mod agent_reach;
pub mod agent_sessions;
pub(crate) mod agent_sign_in;
pub(crate) mod agents;
mod announcements;
pub(crate) mod api_keys;
pub mod audit;
pub(crate) mod authenticator;
pub mod aws_role;
mod bindings;
mod comparison;
mod console_auth;
mod database_check;
pub(crate) mod default_environments;
pub(crate) mod devices;
pub mod diagnostics;
mod entitlements;
pub(crate) mod environments;
pub mod extract;
mod flags;
pub(crate) mod gateway_bindings;
pub mod gcp_access;
pub mod gcp_service_account;
pub(crate) mod github_app;
pub(crate) mod grant_batch;
mod holds;
mod hub_oauth;
mod identity_token_uses;
mod install_update;
pub(crate) mod integration_oauth;
pub(crate) mod integrations;
mod internal;
pub(crate) mod kms;
pub mod kubernetes;
mod live;
mod mcp;
pub mod mcp_oauth;
pub mod mcp_probe;
pub mod mcp_registry;
pub mod mcp_servers;
mod me;
mod me_setup;
pub(crate) mod members;
mod my_agent_tokens;
mod notifications;
mod oauth;
mod oauth_wag;
mod orgs;
pub(crate) mod password_reset;
mod permissions;
pub mod pki;
pub(crate) mod policies;
pub(crate) mod projects;
mod reseal;
mod responses;
pub(crate) mod scan;
pub(crate) mod scan_marks;
mod sealed;
pub mod sealed_versions;
pub(crate) mod secrets;
mod service_account_grants;
mod service_account_keys;
mod service_account_reads;
mod service_account_tokens;
mod service_account_trusts;
mod service_accounts;
mod session;
mod setup;
mod shares;
mod sign_in_code;
mod version_restore;
pub(crate) mod versions;
/// Ends passes that approvers just chosen would not have given: a private build calls it when it saves them.
pub use agent_approvals::end_passes_after_choosing;
/// Seals a value as a secret version: a paid build plants decoys with it.
pub use versions::seal_and_wrap;
mod workload_identities;
mod workload_tokens;
mod workspace_exports;

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_mcp_server::upstream::hidden;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

pub use members::InviteCreated;

use crate::app::AppState;
use crate::db::sql::{self, PgArguments, PgConnection, PgRow, Postgres, Row};
use crate::problem::ApiError;

/// The uuid of the row of `kind` named by public id `public` in the bound org: its own short transaction, for a
/// handler that needs the uuid before its main one (a role check that names the row). `404` when there is none.
pub(crate) async fn resolve(
    state: &AppState,
    org: crate::auth::OrgBinding,
    kind: crate::public_id::Kind,
    public: &str,
) -> Result<Uuid, ApiError> {
    if !kind.is(public) {
        return Err(ApiError::not_found());
    }
    let public = public.to_owned();
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { kind.resolve(c, &public).await })
        })
        .await
}

pub const MAX_NAME_CHARS: usize = 200;
pub const MAX_DESCRIPTION_CHARS: usize = 4096;
pub const DEFAULT_PAGE_LIMIT: u32 = 50;
pub const MAX_PAGE_LIMIT: u32 = 100;

/// The `/v1` routes (without layers or state), with their OpenAPI path items.
pub fn router() -> OpenApiRouter<AppState> {
    // Built in parts: one chain of every route makes a stack frame large enough, in a debug build, to overflow a
    // test thread's 2 MiB stack.
    let mut r = OpenApiRouter::new();
    r = r.merge(router_part_1());
    r = r.merge(router_part_2());
    r = r.merge(router_part_3());
    r = r.merge(router_part_4());
    r
}

#[inline(never)]
fn router_part_1() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(orgs::create, orgs::list))
        .routes(routes!(orgs::get_current))
        .routes(routes!(orgs::get_icon, orgs::set_icon))
        .routes(routes!(members::list))
        .routes(routes!(members::read, members::set_role, members::remove))
        .routes(routes!(members::invite, members::invites))
        .routes(routes!(members::invite_candidates))
        .routes(routes!(members::revoke))
        .routes(routes!(members::accept))
        .routes(routes!(members::preview))
        .routes(routes!(setup::claim))
        .routes(routes!(install_update::get))
        .routes(routes!(orgs::get_one, orgs::rename, orgs::delete))
        .routes(routes!(orgs::list_deleted))
        .routes(routes!(orgs::restore))
        .routes(routes!(
            default_environments::get,
            default_environments::put
        ))
        .routes(routes!(agent_hooks::get, agent_hooks::put))
        .routes(routes!(agent_sign_in::get, agent_sign_in::put))
        .routes(routes!(entitlements::get))
        .routes(routes!(permissions::mine))
        .routes(routes!(flags::list))
        .routes(routes!(agent_profiles::list))
        .routes(routes!(announcements::list))
        .routes(routes!(announcements::seen))
        .routes(routes!(live::stream))
        .routes(routes!(notifications::list))
        .routes(routes!(notifications::read_all))
        .routes(routes!(notifications::read))
        .routes(routes!(notifications::rules, notifications::set_rules))
        .routes(routes!(
            notifications::channels,
            notifications::set_channels
        ))
        .routes(routes!(notifications::test))
        .routes(routes!(agent_control::sessions))
        .routes(routes!(agent_control::session))
        .routes(routes!(agent_control::revoke_all))
        .routes(routes!(agent_control::revoke))
        .routes(routes!(agent_control::pause, agent_control::set_pause))
        .routes(routes!(holds::list))
        .routes(routes!(holds::place, holds::lift))
        .routes(routes!(holds::internal))
        .routes(routes!(agent_control::block, agent_control::unblock))
        .routes(routes!(
            agent_control::block_member,
            agent_control::unblock_member
        ))
        .routes(routes!(gateway_bindings::list, gateway_bindings::create))
        .routes(routes!(gateway_bindings::replace, gateway_bindings::delete))
        .routes(routes!(database_check::test))
        .routes(routes!(gateway_bindings::document))
        .routes(routes!(gateway_bindings::pin))
        .routes(routes!(mcp_servers::catalog))
        .routes(routes!(mcp_registry::list))
        .routes(routes!(mcp_servers::list, mcp_servers::create))
        .routes(routes!(
            mcp_servers::get_one,
            mcp_servers::update,
            mcp_servers::delete
        ))
        .routes(routes!(mcp_servers::set_icon))
        .routes(routes!(mcp_servers::check_connection))
        .routes(routes!(mcp_probe::probe))
        .routes(routes!(mcp_oauth::start_server_flow))
        .routes(routes!(mcp_oauth::start_account_flow))
        .routes(routes!(mcp_oauth::list_accounts))
        .routes(routes!(
            mcp_oauth::update_account,
            mcp_oauth::delete_account
        ))
        .routes(routes!(mcp_oauth::choose_account))
        .routes(routes!(mcp_oauth::store_client))
        .routes(routes!(mcp_oauth::agent_account))
        .routes(routes!(mcp_oauth::refresh_lease))
        .routes(routes!(mcp_oauth::store_refreshed))
        .routes(routes!(mcp_oauth::sign_in_ended))
        .routes(routes!(mcp_servers::tools))
        .routes(routes!(mcp_servers::review))
        .routes(routes!(mcp_servers::rules, mcp_servers::create_rule))
        .routes(routes!(mcp_servers::delete_rule))
        .routes(routes!(mcp_servers::check))
        .routes(routes!(mcp_servers::preview))
        .routes(routes!(mcp_servers::agent_access))
}

#[inline(never)]
fn router_part_2() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(mcp_servers::access_map))
        .routes(routes!(mcp_servers::rules_across))
        .routes(routes!(mcp_servers::decisions))
        .routes(routes!(mcp_servers::held::held_call))
        .routes(routes!(access_requests::agent_asks))
        .routes(routes!(agent_approvals::held_relay))
        .routes(routes!(agent_approvals::release_relay_pass))
        .routes(routes!(agent_approvals::relay_approval_status))
        .routes(routes!(mcp_servers::link_report))
        .routes(routes!(mcp_servers::check_spec))
        .routes(routes!(projects::roles))
        .routes(routes!(projects::create, projects::list))
        .routes(routes!(
            projects::get_one,
            projects::patch,
            projects::delete
        ))
        .routes(routes!(projects::set_avatar))
        .routes(routes!(environments::create, environments::list))
        .routes(routes!(environments::list_all))
        .routes(routes!(
            environments::get_one,
            environments::patch,
            environments::delete
        ))
        .routes(routes!(comparison::get))
        .routes(routes!(comparison::patch))
        .routes(routes!(secrets::create, secrets::list))
        .routes(routes!(secrets::list_all))
        .routes(routes!(secrets::get_one, secrets::patch, secrets::delete))
        .routes(routes!(secrets::usages))
        .routes(routes!(versions::create, versions::list))
        .routes(routes!(version_restore::restore))
        .routes(routes!(oauth::metadata_rfc8414_appended))
        .routes(routes!(oauth::metadata_oidc_appended))
        .routes(routes!(oauth::metadata_rfc8414_inserted))
        .routes(routes!(oauth::metadata_oidc_inserted))
        .routes(routes!(oauth::register))
        .routes(routes!(oauth::authorize))
        .routes(routes!(oauth::token))
        .routes(routes!(oauth::jwks))
        .routes(routes!(hub_oauth::consent))
        .routes(routes!(hub_oauth::authorize))
        .routes(routes!(hub_oauth::list_connections))
        .routes(routes!(hub_oauth::get_limits))
        .routes(routes!(hub_oauth::list_call_approvals))
        .routes(routes!(hub_oauth::update_connection))
        .routes(routes!(hub_oauth::revoke_connection))
        .routes(routes!(sealed::key))
        .routes(routes!(sealed::create))
        .routes(routes!(sealed::written))
        .routes(routes!(agents::create, agents::list))
        .routes(routes!(agents::get_one, agents::delete))
        .routes(routes!(agents::rotate_enrollment))
        .routes(routes!(agents::create_grant, agents::list_grants))
        .routes(routes!(agents::list_all_grants))
        .routes(routes!(policies::list))
        .routes(routes!(policies::set))
        .routes(routes!(policies::list_access, policies::give))
        .routes(routes!(policies::remove))
        .routes(routes!(access_requests::list, access_requests::ask))
        .routes(routes!(access_requests::get_one))
        .routes(routes!(access_requests::send))
        .routes(routes!(access_requests::decide))
        .routes(routes!(access_requests::withdraw))
        .routes(routes!(access_requests::extend))
        .routes(routes!(access_requests::end))
        .routes(routes!(access_grants::list, access_grants::give))
        .routes(routes!(access_grants::change, access_grants::remove))
        .routes(routes!(access_grants::restrict_secret))
        .routes(routes!(access_grants::restrict_environment))
        .routes(routes!(grant_batch::give))
        .routes(routes!(grant_batch::list_scopes))
        .routes(routes!(grant_batch::revoke_scope))
        .routes(routes!(agents::delete_grant))
        .routes(routes!(agents::set_agent_limits))
        .routes(routes!(agents::set_grant_limits))
        .routes(routes!(agent_approvals::list))
}

#[inline(never)]
fn router_part_3() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(agent_approvals::approve))
        .routes(routes!(agent_approvals::deny))
        .routes(routes!(agents::mint_token))
        .routes(routes!(my_agent_tokens::create))
        .routes(routes!(agents::jwks))
        .routes(routes!(
            workload_identities::create,
            workload_identities::list
        ))
        .routes(routes!(
            workload_identities::get_one,
            workload_identities::delete
        ))
        .routes(routes!(service_accounts::create, service_accounts::list))
        .routes(routes!(
            service_accounts::get_one,
            service_accounts::rename,
            service_accounts::delete
        ))
        .routes(routes!(service_accounts::pause, service_accounts::resume))
        .routes(routes!(
            service_account_trusts::create,
            service_account_trusts::list
        ))
        .routes(routes!(service_account_trusts::delete))
        .routes(routes!(
            service_account_grants::give,
            service_account_grants::list
        ))
        .routes(routes!(service_account_grants::remove))
        .routes(routes!(service_account_reads::read))
        .routes(routes!(service_account_reads::confirm))
        .routes(routes!(workspace_exports::start))
        .routes(routes!(workspace_exports::get))
        .routes(routes!(workspace_exports::approve))
        .routes(routes!(workspace_exports::deny))
        .routes(routes!(workspace_exports::read))
        .routes(routes!(workspace_exports::confirm))
        .routes(routes!(service_account_tokens::exchange))
        .routes(routes!(service_account_tokens::exchange_key))
        .routes(routes!(
            service_account_keys::get_access,
            service_account_keys::set_access
        ))
        .routes(routes!(
            service_account_keys::list_keys,
            service_account_keys::create_key
        ))
        .routes(routes!(workload_tokens::exchange))
        .routes(routes!(scan::create_source, scan::list_sources))
        .routes(routes!(scan::delete_source))
        .routes(routes!(scan::list_findings))
        .routes(routes!(scan::decide, scan::get_finding))
        .routes(routes!(scan::get_settings, scan::set_settings))
        .routes(routes!(scan::start_job))
        .routes(routes!(scan::report))
        .routes(routes!(session::sign_in))
        .routes(routes!(console_auth::login))
        .routes(routes!(console_auth::callback))
        .routes(routes!(console_auth::logout))
        .routes(routes!(console_auth::logout_all))
        .routes(routes!(session::sign_out))
        .routes(routes!(me::get, me::patch))
        .routes(routes!(account_log::list))
        .routes(routes!(
            account_deletion::get,
            account_deletion::schedule,
            account_deletion::undo
        ))
        .routes(routes!(api_keys::list, api_keys::create))
        .routes(routes!(api_keys::current))
        .routes(routes!(api_keys::get_settings, api_keys::set_settings))
        .routes(routes!(api_keys::revoke_found))
        .routes(routes!(api_keys::replace))
        .routes(routes!(api_keys::revoke))
        .routes(routes!(devices::list))
        .routes(routes!(devices::remove))
        .routes(routes!(devices::sign_out_others))
        .routes(routes!(me_setup::get, me_setup::patch))
        .routes(routes!(me::set_avatar, me::delete_avatar))
        .routes(routes!(me::set_default_workspace))
        .routes(routes!(me::accept_terms))
        .routes(routes!(sign_in_code::get, sign_in_code::send))
        .routes(routes!(sign_in_code::step_up))
        .routes(routes!(sign_in_code::verify))
        .routes(routes!(sign_in_code::set))
        .routes(routes!(authenticator::start, authenticator::remove))
        .routes(routes!(authenticator::confirm))
        .routes(routes!(sign_in_code::get_rules, sign_in_code::set_rules))
        .routes(routes!(sign_in_code::give_pass))
        .routes(routes!(password_reset::make_link))
        .routes(routes!(password_reset::request))
        .routes(routes!(password_reset::reset))
        .routes(routes!(audit::list_events))
        .routes(routes!(audit::status))
        .routes(routes!(audit::ledger))
        .routes(routes!(diagnostics::search))
        .routes(routes!(diagnostics::export))
        .routes(routes!(bindings::list))
        .routes(routes!(bindings::put_snapshot))
        .routes(routes!(mcp::list_tools))
        .routes(routes!(mcp::update_tool))
        .routes(routes!(mcp::list_clients))
        .routes(routes!(mcp::revoke_client))
        .routes(routes!(pki::list_authorities, pki::create_authority))
        .routes(routes!(pki::get_authority))
        .routes(routes!(pki::authority_chain))
        .routes(routes!(pki::disable_authority))
        .routes(routes!(pki::crl))
        .routes(routes!(pki::issue))
        .routes(routes!(pki::list_certificates))
        .routes(routes!(pki::get_certificate))
        .routes(routes!(pki::revoke))
        .routes(routes!(shares::list, shares::create))
        .routes(routes!(shares::revoke))
        .routes(routes!(shares::open))
        .routes(routes!(shares::check_link))
        .routes(routes!(shares::rewrap_target))
        .routes(routes!(kubernetes::list, kubernetes::create))
        .routes(routes!(kubernetes::remove))
        .routes(routes!(kubernetes::pull))
        .routes(routes!(kubernetes::rewrap_target))
        .routes(routes!(integrations::providers))
        .routes(routes!(integrations::list_connections))
}

#[inline(never)]
fn router_part_4() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            integrations::list_workspace_connections,
            integrations::create_connection
        ))
        .routes(routes!(
            integrations::update_connection,
            integrations::delete_connection
        ))
        .routes(routes!(integrations::connection_options))
        .routes(routes!(integrations::check_connection))
        .routes(routes!(integrations::share_connection))
        .routes(routes!(integrations::create_integration_credential))
        .routes(routes!(
            integrations::create_workspace_integration_credential
        ))
        .routes(routes!(sealed::workspace_key))
        .routes(routes!(sealed::project_integration_key))
        .routes(routes!(integration_oauth::oauth_apps))
        .routes(routes!(aws_role::aws_role))
        .routes(routes!(aws_role::secret_aws_role))
        .routes(routes!(aws_role::test_secret_aws_role))
        .routes(routes!(gcp_access::secret_gcp_access))
        .routes(routes!(gcp_access::test_secret_gcp_access))
        .routes(routes!(gcp_service_account::gcp_service_account))
        .routes(routes!(github_app::github_app))
        .routes(routes!(github_app::start_setup))
        .routes(routes!(integration_oauth::start_flow))
        .routes(routes!(integration_oauth::start_workspace_flow))
        .routes(routes!(integration_oauth::get_flow))
        .routes(routes!(integration_oauth::internal_start))
        .routes(routes!(integration_oauth::internal_exchange))
        .routes(routes!(integration_oauth::internal_finish))
        .routes(routes!(integration_oauth::refresh_lease))
        .routes(routes!(integration_oauth::store_refreshed))
        .routes(routes!(integrations::list_syncs))
        .routes(routes!(integrations::create_sync))
        .routes(routes!(
            integrations::update_sync,
            integrations::delete_sync
        ))
        .routes(routes!(integrations::run_sync))
        .routes(routes!(integrations::import_sync))
        .routes(routes!(integrations::store_imported))
        .routes(routes!(integrations::sync_spec))
        .routes(routes!(integrations::integration_check_spec))
        .routes(routes!(kms::create_key))
        .routes(routes!(kms::get_defaults, kms::set_defaults))
        .routes(routes!(kms::list_keys))
        .routes(routes!(kms::get_key, kms::update_key))
        .routes(routes!(kms::rotate_key))
        .routes(routes!(kms::schedule_deletion, kms::cancel_deletion))
        .routes(routes!(kms::list_versions))
        .routes(routes!(kms::public_key))
        .routes(routes!(kms::verify))
        .routes(routes!(kms::list_grants, kms::create_grant))
        .routes(routes!(kms::update_grant, kms::delete_grant))
        .routes(routes!(kms::internal_material))
        .routes(routes!(kms::internal_use))
        .routes(routes!(internal::material))
        .routes(routes!(pki::issuance))
        .routes(routes!(scan_marks::pending))
        .routes(routes!(scan_marks::store))
        .routes(routes!(reseal::pending))
        .routes(routes!(reseal::key))
        .routes(routes!(reseal::store))
        .routes(routes!(version_restore::target, version_restore::store))
        .routes(routes!(internal::agent_grants))
        .routes(routes!(internal::agent_tool_settings))
        .routes(routes!(internal::append_agent_mcp_call))
        .routes(routes!(internal::append_mcp_upstream_call))
        .routes(routes!(internal::upsert_agent_mcp_client))
        .routes(routes!(internal::revoked_agent_clients))
        .routes(routes!(agent_sessions::report))
        .routes(routes!(agent_sessions::conversation))
        .routes(routes!(agent_sessions::access))
        .routes(routes!(internal::append_event))
        .routes(routes!(internal::append_agent_refusal))
}

/// Append `event` to `org_id`'s ledger in its own tenant transaction.
pub(crate) async fn audit_append(
    state: &AppState,
    org_id: Uuid,
    event: ls_audit::Event,
) -> Result<(), ApiError> {
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                crate::audit::append(c, org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// Append `event` to `user`'s own account log in its own transaction (decision WA-2, migration 0122).
pub(crate) async fn account_append(
    state: &AppState,
    user: Uuid,
    event: ls_audit::Event,
) -> Result<(), ApiError> {
    state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move {
                crate::audit::append_account(c, user, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// Binds the workspace a link or key names without going through [`crate::db::Database::with_org`]. `404` when it is
/// deleted: nothing opens it then.
pub(crate) async fn bind_open_org(
    c: &mut crate::db::sql::PgConnection,
    org_id: Uuid,
) -> Result<(), ApiError> {
    crate::db::bind_org(c, org_id).await?;
    let open: Option<bool> =
        crate::db::sql::query_scalar("SELECT deleted_at IS NULL FROM orgs WHERE id = $1")
            .bind(org_id)
            .fetch_optional(c)
            .await?;
    if open == Some(true) {
        Ok(())
    } else {
        Err(ApiError::not_found())
    }
}

/// SQL column list shared by projects, environments and secrets.
macro_rules! common_cols {
    () => {
        "id, name, description, created_at, updated_at"
    };
}
pub(crate) use common_cols;

/// A `timestamptz` column as an [`OffsetDateTime`] in UTC (`timestamptz` decodes in the session
/// offset, and the API promises RFC 3339 UTC).
pub(crate) fn utc(row: &PgRow, column: &str) -> sql::Result<OffsetDateTime> {
    Ok(row
        .try_get::<OffsetDateTime, _>(column)?
        .to_offset(UtcOffset::UTC))
}

/// A nullable `timestamptz` column, as [`utc`] does.
pub(crate) fn utc_opt(row: &PgRow, column: &str) -> sql::Result<Option<OffsetDateTime>> {
    Ok(row
        .try_get::<Option<OffsetDateTime>, _>(column)?
        .map(|t| t.to_offset(UtcOffset::UTC)))
}

/// A fetched optional row mapped through `map`: `404` when there is no row.
pub(crate) fn one<T>(
    row: Option<PgRow>,
    map: impl FnOnce(&PgRow) -> sql::Result<T>,
) -> Result<T, ApiError> {
    row.as_ref()
        .map(map)
        .transpose()?
        .ok_or_else(ApiError::not_found)
}

/// Every fetched row mapped through `map`.
pub(crate) fn all<T>(
    rows: &[PgRow],
    map: impl FnMut(&PgRow) -> sql::Result<T>,
) -> Result<Vec<T>, ApiError> {
    rows.iter()
        .map(map)
        .collect::<sql::Result<Vec<_>>>()
        .map_err(ApiError::from)
}

/// `204 No Content` when a `DELETE` removed a row, else `404`.
pub(crate) fn deleted_or_404(rows_affected: u64) -> Result<StatusCode, ApiError> {
    if rows_affected > 0 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

/// `404` unless the `SELECT 1 ...` query finds a row (row-level security hides other orgs').
pub(crate) async fn exists_or_404(
    c: &mut PgConnection,
    query: sql::QueryScalar<'_, Postgres, i32, PgArguments>,
) -> Result<(), ApiError> {
    query
        .fetch_optional(c)
        .await?
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

/// `404` unless the project is in the bound workspace. A workspace role reaches every project without looking one up, so
/// a list of what a project holds asks this first: an unknown project is not an empty one.
pub(crate) async fn project_exists(c: &mut PgConnection, project_id: Uuid) -> Result<(), ApiError> {
    exists_or_404(
        c,
        sql::query_scalar("SELECT 1 FROM projects WHERE id = $1").bind(project_id),
    )
    .await
}

/// Refuses a name with a character that draws nothing or reorders the others: it can look like another name, or read as
/// something it is not. Joiners stay between letters that are not ASCII, where Persian, Hindi and emoji need them, and
/// so does the selector that gives a symbol its colour.
pub(crate) fn validate_visible(field: &str, name: &str) -> Result<(), ApiError> {
    let chars: Vec<char> = name.chars().collect();
    let shapes = |at: usize| {
        let drawn = |i: Option<usize>| {
            i.and_then(|i| chars.get(i))
                .is_some_and(|c| !c.is_ascii() && (*c == '\u{fe0f}' || !hidden(*c)))
        };
        match chars[at] {
            '\u{fe0f}' => drawn(at.checked_sub(1)),
            '\u{200c}' | '\u{200d}' => drawn(at.checked_sub(1)) && drawn(Some(at + 1)),
            _ => false,
        }
    };
    match (0..chars.len()).find(|&i| (chars[i].is_control() || hidden(chars[i])) && !shapes(i)) {
        None => Ok(()),
        Some(i) => Err(ApiError::validation(format!(
            "`{field}` has a hidden character (U+{:04X}): type the name instead of pasting it",
            u32::from(chars[i])
        ))),
    }
}

/// Names must be non-blank, bounded and with nothing hidden in them; descriptions bounded.
pub(crate) fn validate_name(name: &str) -> Result<(), ApiError> {
    validate_name_length(name)?;
    validate_visible("name", name)
}

/// The part of [`validate_name`] that holds for a name we did not choose or already have: one from a provider's import,
/// or one a `PATCH` or a whole list sends back unchanged.
pub(crate) fn validate_name_length(name: &str) -> Result<(), ApiError> {
    if name.trim().is_empty() {
        return Err(ApiError::validation("`name` must not be empty"));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(ApiError::validation(format!(
            "`name` must be at most {MAX_NAME_CHARS} characters"
        )));
    }
    Ok(())
}

/// The most characters in the name of a thing one sets up: a connection, a certificate authority.
const MAX_LABEL_CHARS: usize = 100;

/// Such a name without the spaces around it: not empty, bounded and with nothing hidden in it.
pub fn visible_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_LABEL_CHARS {
        return Err(ApiError::validation(format!(
            "`name` must be 1 to {MAX_LABEL_CHARS} characters"
        )));
    }
    validate_visible("name", name)?;
    Ok(name.to_owned())
}

/// A project's or environment's name is part of an address in the console and of a `smith` command.
pub(crate) fn validate_slug_name(name: &str) -> Result<(), ApiError> {
    validate_name(name)?;
    let ok = !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(ApiError::validation(
            "`name` takes lower case letters, digits and dashes, such as `billing-api`",
        ))
    }
}

/// A secret's name is the name of the environment variable a process reads it from.
pub(crate) fn validate_variable_name(name: &str) -> Result<(), ApiError> {
    validate_name(name)?;
    if name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(())
    } else {
        Err(ApiError::validation(
            "`name` takes upper case letters, digits and underscores, such as `STRIPE_API_KEY`",
        ))
    }
}

/// A `PATCH` checks only a name it changes: a resource that got its name before these rules, or from a provider's
/// import, can still be edited.
pub(crate) fn validate_rename(
    old: &str,
    new: Option<&str>,
    rule: fn(&str) -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    match new {
        Some(n) if n != old => rule(n),
        _ => Ok(()),
    }
}

pub(crate) fn validate_description(description: &str) -> Result<(), ApiError> {
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(ApiError::validation(format!(
            "`description` must be at most {MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    Ok(())
}

/// `PATCH` body for projects and secrets: name and description only (environments take `EnvironmentPatch`).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub name: Option<String>,
    pub description: Option<String>,
}

impl Patch {
    pub(crate) fn validate(&self) -> Result<(), ApiError> {
        if self.name.is_none() && self.description.is_none() {
            return Err(ApiError::validation(
                "provide `name` and/or `description` to change",
            ));
        }
        if let Some(n) = &self.name {
            validate_name_length(n)?;
        }
        if let Some(d) = &self.description {
            validate_description(d)?;
        }
        Ok(())
    }
}

/// `201 Created` with a `Location` header.
pub(crate) fn created<T: Serialize>(location: String, body: T) -> Response {
    let mut response = (StatusCode::CREATED, axum::Json(body)).into_response();
    // Locations are built from UUIDs, so they are always valid header values.
    if let Ok(v) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, v);
    }
    response
}

/// List query: `limit` (1 to 100, default 50) and the opaque `cursor` from a previous `next`.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PageParams {
    /// Page size, 1 to 100 (default 50).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
}

impl PageParams {
    /// For a list query with filters of its own, which reads `limit` and `cursor` itself.
    pub(crate) fn of(limit: Option<u32>, cursor: Option<String>) -> Self {
        Self { limit, cursor }
    }
}

/// The query of a list that answers in large pages of its own size: only the opaque `cursor` of a previous `next`.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CursorParams {
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
}

/// Rows in one page of a list that covers the whole workspace, so a client that needs all of it asks rarely.
pub(crate) const WHOLE_PAGE: u32 = 1000;

impl CursorParams {
    /// A page of [`WHOLE_PAGE`] rows.
    pub(crate) fn page(self) -> Result<Page, ApiError> {
        Ok(Page {
            limit: WHOLE_PAGE,
            after: self.after()?,
        })
    }

    /// The id to read after.
    pub(crate) fn after(self) -> Result<Option<Uuid>, ApiError> {
        after(self.cursor.as_deref())
    }
}

/// The id a cursor stands for.
pub(crate) fn after(cursor: Option<&str>) -> Result<Option<Uuid>, ApiError> {
    cursor
        .map(decode_cursor)
        .transpose()
        .map_err(|()| ApiError::validation("`cursor` is not valid"))
}

/// Cuts `rows`, fetched by id with a `LIMIT` of `max + 1`, to one page of `max`: the cursor of the next page, or
/// `None` on the last one.
pub(crate) fn cut_page(rows: &mut Vec<PgRow>, max: i64) -> Result<Option<String>, sql::Error> {
    let more = cap(rows, max);
    match rows.last() {
        Some(last) if more => Ok(Some(encode_cursor(last.try_get("id")?))),
        _ => Ok(None),
    }
}

/// Validated paging: fetch `limit + 1` rows after `after`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Page {
    pub limit: u32,
    pub after: Option<Uuid>,
}

impl Page {
    /// Rows to request, so one extra row says whether another page exists.
    pub fn fetch(&self) -> i64 {
        i64::from(self.limit) + 1
    }
}

impl PageParams {
    pub(crate) fn resolve(self) -> Result<Page, ApiError> {
        let limit = self.limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if limit == 0 || limit > MAX_PAGE_LIMIT {
            return Err(ApiError::validation(format!(
                "`limit` must be between 1 and {MAX_PAGE_LIMIT}"
            )));
        }
        let after = after(self.cursor.as_deref())?;
        Ok(Page { limit, after })
    }
}

/// An opaque cursor: base64url of the last id returned (keyset pagination on UUIDv7 ids).
fn encode_cursor(id: Uuid) -> String {
    URL_SAFE_NO_PAD.encode(id.as_bytes())
}

fn decode_cursor(cursor: &str) -> Result<Uuid, ()> {
    let bytes = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| ())?;
    Uuid::from_slice(&bytes).map_err(|_| ())
}

/// Cuts `rows`, fetched with a `LIMIT` of `max + 1`, to `max`: `true` when there were more. For lists that answer
/// whole with a `truncated` flag instead of paging.
pub(crate) fn cap<T>(rows: &mut Vec<T>, max: i64) -> bool {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let more = rows.len() > max;
    rows.truncate(max);
    more
}

/// One page of a list. `next` is absent on the last page.
#[derive(Debug, Serialize, ToSchema)]
pub struct Paged<T> {
    pub items: Vec<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

impl<T> Paged<T> {
    /// `rows` holds up to `page.fetch()` rows ordered by id.
    pub(crate) fn new(mut rows: Vec<T>, page: Page, id_of: impl Fn(&T) -> Uuid) -> Self {
        let next = if rows.len() > page.limit as usize {
            rows.truncate(page.limit as usize);
            rows.last().map(|r| encode_cursor(id_of(r)))
        } else {
            None
        };
        Self { items: rows, next }
    }

    /// Like [`Paged::new`] for items that name rows by public id: each row comes with its uuid, which only the
    /// cursor uses.
    pub(crate) fn keyed(rows: Vec<(Uuid, T)>, page: Page) -> Self {
        let paged = Paged::new(rows, page, |(id, _)| *id);
        Self {
            items: paged.items.into_iter().map(|(_, t)| t).collect(),
            next: paged.next,
        }
    }
}

#[cfg(test)]
mod name_tests {
    use super::validate_name;

    #[test]
    fn a_name_with_a_hidden_character_is_refused_and_every_script_is_not() {
        for bad in [
            "pay\u{200b}ments",
            "\u{202e}stnemyap",
            "pay\u{2066}ments",
            "pay\u{feff}",
            "pay\nments",
            "pay\tments",
            // Joiners and the colour selector join nothing here.
            "pay\u{200d}ments",
            "payments\u{200d}",
            "\u{200c}payments",
            "pay\u{fe0f}",
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        for good in [
            "Acme (EU) & Söhne",
            "\u{5ea}\u{5e9}\u{5dc}\u{5d5}\u{5de}\u{5d9}\u{5dd}",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            "\u{915}\u{94d}\u{200d}\u{937}",
            "Ops \u{2764}\u{fe0f}",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525} Ops",
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}",
        ] {
            assert!(validate_name(good).is_ok(), "{good:?}");
        }
    }
}
