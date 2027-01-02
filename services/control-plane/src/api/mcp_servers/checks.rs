//! Checking a server: the gateway signs in, lists its tools, and the answer is kept.

use super::*;

/// Keeps why a check failed on its row, and records the try in the audit log: the gateway may have sent the
/// credential to the server.
pub(crate) async fn note_check(
    state: &AppState,
    org: &OrgBinding,
    check_id: Uuid,
    secret_id: Option<Uuid>,
    outcome: &str,
) -> Result<(), ApiError> {
    let outcome = outcome.to_owned();
    let org = *org;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE mcp_server_checks SET outcome = $2 WHERE id = $1")
                    .bind(check_id)
                    .bind(&outcome)
                    .execute(&mut *c)
                    .await?;
                let reason = Text::parse(&outcome).map_err(|_| ApiError::bare(Kind::Internal))?;
                let event = audit::mcp_server_checked(
                    org.actor(),
                    org.org_id,
                    secret_id,
                    None,
                    Some(reason),
                );
                audit::append(c, org.org_id, &event).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await
}

/// What a failed check tells the person connecting, by the gateway's reason.
pub(crate) fn check_failed(reason: &str) -> &'static str {
    match reason {
        "upstream_unreachable" => {
            "Locksmith could not reach the server at that address: check the URL"
        }
        "upstream_timeout" => "the server took too long to answer: try again",
        "upstream_unavailable" => {
            "the server answered with an error status (HTTP 499 or above): it may be down, try again later"
        }
        "upstream_error" => "the server answered with an error: check the URL and try again",
        "upstream_unsupported" => "that address does not answer as an MCP server",
        "upstream_unauthorized" => {
            "the server refused the credential: check that the key is right and has not expired"
        }
        "upstream_oauth_required" => {
            "the server signs its users in with OAuth: sign in to it instead of sending a key"
        }
        "sign_in_needed" => "your sign-in to the server ended or was refused: sign in again",
        "sign_in_unavailable" => {
            "Locksmith could not use your sign-in to the server this time: try again"
        }
        "denied_address" => "that address is private or internal, and Locksmith may not reach it",
        "secret_too_short" => {
            "the credential's secret is too short: Locksmith uses values of at least 8 characters"
        }
        "secret_unavailable" | "secret_unusable" => {
            "Locksmith could not use the credential's secret: check its value"
        }
        "spec" => "that URL or credential cannot be used by Locksmith",
        _ => "Locksmith could not connect to the server",
    }
}

/// The tools a check listed, as the gateway reports them when an agent lists them. A tool the store would refuse
/// is left out (the gateway already checks them); at most [`MAX_TOOLS`].
pub(crate) fn seen_tools(tools: Vec<mcp_check::CheckedTool>) -> Vec<SeenTool> {
    tools
        .into_iter()
        .map(|t| SeenTool {
            name: t.name,
            title: t.title,
            description_sha256: t.description_sha256,
            description: t.description,
            read_only_hint: t.read_only_hint,
            destructive_hint: t.destructive_hint,
            input_schema: t.input_schema,
        })
        .filter(seen_tool_ok)
        .take(MAX_TOOLS)
        .collect()
}

/// Longest input schema the gateway sends, in bytes.
const MAX_INPUT_SCHEMA: usize = 20_000;

pub(super) fn seen_tool_ok(t: &SeenTool) -> bool {
    let hash_ok = t.description_sha256.as_deref().is_none_or(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    let schema_ok = t.input_schema.as_ref().is_none_or(|s| {
        // Postgres keeps no NUL in JSON; the gateway sends the digest of a schema that has one.
        let text = s.to_string();
        s.is_object() && text.len() <= MAX_INPUT_SCHEMA && !text.contains("\\u0000")
    });
    tool_name_ok(&t.name)
        && hash_ok
        && schema_ok
        && t.title.as_ref().is_none_or(|s| s.chars().count() <= 200)
        && t.description.as_ref().is_none_or(|s| {
            s.chars().count() <= MAX_DESCRIPTION && !s.chars().any(char::is_control)
        })
}

/// A reason the store keeps: the gateway's fixed slugs, anything else as `internal`.
pub(crate) fn outcome_slug(reason: &str) -> String {
    let ok = !reason.is_empty()
        && reason.len() <= 40
        && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    if ok { reason } else { "internal" }.to_owned()
}

/// Has the gateway check a saved server now (Check now and the daily re-check) and keeps the answer on the server:
/// its status, and the tools it listed. A server whose secret was deleted is not tried. If the server's settings
/// changed while the check ran, the answer is dropped: it described the old settings. A gateway that does not
/// answer changes nothing and is an error.
///
/// A server whose users sign in with OAuth is checked with the default account of `user`, else with no credential:
/// asking for a sign-in is then the answer of a server that works. One user's account that ended is theirs to sign in
/// to again, never the server's failure.
pub async fn check_saved(
    db: &crate::db::Database,
    checker: &dyn mcp_check::McpCheck,
    org_id: Uuid,
    server_id: Uuid,
    user: Option<Uuid>,
    actor: ls_audit::Actor,
) -> Result<McpServer, ApiError> {
    match check_once(db, checker, org_id, server_id, user, true, actor).await? {
        Some(server) => Ok(server),
        // The account did not work, which says nothing about the server: ask it with no credential.
        None => check_once(db, checker, org_id, server_id, user, false, actor)
            .await?
            .ok_or_else(|| ApiError::bare(Kind::Internal)),
    }
}

/// Keeps how one check ended, on its row and in the audit log: the gateway may have sent a credential.
async fn check_ended(
    c: &mut PgConnection,
    actor: ls_audit::Actor,
    org_id: Uuid,
    server_id: Uuid,
    secret_id: Option<Uuid>,
    check_id: Uuid,
    outcome: &str,
) -> Result<(), ApiError> {
    sql::query("UPDATE mcp_server_checks SET outcome = $2 WHERE id = $1")
        .bind(check_id)
        .bind(outcome)
        .execute(&mut *c)
        .await?;
    let reason = if outcome == "ok" {
        None
    } else {
        Some(Text::parse(outcome).map_err(|_| ApiError::bare(Kind::Internal))?)
    };
    let event = audit::mcp_server_checked(actor, org_id, secret_id, Some(server_id), reason);
    audit::append(c, org_id, &event).await?;
    Ok(())
}

/// One check of [`check_saved`], with the account of `user` only if `use_account`. `None`: that account's sign-in did
/// not work, and the server's status is as it was.
async fn check_once(
    db: &crate::db::Database,
    checker: &dyn mcp_check::McpCheck,
    org_id: Uuid,
    server_id: Uuid,
    user: Option<Uuid>,
    use_account: bool,
    actor: ls_audit::Actor,
) -> Result<Option<McpServer>, ApiError> {
    let started = db
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let s = load_server(c, server_id, false).await?;
                if s.auth == ServerAuth::SecretHeader && s.secret_id.is_none() {
                    return Ok::<_, ApiError>((s.updated_at, None, None, false, false));
                }
                let oauth = s.auth == ServerAuth::Oauth;
                let account = if oauth && use_account {
                    mcp_oauth::check_account(c, server_id, user).await?
                } else {
                    None
                };
                let auth = if oauth && account.is_none() {
                    ServerAuth::None
                } else {
                    s.auth
                };
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO mcp_server_checks (org_id, url, auth, secret_id, secret_version, header, \
                     template, created_by, oauth_credential_id, oauth_account_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                )
                .bind(org_id)
                .bind(&s.url)
                .bind(auth.as_str())
                .bind(s.secret_id)
                .bind(s.secret_version)
                .bind(&s.header)
                .bind(&s.template)
                .bind(user)
                .bind(account.map(|(_, credential)| credential))
                .bind(account.map(|(id, _)| id))
                .fetch_one(&mut *c)
                .await?;
                Ok((s.updated_at, Some(id), s.secret_id, oauth, account.is_some()))
            })
        })
        .await?;
    let (seen_at, check_id, secret_id, oauth, with_account) = started;
    let (outcome, tools) = match check_id {
        None => ("secret_unavailable".to_owned(), Vec::new()),
        Some(check_id) => match checker.run(org_id, check_id).await {
            Ok(mcp_check::Outcome::Tools(tools)) => ("ok".to_owned(), seen_tools(tools)),
            Ok(mcp_check::Outcome::Failed(reason))
                if oauth
                    && matches!(
                        reason.as_str(),
                        "upstream_oauth_required" | "upstream_unauthorized"
                    ) =>
            {
                ("ok".to_owned(), Vec::new())
            }
            Ok(mcp_check::Outcome::Failed(reason))
                if with_account
                    && matches!(reason.as_str(), "sign_in_needed" | "sign_in_unavailable") =>
            {
                db.with_org(org_id, move |c| {
                    Box::pin(async move {
                        check_ended(c, actor, org_id, server_id, secret_id, check_id, &reason).await
                    })
                })
                .await?;
                return Ok(None);
            }
            Ok(mcp_check::Outcome::Failed(reason)) => (outcome_slug(&reason), Vec::new()),
            Err(e) => {
                tracing::warn!(check_id = %check_id, reason = e.reason(), "mcp server re-check failed");
                db.with_org(org_id, move |c| {
                    Box::pin(async move {
                        let ended = "gateway_unavailable";
                        check_ended(c, actor, org_id, server_id, secret_id, check_id, ended).await
                    })
                })
                .await?;
                return Err(ApiError::new(
                    Kind::Unavailable,
                    "Locksmith did not answer, so the server could not be checked: try again",
                ));
            }
        },
    };
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            if let Some(check_id) = check_id {
                check_ended(c, actor, org_id, server_id, secret_id, check_id, &outcome).await?;
            }
            let current = load_server(c, server_id, true).await?;
            if current.updated_at != seen_at {
                return Ok(Some(current));
            }
            if !tools.is_empty() {
                record_tools(c, org_id, server_id, tools).await?;
            }
            // A working check ends a disconnect (the trigger of migration 0095); a failed one only shows its reason.
            let row = sql::query(concat!(
                "UPDATE mcp_servers SET check_outcome = $2, checked_at = now() WHERE id = $1 RETURNING ",
                server_columns!()
            ))
            .bind(server_id)
            .bind(&outcome)
            .fetch_one(&mut *c)
            .await?;
            let server = server_from_row(&row)?;
            audit::mcp_server_link_changed(
                c,
                actor,
                org_id,
                server_id,
                current.disconnected_at,
                server.disconnected_at,
            )
            .await?;
            Ok(Some(server))
        })
    })
    .await
}

/// Owners, admins and the server's stewards have the gateway check the server now: it reaches the server, signs in
/// and lists its tools. The answer becomes the server's status.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers/{server_id}/connection-check",
    operation_id = "check_mcp_server_connection",
    tag = "mcp",
    summary = "Check an MCP server's connection now",
    params(("server_id" = String, Path, description = "Server id")),
    responses(
        (status = 200, description = "The server with its new status", body = McpServer),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn check_connection(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(server_id): ApiPath<Uuid>,
) -> Result<Json<McpServer>, ApiError> {
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let server = load_server(c, server_id, false).await?;
                if power(c, &org, server.steward_group_id).await? == Power::Member {
                    return Err(org.refused(Permission::McpRules, ApiError::forbidden()));
                }
                Ok(())
            })
        })
        .await?;
    let checker = state.mcp_check().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "checking an MCP server needs the gateway, and none is set up (LOCKSMITH_GATEWAY_URL)",
        )
    })?;
    let server = check_saved(
        state.db(),
        checker.as_ref(),
        org.org_id,
        server_id,
        org.user,
        org.actor(),
    )
    .await?;
    Ok(Json(server))
}
