//! The end of a sign-in: what it opened.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// A sign-in's end, and its server

/// A finished sign-in to a server being saved.
pub(crate) struct Finished {
    pub credential_id: Uuid,
    pub client_id: Uuid,
}

/// The caller's own finished sign-in at `url`, not used yet.
pub(crate) async fn finished(
    c: &mut PgConnection,
    me: Option<Uuid>,
    flow_id: Uuid,
    url: &str,
) -> Result<Finished, ApiError> {
    let row: Option<(Uuid, Uuid)> = sql::query_as(
        "SELECT f.credential_id, f.mcp_oauth_client_id FROM integration_oauth_flows f \
         JOIN integration_credentials t ON t.id = f.credential_id \
         WHERE f.id = $1 AND f.created_by = $2 AND f.provider = $3 AND f.mcp_url = $4 \
           AND f.status = 'done' AND f.mcp_server_id IS NULL AND f.mcp_oauth_client_id IS NOT NULL \
           AND f.finished_at > now() - make_interval(secs => $5) \
         FOR UPDATE OF f",
    )
    .bind(flow_id)
    .bind(me)
    .bind(PROVIDER)
    .bind(url)
    .bind(CLAIM_WINDOW_SECS)
    .fetch_optional(c)
    .await?;
    let (credential_id, client_id) = row.ok_or_else(|| {
        ApiError::validation(
            "`credential.flow_id` is not your finished sign-in to this address, or it is too old: sign in again",
        )
    })?;
    Ok(Finished {
        credential_id,
        client_id,
    })
}

/// Gives a finished sign-in to its server, just saved: its client becomes the server's, and it becomes the caller's
/// own account there. A caller who has one signed in to it again: their default account goes on with the new sign-in.
pub(crate) async fn claim(
    c: &mut PgConnection,
    org: &OrgBinding,
    flow_id: Uuid,
    server_id: Uuid,
    url: &str,
) -> Result<(), ApiError> {
    let me = signed_in_user(org)?;
    let f = finished(c, Some(me), flow_id, url).await?;
    sql::query("UPDATE mcp_oauth_clients SET server_id = $2 WHERE id = $1")
        .bind(f.client_id)
        .bind(server_id)
        .execute(&mut *c)
        .await?;
    let default: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2 AND is_default FOR UPDATE",
    )
    .bind(server_id)
    .bind(me)
    .fetch_optional(&mut *c)
    .await?;
    let account = match default {
        Some(account) => {
            renew_account(c, account, me, &f).await?;
            account
        }
        None => {
            room_for_one(c, me, server_id).await?;
            add_account(c, org.org_id, server_id, me, &f, None).await?
        }
    };
    sql::query(
        "UPDATE integration_oauth_flows SET mcp_server_id = $2, mcp_account_id = $3 WHERE id = $1",
    )
    .bind(flow_id)
    .bind(server_id)
    .bind(account)
    .execute(&mut *c)
    .await?;
    let event = audit::mcp_server_changed(
        kind::MCP_ACCOUNT_CONNECTED,
        org.actor(),
        org.org_id,
        server_id,
    );
    audit::append(c, org.org_id, &event).await?;
    Ok(())
}

/// Removes the server's clients made for another address than `url` (all of them without one), and with them every
/// account that signed in through them.
pub(crate) async fn drop_clients(
    c: &mut PgConnection,
    server_id: Uuid,
    keep_url: Option<&str>,
) -> Result<(), ApiError> {
    sql::query("DELETE FROM mcp_oauth_clients WHERE server_id = $1 AND url IS DISTINCT FROM $2")
        .bind(server_id)
        .bind(keep_url)
        .execute(c)
        .await?;
    Ok(())
}

/// The user signed in to their account again.
async fn renew_account(
    c: &mut PgConnection,
    account_id: Uuid,
    user_id: Uuid,
    f: &Finished,
) -> Result<(), ApiError> {
    let updated = sql::query(
        "UPDATE mcp_server_accounts SET credential_id = $3, client_id = $4, status = 'connected', \
             refresh_lease_until = NULL, signed_in_at = now() WHERE id = $1 AND user_id = $2",
    )
    .bind(account_id)
    .bind(user_id)
    .bind(f.credential_id)
    .bind(f.client_id)
    .execute(c)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::not_found());
    }
    Ok(())
}

async fn add_account(
    c: &mut PgConnection,
    org_id: Uuid,
    server_id: Uuid,
    user_id: Uuid,
    f: &Finished,
    name: Option<String>,
) -> Result<Uuid, ApiError> {
    // One sign-in of a user at a time, so two popups never pick one name or both become the default.
    sql::query("SELECT 1 FROM memberships WHERE org_id = $1 AND user_id = $2 FOR UPDATE")
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *c)
        .await?;
    let names: Vec<String> = sql::query_scalar(
        "SELECT name FROM mcp_server_accounts WHERE server_id = $1 AND user_id = $2",
    )
    .bind(server_id)
    .bind(user_id)
    .fetch_all(&mut *c)
    .await?;
    let base = name.unwrap_or_else(|| "Account".to_owned());
    let name = free_name(&base, &names);
    Ok(sql::query_scalar(
        "INSERT INTO mcp_server_accounts (org_id, server_id, user_id, client_id, name, is_default, credential_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(org_id)
    .bind(server_id)
    .bind(user_id)
    .bind(f.client_id)
    .bind(name)
    .bind(names.is_empty())
    .bind(f.credential_id)
    .fetch_one(&mut *c)
    .await?)
}

/// `base`, or `base 2`, `base 3`... when it is taken.
pub(super) fn free_name(base: &str, taken: &[String]) -> String {
    let mut name = base.to_owned();
    let mut n = 2;
    while taken.contains(&name) {
        let short: String = base.chars().take(55).collect();
        name = format!("{short} {n}");
        n += 1;
    }
    name
}

/// The gateway stored a sign-in's token set. For a saved server it becomes the user's account now; for one being
/// added it waits for [`claim`].
pub(crate) async fn signed_in(
    c: &mut PgConnection,
    org_id: Uuid,
    flow_id: Uuid,
    credential_id: Uuid,
) -> Result<(), ApiError> {
    let row = sql::query(
        "SELECT mcp_url, mcp_server_id, mcp_account_id, mcp_account_name, mcp_oauth_client_id, created_by \
         FROM integration_oauth_flows WHERE id = $1",
    )
    .bind(flow_id)
    .fetch_one(&mut *c)
    .await?;
    let client_id: Uuid = row
        .try_get::<Option<Uuid>, _>("mcp_oauth_client_id")?
        .ok_or_else(|| ApiError::conflict("the sign-in has no client"))?;
    let Some(server_id) = row.try_get::<Option<Uuid>, _>("mcp_server_id")? else {
        return Ok(());
    };
    let user: Uuid = row
        .try_get::<Option<Uuid>, _>("created_by")?
        .ok_or_else(|| ApiError::bare(Kind::Internal))?;
    // Locked, so its address cannot change before the account is in.
    let server = load_server(c, server_id, true).await?;
    let url: String = row.try_get("mcp_url")?;
    if server.auth != ServerAuth::Oauth || server.url != url {
        return Err(ApiError::conflict("the server changed during the sign-in"));
    }
    let f = Finished {
        credential_id,
        client_id,
    };
    match row.try_get::<Option<Uuid>, _>("mcp_account_id")? {
        Some(account_id) => renew_account(c, account_id, user, &f).await?,
        None => {
            room_for_one(c, user, server_id).await?;
            let name = row.try_get("mcp_account_name")?;
            let account = add_account(c, org_id, server_id, user, &f, name).await?;
            sql::query("UPDATE integration_oauth_flows SET mcp_account_id = $2 WHERE id = $1")
                .bind(flow_id)
                .bind(account)
                .execute(&mut *c)
                .await?;
        }
    }
    let event = audit::mcp_server_changed(
        kind::MCP_ACCOUNT_CONNECTED,
        ls_audit::Actor::User(user),
        org_id,
        server_id,
    );
    audit::append(c, org_id, &event).await?;
    Ok(())
}

/// The authorization server no longer knows the flow's client: the next sign-in registers another.
pub(crate) async fn forget_client(c: &mut PgConnection, flow_id: Uuid) -> Result<(), ApiError> {
    sql::query(
        "UPDATE mcp_oauth_clients SET expires_at = now() WHERE source <> 'manual' \
           AND id = (SELECT mcp_oauth_client_id FROM integration_oauth_flows WHERE id = $1)",
    )
    .bind(flow_id)
    .execute(c)
    .await?;
    Ok(())
}
