//! An invited person looks at the invite and accepts it.

use super::*;

/// What an invite link's page may show before its person signs in.
#[derive(Debug, Serialize, ToSchema)]
pub struct InvitePreview {
    /// The address the invite was sent to: the sign-in page fills it in.
    pub email: String,
    /// The name of the workspace the invite is to, as the invite email names it.
    pub workspace: String,
    /// The role the invite gives.
    pub role: OrgRole,
    /// `single_sign_on` when the workspace lets this person in only through its single sign-on, so the page offers
    /// no other way to make an account. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    pub sign_in: Option<InviteSignIn>,
}

/// The only way an invited person may sign in, when the workspace allows just one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum InviteSignIn {
    SingleSignOn,
}

/// `POST /v1/invites/preview`: the address an open invite is for, so the sign-in page can fill it
/// in. No sign-in needed: the link's token is the proof, and it shows only what its own invite
/// email already told its holder. Every failure is the same `404`, as for accept.
#[utoipa::path(
    post,
    path = "/v1/invites/preview",
    operation_id = "preview_invite",
    tag = "members",
    summary = "Read who an invite link is for, and to which workspace and role",
    description = "No sign-in needed. The token travels in the body. `404` for a token that is malformed, unknown, expired, revoked or used.",
    request_body = AcceptInvite,
    responses((status = 200, description = "The invite", body = InvitePreview), ReadErrors),
)]
pub async fn preview(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<AcceptInvite>,
) -> Result<Response, ApiError> {
    let token_hash = invite_hash(&state, &input.token).await?;
    let policy = state.sign_in_policy();
    let preview = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query("SELECT set_config('app.invite_hash', $1, true)")
                    .bind(hex::encode(token_hash))
                    .execute(&mut *c)
                    .await?;
                let Some(invite) = sql::query(
                    "SELECT org_id, email, role FROM invites WHERE token_hash = $1 \
                     AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
                )
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok::<_, ApiError>(None);
                };
                // The workspace's name, which the invite email already told the link's holder: read bound to it.
                let org: Uuid = invite.try_get("org_id")?;
                bind_org(c, org).await?;
                let workspace: Option<String> =
                    sql::query_scalar("SELECT name FROM orgs WHERE id = $1 AND deleted_at IS NULL")
                        .bind(org)
                        .fetch_optional(&mut *c)
                        .await?;
                let Some(workspace) = workspace else {
                    return Ok(None);
                };
                let email: String = invite.try_get("email")?;
                let sso_only = policy
                    .invite_needs_single_sign_on(&mut *c, org, &email.to_lowercase())
                    .await?;
                Ok(Some(InvitePreview {
                    email,
                    workspace,
                    role: role_col(&invite, "role")?,
                    sign_in: sso_only.then_some(InviteSignIn::SingleSignOn),
                }))
            })
        })
        .await?;
    let preview = preview.ok_or_else(ApiError::not_found)?;
    Ok(no_store(Json(preview).into_response()))
}

/// `POST /v1/invites/accept`. The invite belongs to another org than the one bound, so it is
/// reached through the transaction-local `app.invite_hash` and `app.login_user` settings
/// (migration 0023), which show exactly that invite and allow exactly one membership for the
/// invited role. Every failure is the same `404` (T6 decision 3): a token that is malformed,
/// unknown, expired, revoked or used, an address that does not match, or a person who is a
/// member already.
#[utoipa::path(
    post,
    path = "/v1/invites/accept",
    operation_id = "accept_invite",
    tag = "members",
    summary = "Accept an invite",
    request_body = AcceptInvite,
    responses(
        (status = 200, description = "Joined", body = AcceptedInvite),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn accept(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    org: Result<OrgBinding, ApiError>,
    ApiJson(input): ApiJson<AcceptInvite>,
) -> Result<Json<AcceptedInvite>, ApiError> {
    let token_hash = invite_hash(&state, &input.token).await?;
    let single_workspace = state.single_workspace().is_some();
    // Who is accepting, and the identity a policy may vouch for. The acceptance runs in the user's own account
    // (migration 0121), so someone in no workspace yet (an invited user, decision WA-2) can accept too.
    let identity_of = async |headers: &axum::http::HeaderMap| -> Result<_, ApiError> {
        let identity = match headers.get(axum::http::header::AUTHORIZATION) {
            Some(a) => crate::auth::human_identity(&state, a.as_bytes()).await.ok(),
            None => None,
        };
        Ok(match identity {
            Some(i) => Some(
                crate::sign_in_policy::vouched(&state, &i)
                    .await?
                    .into_owned(),
            ),
            None => None,
        })
    };
    let (me, identity) = match org {
        Ok(org) => (
            org.user.ok_or_else(ApiError::unauthenticated)?,
            identity_of(&headers).await?,
        ),
        // A user in no workspace yet: the invite is what brings them into one.
        Err(e) if e.kind == crate::problem::Kind::NoWorkspace && !single_workspace => {
            let authorization = headers.get(axum::http::header::AUTHORIZATION).ok_or(e)?;
            let (_, user) = crate::auth::human_login(&state, authorization.as_bytes()).await?;
            (user.user_id, identity_of(&headers).await?)
        }
        // A self-hosted install: a person with no user yet (or whose issuer did not verify their
        // email) gets in through the link itself, which accepts the invite as they become a user.
        Err(refused) if single_workspace => {
            let authorization = headers
                .get(axum::http::header::AUTHORIZATION)
                .ok_or(refused)?;
            let identity = crate::auth::human_identity(&state, authorization.as_bytes()).await?;
            let identity = crate::sign_in_policy::vouched(&state, &identity)
                .await?
                .into_owned();
            let user = crate::sign_in_policy::resolve(
                &state,
                &identity,
                crate::users::Admission::InviteLink(token_hash),
            )
            .await?;
            (user.user_id, Some(identity))
        }
        Err(refused) => return Err(refused),
    };
    let policy = state.sign_in_policy();
    let source = state.project_access();
    let accepted = state
        .db()
        .with_account(me, move |c| {
            Box::pin(async move {
                let user = sql::query(
                    "SELECT email, email_verified, links_by_email FROM users WHERE id = $1",
                )
                .bind(me)
                .fetch_optional(&mut *c)
                .await?;
                // A user the sign-in policy kept from linking by email (a workspace's connection vouched for it) is
                // trusted with an invite to its address only in a workspace the policy vouches for it in.
                let linkable = match &user {
                    Some(u) => u.try_get::<bool, _>("links_by_email")?,
                    None => false,
                };
                sql::query(
                    "SELECT set_config('app.login_user', $1, true), \
                            set_config('app.invite_hash', $2, true)",
                )
                .bind(me.to_string())
                .bind(hex::encode(token_hash))
                .execute(&mut *c)
                .await?;
                // The row lock makes the invite single use: a second accept waits here, then
                // finds it accepted.
                let invite = sql::query(
                    "SELECT id, org_id, email, role, access::text AS access FROM invites \
                     WHERE token_hash = $1 AND accepted_at IS NULL AND revoked_at IS NULL \
                       AND expires_at > now() FOR UPDATE",
                )
                .bind(token_hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let matches = |invited: &str, vouched: bool| -> sql::Result<bool> {
                    Ok(vouched && match &user {
                        Some(u) => {
                            u.try_get::<bool, _>("email_verified")?
                                && u.try_get::<Option<String>, _>("email")?
                                    .is_some_and(|e| e.to_lowercase() == invited)
                        }
                        None => false,
                    })
                };
                let Some(invite) = invite else {
                    // A self-hosted install accepts an invite at its person's first sign-in
                    // (`users::resolve_with`), before the console sends the link's token: answer
                    // that person as if this call had accepted it. Anyone else, and anyone on a
                    // shared install, gets the `404`.
                    if !single_workspace {
                        return Err(ApiError::not_found());
                    }
                    let accepted = sql::query(
                        "SELECT i.org_id, i.email, m.role FROM invites i \
                         JOIN memberships m ON m.org_id = i.org_id AND m.user_id = $2 \
                         WHERE i.token_hash = $1 AND i.accepted_at IS NOT NULL AND i.revoked_at IS NULL",
                    )
                    .bind(token_hash.as_slice())
                    .bind(me)
                    .fetch_optional(&mut *c)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                    let vouched = vouched_in(
                        c,
                        &policy,
                        identity.as_ref(),
                        linkable,
                        accepted.try_get("org_id")?,
                    )
                    .await?;
                    if !matches(&accepted.try_get::<String, _>("email")?, vouched)?
                        || crate::install::workspace_in(c).await?
                            != Some(accepted.try_get("org_id")?)
                    {
                        return Err(ApiError::not_found());
                    }
                    let role = role_col(&accepted, "role")?;
                    let org_id = PublicKind::Org
                        .of(c, accepted.try_get("org_id")?)
                        .await?
                        .ok_or_else(ApiError::not_found)?;
                    return Ok((accepted.try_get("org_id")?, AcceptedInvite { org_id, role }));
                };
                let invited: String = invite.try_get("email")?;
                let invite_id: Uuid = invite.try_get("id")?;
                let invite_org: Uuid = invite.try_get("org_id")?;
                let vouched =
                    vouched_in(c, &policy, identity.as_ref(), linkable, invite_org).await?;
                if !matches(&invited, vouched)? {
                    return Err(ApiError::not_found());
                }
                // A self-hosted install: only an invite to its workspace means anything.
                if single_workspace && crate::install::workspace_in(c).await? != Some(invite_org) {
                    return Err(ApiError::not_found());
                }
                // An invite made before a company's directory began managing the address is refused too.
                // It reads the invite's workspace, so the transaction is bound to it while it asks, then back.
                bind_org(c, invite_org).await?;
                if let Some(why) = policy.invite_refusal(c, invite_org, &invited).await? {
                    return Err(ApiError::conflict(why));
                }
                let role = role_col(&invite, "role")?;
                // The membership goes in while the invite is still open: that is what its
                // insert policy checks.
                let joined = sql::query(
                    "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3) \
                     ON CONFLICT (org_id, user_id) DO NOTHING",
                )
                .bind(invite_org)
                .bind(me)
                .bind(role.as_str())
                .execute(&mut *c)
                .await?
                .rows_affected();
                if joined == 0 {
                    return Err(ApiError::not_found());
                }
                sql::query("UPDATE invites SET accepted_at = now() WHERE id = $1")
                    .bind(invite_id)
                    .execute(&mut *c)
                    .await?;
                // The ledger event belongs to the invite's org, so the rest of the transaction
                // is bound to it: its chain is only writable from inside that org.
                bind_org(c, invite_org).await?;
                let event = audit::invite_accepted(me, invite_org, invite_id, role_text(role)?);
                audit::append(c, invite_org, &event).await?;
                // The groups and project roles the invite gives, after the membership they hang on.
                let access: InviteAccess = json_col(&invite, "access")?;
                if !access.is_empty() {
                    source.joined(c, invite_org, me, &access).await?;
                }
                let org_id = PublicKind::Org
                    .of(c, invite_org)
                    .await?
                    .ok_or_else(ApiError::not_found)?;
                Ok((invite_org, AcceptedInvite { org_id, role }))
            })
        })
        .await?;
    let (joined_org, accepted) = accepted;
    // The workspace they just joined is where a request that names none acts next.
    crate::users::remember_last_org(state.db(), me, joined_org).await;
    Ok(Json(accepted))
}

/// Whether the user accepting an invite in `org` is trusted with an invite to their address: a user who links by email
/// always is, and one the sign-in policy kept from it (a workspace's connection vouched for it) only when the policy
/// vouches for this sign-in in `org` ([`crate::sign_in_policy::SignInPolicy::admits`]). Leaves the transaction bound to
/// `org`.
async fn vouched_in(
    c: &mut sql::PgConnection,
    policy: &std::sync::Arc<dyn crate::sign_in_policy::SignInPolicy>,
    identity: Option<&crate::auth::human::HumanIdentity>,
    linkable: bool,
    org: Uuid,
) -> Result<bool, ApiError> {
    if linkable {
        return Ok(true);
    }
    let Some(identity) = identity else {
        return Ok(false);
    };
    bind_org(c, org).await?;
    let admit = policy.admits(c, identity, org).await?;
    Ok(admit.invite)
}

/// The groups and project roles an invite asks for, by internal id: `400` for one that is not in the bound workspace,
/// or a project named twice. Run in the inviting transaction, so every lookup is the workspace's own.
pub(super) async fn invite_access(
    c: &mut PgConnection,
    groups: &[String],
    projects: &[InviteProject],
) -> Result<InviteAccess, ApiError> {
    let mut access = InviteAccess::default();
    for g in groups {
        let id = body_id(
            c,
            PublicKind::Group,
            g,
            "`groups` names a group that is not in this workspace",
        )
        .await?;
        if !access.groups.contains(&id) {
            access.groups.push(id);
        }
    }
    for p in projects {
        let id = body_id(
            c,
            PublicKind::Project,
            &p.project_id,
            "`projects` names a project that is not in this workspace",
        )
        .await?;
        if access.projects.iter().any(|x| x.project == id) {
            return Err(ApiError::validation("`projects` names a project twice"));
        }
        access.projects.push(InviteProjectRole {
            project: id,
            role: p.role,
        });
    }
    // The public id registry is the workspace's own already; the rows themselves are checked too (tenant-bound).
    let gs: i64 = sql::query_scalar("SELECT count(*) FROM groups WHERE id = ANY($1)")
        .bind(&access.groups)
        .fetch_one(&mut *c)
        .await?;
    let ids: Vec<Uuid> = access.projects.iter().map(|p| p.project).collect();
    let ps: i64 = sql::query_scalar("SELECT count(*) FROM projects WHERE id = ANY($1)")
        .bind(&ids)
        .fetch_one(&mut *c)
        .await?;
    if gs != access.groups.len() as i64 || ps != ids.len() as i64 {
        return Err(ApiError::validation(
            "a group or project the invite names is not in this workspace",
        ));
    }
    Ok(access)
}

/// An id in a request body: the edge layer has already turned a public id into its uuid ([`crate::public_id_layer`]);
/// a caller that reaches the handler without it names the row by public id.
async fn body_id(
    c: &mut PgConnection,
    kind: PublicKind,
    s: &str,
    message: &str,
) -> Result<Uuid, ApiError> {
    match Uuid::parse_str(s) {
        Ok(id) => Ok(id),
        Err(_) => kind.resolve_input(c, s, message).await,
    }
}
