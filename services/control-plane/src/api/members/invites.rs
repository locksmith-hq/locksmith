//! Invites: making, listing and revoking them.

use super::*;

/// A role on one project that an invite gives.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteProject {
    /// The project's public id.
    pub project_id: String,
    pub role: ProjectRole,
}

/// The most groups, and the most project roles, one invite carries.
const MAX_INVITE_GROUPS: usize = 50;

const MAX_INVITE_PROJECTS: usize = 100;

/// How many invites one workspace may make in a day (abuse control, launch gap C-6): each may send an email. A plan may
/// allow fewer.
const MAX_INVITES_PER_DAY: i64 = 100;

/// `POST /v1/orgs/current/invites`: an owner or admin invites an address. Only the token's hash
/// is stored and the token is returned this once. The inviter passes the token on (T6 decision 4); a server that
/// sends email also mails the link to the address (`emailed`).
#[utoipa::path(
    post,
    path = "/v1/orgs/current/invites",
    operation_id = "create_invite",
    tag = "members",
    summary = "Invite a person to the bound org",
    description = "Inviting an admin or owner asks for an email code entered in this sign-in in the last 10 minutes, as making a member one does (`403` step-up-required).",
    request_body = NewInvite,
    responses(
        (status = 201, description = "Created. The only response that carries the invite token.", body = InviteCreated),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invite(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiJson(input): ApiJson<NewInvite>,
) -> Result<Response, ApiError> {
    let body = make_invite(&state, org, Some(&session), input).await?;
    Ok(no_store((StatusCode::CREATED, Json(body)).into_response()))
}

/// Makes the invite and mails its link where the server sends email. A role above member takes a fresh second step in
/// the console's `session`: with none (an app), the invite can only be a member's.
pub(crate) async fn make_invite(
    state: &AppState,
    org: OrgBinding,
    session: Option<&HumanSession>,
    input: NewInvite,
) -> Result<InviteCreated, ApiError> {
    let email = clean_email(&input.email)?;
    let me = org.require_user(Permission::MembersInvite)?;
    // Inviting someone into a role above member gives that role, so it takes the permission to give it.
    match input.role {
        OrgRole::Owner => org.require(Permission::OwnersManage)?,
        OrgRole::Admin => org.require(Permission::MembersRoles)?,
        OrgRole::Member => {}
    }
    if input.role != OrgRole::Member {
        second_step::require_step_up(state, session.ok_or_else(ApiError::forbidden)?).await?;
    }
    let org_id = org.org_id;
    let role = input.role;
    let policy = state.sign_in_policy();
    let wants_access = !input.groups.is_empty() || !input.projects.is_empty();
    if wants_access {
        // Groups and project roles open secrets, so they take more than inviting a plain member does.
        org.require(Permission::MembersRoles)?;
        if input.groups.len() > MAX_INVITE_GROUPS || input.projects.len() > MAX_INVITE_PROJECTS {
            return Err(ApiError::validation(format!(
                "an invite carries at most {MAX_INVITE_GROUPS} groups and {MAX_INVITE_PROJECTS} project roles"
            )));
        }
        // The open build gives every member every project: there is nothing for an invite to give.
        if !state.project_access().applies_invite_access() {
            return Err(ApiError::new(
                Kind::PlanFeature,
                format!(
                    "{} is not included in this plan",
                    ls_entitlements::Feature::Groups.label()
                ),
            ));
        }
    }
    let (groups, projects) = (input.groups, input.projects);
    let opened = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let access = if wants_access {
                    plans::require(c, org_id, ls_entitlements::Feature::Groups).await?;
                    invite_access(c, &groups, &projects).await?
                } else {
                    InviteAccess::default()
                };
                open_invite(c, &policy, org_id, me, &email, role, &access).await
            })
        })
        .await?;
    Ok(opened.send(state).await)
}

/// An invite written and not yet mailed. No `Debug`: it carries the token.
pub(crate) struct OpenedInvite {
    invite: Invite,
    token: InviteToken,
    from: InviteFrom,
}

/// Writes an invite of `email` to the bound workspace, from `me`: `409` when the address is a member, is invited already
/// or may not be invited, `403 plan-limit` when there is no room, `429` past the daily cap. The caller has checked who
/// may do it and the address ([`clean_email`]), and mails it after the commit ([`OpenedInvite::send`]).
pub(crate) async fn open_invite(
    c: &mut PgConnection,
    policy: &std::sync::Arc<dyn crate::sign_in_policy::SignInPolicy>,
    org_id: Uuid,
    me: Uuid,
    email: &str,
    role: OrgRole,
    access: &InviteAccess,
) -> Result<OpenedInvite, ApiError> {
    let (token, token_hash) =
        InviteToken::mint().ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
    // One open invite per address, and none for a member: a second one would only
    // be a second seat and a second row for the same person.
    let taken = sql::query(
                    "SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id \
                       WHERE m.org_id = $1 AND lower(u.email) = $2) AS member, \
                     EXISTS (SELECT 1 FROM invites WHERE org_id = $1 AND lower(email) = $2 \
                       AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()) AS invited",
                )
                .bind(org_id)
                .bind(email)
                .fetch_one(&mut *c)
                .await?;
    if taken.try_get::<bool, _>("member")? {
        return Err(ApiError::conflict("this address is already a member"));
    }
    if taken.try_get::<bool, _>("invited")? {
        return Err(ApiError::conflict(
            "this address already has an open invite",
        ));
    }
    // A paid build refuses addresses a company's directory manages (they join by single sign-on).
    if let Some(why) = policy.invite_refusal(c, org_id, email).await? {
        return Err(ApiError::conflict(why));
    }
    // An expired invite no longer holds the address: it is revoked, so the new one may take its
    // place (the database keeps one open invite per address, migration 0091).
    sql::query(
        "UPDATE invites SET revoked_at = now() WHERE org_id = $1 AND email = $2 \
                     AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at <= now()",
    )
    .bind(org_id)
    .bind(email)
    .execute(&mut *c)
    .await?;
    // Each invite may send an email: a workspace makes at most so many a day, revoked ones included. One
    // invite of the workspace at a time counts and inserts, so concurrent requests cannot pass the cap.
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("invites-per-day:{org_id}"))
        .execute(&mut *c)
        .await?;
    let lately: i64 = sql::query_scalar(
        "SELECT count(*) FROM invites WHERE org_id = $1 AND created_at > now() - interval '1 day'",
    )
    .bind(org_id)
    .fetch_one(&mut *c)
    .await?;
    let most = plans::read(c, org_id)
        .await?
        .limits
        .invites_per_day
        .map_or(MAX_INVITES_PER_DAY, |n| n.min(MAX_INVITES_PER_DAY));
    if lately >= most {
        return Err(ApiError::new(
            Kind::TooManyRequests,
            format!("a workspace can send at most {most} invites a day; try again tomorrow"),
        ));
    }
    // An open invite holds a place: accepting it later is never refused.
    plans::room_for_user(c, org_id, email).await?;
    let row = sql::query(concat!(
                    "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at, access) \
                     VALUES ($1, $2, $3, $4, $5, now() + interval '7 days', $6::text::jsonb) RETURNING ",
                    invite_cols!()
                ))
                .bind(org_id)
                .bind(email)
                .bind(role.as_str())
                .bind(token_hash.as_slice())
                .bind(me)
                .bind(serde_json::to_string(access).map_err(|_| ApiError::bare(Kind::Internal))?)
                .fetch_one(&mut *c)
                .await
                .map_err(|e| {
                    // Another invite for the address was written at the same moment.
                    if e.as_database_error().is_some_and(|d| {
                        d.kind() == sqlx_core::error::ErrorKind::UniqueViolation
                            && d.constraint() == Some("invites_open_email_uidx")
                    }) {
                        ApiError::conflict("this address already has an open invite")
                    } else {
                        e.into()
                    }
                })?;
    let invite = invite_from_row(&row)?;
    let event = audit::member_invited(me, org_id, invite.key, role_text(role)?);
    audit::append(c, org_id, &event).await?;
    // Who invited, and to which workspace, for the email.
    let from = sql::query(
        "SELECT o.name AS workspace, coalesce(nullif(u.display_name, ''), u.email) AS inviter \
                       FROM orgs o LEFT JOIN users u ON u.id = $2 WHERE o.id = $1",
    )
    .bind(org_id)
    .bind(me)
    .fetch_optional(&mut *c)
    .await?;
    let from = InviteFrom {
        workspace: from.as_ref().and_then(|r| r.try_get("workspace").ok()),
        inviter: from.as_ref().and_then(|r| r.try_get("inviter").ok()),
    };
    Ok(OpenedInvite {
        invite,
        token,
        from,
    })
}

impl OpenedInvite {
    /// Mails the link where the server sends email.
    pub(crate) async fn send(self, state: &AppState) -> InviteCreated {
        let Self {
            invite,
            token,
            from,
        } = self;
        // A server that sends email mails the link too (the hosted service through its queue); the inviter can still pass
        // it on, and does when no email went (T6 decision 4).
        let mut emailed = false;
        if let (Some(mailer), Some(console)) =
            (state.mailer().cloned(), state.emailed_console_url())
        {
            let mail = invite_mail(console, token.link_text(), &from)
                .to(&invite.email, format!("invite-{}", invite.key));
            match mailer.send(&mail).await {
                Ok(()) => emailed = true,
                Err(e) => {
                    tracing::warn!(error.type = e.code.as_str(), "invite email not sent");
                }
            }
        }
        InviteCreated {
            invite,
            token,
            emailed,
        }
    }
}

/// `GET /v1/orgs/current/invites`: every invite of the org, pending or not, ordered by id, for
/// its owners and admins.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/invites",
    operation_id = "list_invites",
    tag = "members",
    summary = "List the bound org's invites",
    params(PageParams),
    responses(
        (status = 200, description = "OK", body = Paged<Invite>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invites(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(page): ApiQuery<PageParams>,
) -> Result<Json<Paged<Invite>>, ApiError> {
    let page = page.resolve()?;
    // A service account names itself in the log as a user does.
    if org.held.service_account().is_some() {
        org.require(Permission::MembersView)?;
    } else {
        org.require_user(Permission::MembersView)?;
    }
    let org_id = org.org_id;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(concat!(
                    "SELECT ",
                    invite_cols!(),
                    " FROM invites WHERE org_id = $1 AND ($2::uuid IS NULL OR id > $2) \
                     ORDER BY id LIMIT $3"
                ))
                .bind(org_id)
                .bind(page.after)
                .bind(page.fetch())
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(rows)
            })
        })
        .await?;
    Ok(Json(Paged::new(all(&rows, invite_from_row)?, page, |i| {
        i.key
    })))
}

/// What an invite search looks for.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct CandidateQuery {
    /// Part of a name or email address, any case. Empty lists the first few.
    #[serde(default)]
    q: String,
}

/// A user an invite search found.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCandidate {
    pub email: String,
    /// The user's display name, when they set one.
    pub name: Option<String>,
}

/// At most this many answers to one invite search.
const MAX_CANDIDATES: i32 = 10;

/// The longest search text.
const MAX_CANDIDATE_QUERY: usize = 100;

/// `GET /v1/orgs/current/invite-candidates`: for an owner or admin choosing whom to invite, the users they already
/// share another workspace with (one not deleted), and the addresses of this workspace's invites that expired unaccepted
/// (not revoked, and with no open invite since), whose name or email contains `q`. Members of the workspace are left
/// out. Nobody else is listed, so the search never tells whether an address has an account.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/invite-candidates",
    operation_id = "list_invite_candidates",
    tag = "members",
    summary = "Find users to invite",
    params(CandidateQuery),
    responses(
        (status = 200, description = "OK", body = Vec<InviteCandidate>),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn invite_candidates(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(query): ApiQuery<CandidateQuery>,
) -> Result<Json<Vec<InviteCandidate>>, ApiError> {
    let me = org.require_user(Permission::MembersView)?;
    let q = query.q.trim().to_lowercase();
    if q.chars().count() > MAX_CANDIDATE_QUERY {
        return Err(ApiError::validation("invalid field: q"));
    }
    let org_id = org.org_id;
    let rows = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let rows = sql::query(
                    "SELECT email, max(name) AS name FROM ( \
                       SELECT email, display_name AS name FROM invite_candidates($1, $2, $3) \
                       UNION ALL \
                       SELECT lower(i.email), NULL FROM invites i \
                        WHERE i.org_id = $4 AND i.accepted_at IS NULL AND i.revoked_at IS NULL \
                          AND i.expires_at <= now() \
                          AND NOT EXISTS (SELECT 1 FROM invites o WHERE o.org_id = $4 \
                                           AND lower(o.email) = lower(i.email) AND o.accepted_at IS NULL \
                                           AND o.revoked_at IS NULL AND o.expires_at > now()) \
                          AND ($2 = '' OR strpos(lower(i.email), $2) > 0) \
                          AND NOT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id \
                                           WHERE m.org_id = $4 AND lower(u.email) = lower(i.email)) \
                     ) found GROUP BY email \
                     ORDER BY lower(coalesce(max(name), email)), email LIMIT $3",
                )
                .bind(me)
                .bind(&q)
                .bind(MAX_CANDIDATES)
                .bind(org_id)
                .fetch_all(c)
                .await?;
                Ok::<_, ApiError>(rows)
            })
        })
        .await?;
    rows.iter()
        .map(|r| {
            Ok(InviteCandidate {
                email: r.try_get("email")?,
                name: r.try_get("name")?,
            })
        })
        .collect::<sql::Result<Vec<_>>>()
        .map(Json)
        .map_err(Into::into)
}

/// `DELETE /v1/orgs/current/invites/{invite_id}`: only an invite that is still open can be
/// revoked.
#[utoipa::path(
    delete,
    path = "/v1/orgs/current/invites/{invite_id}",
    operation_id = "revoke_invite",
    tag = "members",
    summary = "Revoke an open invite",
    params(("invite_id" = String, Path, description = "Invite public id")),
    responses(
        (status = 204, description = "Revoked"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn revoke(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(invite_id): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    let me = org.require_user(Permission::MembersInvite)?;
    let invite_id = resolve(&state, org, PublicKind::Invite, &invite_id).await?;
    let org_id = org.org_id;
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let invite = sql::query(
                    "SELECT role, access::text AS access FROM invites \
                     WHERE org_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL FOR UPDATE",
                )
                .bind(org_id)
                .bind(invite_id)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                // Taking back an invite takes what making it took.
                let access: InviteAccess = json_col(&invite, "access")?;
                if role_col(&invite, "role")? != OrgRole::Member || !access.is_empty() {
                    org.require(Permission::MembersRoles)?;
                }
                sql::query("UPDATE invites SET revoked_at = now() WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(invite_id)
                    .execute(&mut *c)
                    .await?;
                audit::append(c, org_id, &audit::invite_revoked(me, org_id, invite_id)).await?;
                Ok::<_, ApiError>(())
            })
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
