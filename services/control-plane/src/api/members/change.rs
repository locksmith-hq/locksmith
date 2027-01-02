//! Changing a member's role, and ending a membership.

use super::*;

/// `PATCH /v1/orgs/current/members/{user_id}`: change a member's role.
#[utoipa::path(
    patch,
    path = "/v1/orgs/current/members/{user_id}",
    operation_id = "set_member_role",
    tag = "members",
    summary = "Change a member's role",
    description = "Making someone an admin or owner asks for an email code entered in this sign-in in the last 10 minutes (`403` step-up-required: send one with `POST /v1/me/sign-in-code/step-up`, verify it and try again). An install that cannot send email does not ask.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    request_body = PatchMember,
    responses(
        (status = 200, description = "OK", body = Member),
        WriteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn set_role(
    State(state): State<AppState>,
    org: OrgBinding,
    session: HumanSession,
    ApiPath(target): ApiPath<String>,
    ApiJson(input): ApiJson<PatchMember>,
) -> Result<Json<Member>, ApiError> {
    let me = org.user.ok_or_else(ApiError::unauthenticated)?;
    let target = resolve(&state, org, PublicKind::User, &target).await?;
    let org_id = org.org_id;
    let next = input.role;
    let roles = state.roles().clone();
    // Read before the transaction, and answered only to who may make the change and only when it raises the role.
    let confirmed = if next == OrgRole::Member {
        Ok(())
    } else {
        second_step::require_step_up(&state, &session).await
    };
    let (member, change) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let l = locked(c, &roles, org_id, me, target).await?;
                if !l.holds(&org, Permission::MembersRoles) {
                    return Err(org.refused(Permission::MembersRoles, ApiError::forbidden()));
                }
                let theirs = l.theirs.ok_or_else(ApiError::not_found)?.role;
                if !may_manage(l.mine.map(|m| m.role), theirs, Some(next)) {
                    return Err(org.refused(Permission::OwnersManage, ApiError::forbidden()));
                }
                if raises(theirs, next) {
                    confirmed?;
                }
                let mut change = None;
                if theirs != next {
                    if theirs == OrgRole::Owner && l.owners <= 1 {
                        return Err(last_owner());
                    }
                    if target != me {
                        change = Some(told::change(c, org_id, me, &[target]).await?);
                    }
                    sql::query(
                        "UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2",
                    )
                    .bind(org_id)
                    .bind(target)
                    .bind(next.as_str())
                    .execute(&mut *c)
                    .await?;
                    let event = audit::member_role_changed(me, org_id, target, role_text(next)?);
                    audit::append(c, org_id, &event).await?;
                }
                let member = read_member(c, org_id, target).await?;
                Ok::<_, ApiError>((member, change))
            })
        })
        .await?;
    if let Some(change) = change {
        let console = state.emailed_console_url();
        told::tell(&state, &change, "role-changed", |c, _, when| {
            told::role_mail(c, next, when, console)
        })
        .await;
    }
    Ok(Json(member))
}

/// `DELETE /v1/orgs/current/members/{user_id}`: remove a member, or leave when the target is the
/// caller. The agents the person connected in this workspace are deleted with the membership.
#[utoipa::path(
    delete,
    path = "/v1/orgs/current/members/{user_id}",
    operation_id = "remove_member",
    tag = "members",
    summary = "Remove a member, or leave",
    description = "Also deletes the agents the person connected in this workspace, with their sessions and grants. Agent identities they registered stay with the workspace.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses(
        (status = 204, description = "Removed"),
        DeleteErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn remove(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(target): ApiPath<String>,
) -> Result<StatusCode, ApiError> {
    let me = org.user.ok_or_else(ApiError::unauthenticated)?;
    let target = resolve(&state, org, PublicKind::User, &target).await?;
    let org_id = org.org_id;
    let actor = org.actor();
    let roles = state.roles().clone();
    let change = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let l = locked(c, &roles, org_id, me, target).await?;
                let leaving = target == me;
                if !leaving && !l.holds(&org, Permission::MembersRemove) {
                    return Err(org.refused(Permission::MembersRemove, ApiError::forbidden()));
                }
                let theirs = l.theirs.ok_or_else(ApiError::not_found)?;
                if !leaving && !l.mine.is_some_and(|m| may_act_on(&m, &theirs)) {
                    return Err(org.refused(above(theirs.role), ApiError::forbidden()));
                }
                if theirs.role == OrgRole::Owner && l.owners <= 1 {
                    return Err(last_owner());
                }
                // Someone who leaves knows it; someone removed is told by email.
                let change = if leaving {
                    None
                } else {
                    Some(told::change(c, org_id, me, &[target]).await?)
                };
                let event = if leaving {
                    audit::member_left(me, org_id)
                } else {
                    audit::member_removed(me, org_id, target)
                };
                end_membership(c, org_id, target, actor, &event).await?;
                Ok::<_, ApiError>(change)
            })
        })
        .await?;
    if let Some(change) = change {
        told::tell(&state, &change, "member-removed", |c, _, when| {
            told::removed_mail(c, when)
        })
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Ends `target`'s membership of the bound workspace and writes `event`. Their agents end with it (owner decision
/// 2026-12-14): deleted, not only hidden, so adding the user again does not bring them back.
pub(crate) async fn end_membership(
    c: &mut PgConnection,
    org_id: Uuid,
    target: Uuid,
    actor: ls_audit::Actor,
    event: &ls_audit::Event,
) -> Result<(), ApiError> {
    sql::query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2")
        .bind(org_id)
        .bind(target)
        .execute(&mut *c)
        .await?;
    audit::append(c, org_id, event).await?;
    super::super::access_requests::withdraw_all_of(c, org_id, target, actor).await?;
    agent_rights::delete_person_agents(c, org_id, target, actor).await?;
    Ok(())
}
