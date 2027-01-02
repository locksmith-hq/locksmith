//! Who hears of an event.

use super::*;

/// Whether an event is told through another one, so telling this one too would repeat it.
pub(crate) async fn is_told_otherwise(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: Kind,
    ev: &sql::PgRow,
) -> Result<bool, sql::Error> {
    Ok(match kind {
        // The owners' own agent pause is told as `agents.paused`/`agents.resumed`.
        Kind::WorkspaceHeld | Kind::WorkspaceReleased => {
            hold_attr(ev.try_get("attrs")?).as_deref() == Some(crate::holds::key::ADMIN_AGENTS)
        }
        // Every touch of a decoy is a trip, but a run of them is told once (the alerting trip).
        Kind::HoneyTriggered => crate::security::decoy::is_repeat(ev.try_get("attrs")?),
        // A call held for a person's yes is told once, as the approval that asks for it.
        Kind::RelayDenied | Kind::GitDenied => is_told_as_approval(c, org_id, ev).await?,
        // Only the end of a step asks somebody else: the others were asked already, and the last is told as decided.
        Kind::SecretChangeApprovalGiven => {
            code_attr(ev.try_get("attrs")?, "decision").as_deref() != Some("next_step")
        }
        _ => false,
    })
}

/// Whether a refused call or push waited for a person's approval that was open at that moment: `agent.approval_requested`
/// tells it to whoever decides. A call refused because nobody could be asked has no approval, so it is still told here.
async fn is_told_as_approval(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<bool, sql::Error> {
    let attrs: &str = ev.try_get("attrs")?;
    if code_attr(attrs, "reason").as_deref() != Some("approval_required") {
        return Ok(false);
    }
    let agent = parse_ref(ev.try_get("actor")?)
        .filter(|(k, _)| k == "agent")
        .and_then(|(_, id)| Uuid::try_parse(&id).ok());
    let secret = id_attr(attrs, "secret_id")
        .or_else(|| secret_target(&parse_ref(ev.try_get("target").ok()?)));
    let (Some(agent), Some(secret)) = (agent, secret) else {
        return Ok(false);
    };
    // The refusal reaches the ledger a moment after the approval opens, and someone may decide in between.
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_approvals p \
           JOIN audit_events e ON e.org_id = p.org_id AND e.seq = $4 \
         WHERE p.org_id = $1 AND p.agent_id = $2 AND p.secret_id = $3 AND p.created_at <= e.at \
           AND coalesce(p.decided_at, p.expires_at) >= e.at - interval '1 minute')",
    )
    .bind(org_id)
    .bind(agent)
    .bind(secret)
    .bind(ev.try_get::<i64, _>("seq")?)
    .fetch_one(c)
    .await
}

/// The user whose agent an event targets, or `None` for an agent identity (or no agent).
async fn person_of_agent(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<Option<Uuid>, sql::Error> {
    Ok(owner_of_agent(c, org_id, ev).await?.flatten())
}

/// The agent an event targets: `None` when there is none any more, `Some(None)` for an agent identity.
async fn owner_of_agent(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<Option<Option<Uuid>>, sql::Error> {
    let Some(agent) = parse_ref(ev.try_get("target")?)
        .filter(|(k, _)| k == "agent")
        .and_then(|(_, id)| Uuid::try_parse(&id).ok())
    else {
        return Ok(None);
    };
    sql::query_scalar("SELECT owner_user_id FROM agents WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(agent)
        .fetch_optional(c)
        .await
}

/// Whether an owner or admin set the limit that an `agent.approval_requested` comes from.
async fn asked_by_admin(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<bool, sql::Error> {
    match id_attr(ev.try_get("attrs")?, "request_id") {
        Some(approval) => crate::api::agent_approvals::is_asked_by_admin(c, org_id, approval).await,
        None => Ok(false),
    }
}

/// The users chosen to approve what an `agent.approval_requested` asks for, or `None` where nobody was chosen.
async fn chosen_approvers(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<Option<Vec<Uuid>>, sql::Error> {
    match id_attr(ev.try_get("attrs")?, "request_id") {
        Some(approval) => crate::api::agent_approvals::chosen_approvers(c, org_id, approval).await,
        None => Ok(None),
    }
}

/// Whether owners and admins decide the approval an `agent.approval_requested` asks for: a user's own agent asks that
/// user alone, unless an owner or admin set the limit or approvers were chosen for it. No for an agent that is gone: whose it was is not known.
pub(crate) async fn is_for_admins(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<bool, sql::Error> {
    Ok(asked_by_admin(&mut *c, org_id, ev).await?
        || chosen_approvers(&mut *c, org_id, ev).await?.is_some()
        || owner_of_agent(c, org_id, ev).await? == Some(None))
}

fn each_once(mut people: Vec<Uuid>) -> Vec<Uuid> {
    people.sort_unstable();
    people.dedup();
    people
}

/// Who an event about one request or one agent concerns, or `None` for kinds told by the rules
/// alone. Never the person who acted: they know.
/// * `mcp.request_opened`: who may decide it. Owners and admins, and for a request about one
///   server its stewards, but none of the people who asked.
/// * `mcp.request_decided`: the people who asked (the requester and everyone who joined).
/// * `agent.sign_in_ending`: the person who connected the agent.
/// * `agent.approval_requested`: a user's agent's person, and owners and admins when one of them set the limit that
///   asks; for an agent identity, owners and admins. Where approvers were chosen, all of these and the approvers.
/// * `agent.approval_decided`: a user's agent's person.
/// * `secret.change_requested`: who may decide it (owners, admins and `secret_change_deciders`: the project's admins,
///   unless a private build says otherwise). Owners and admins only where they are among the deciders when
///   `secret_change_by_policy` says so.
/// * `secret.change_approval_given`: those who approve next, once a step is complete.
/// * `secret.change_bypassed`: owners, admins and everyone who approves there.
/// * `secret.change_decided`: the user who asked.
/// * `access_request.opened`: the user whose agent asked.
/// * `access_request.sent`: the user's manager when they are asked first, else who may answer it
///   (`access_request_approvers`). From the service: those, without the manager, who did not answer in time.
/// * `access_request.decided`: the user it is for, or whose agent it is for.
/// * `api_key.shortened`: the key's user, also when they shortened it themselves.
/// * `api_key.ending`: the key's user; for a service account's key, owners and admins.
/// * `rotation.*`: owners, admins and the project's admins.
pub(super) async fn scoped_audience(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: Kind,
    ev: &sql::PgRow,
    owners_and_admins: &[Uuid],
) -> Result<Option<Vec<Uuid>>, sql::Error> {
    let actor = parse_ref(ev.try_get("actor")?)
        .filter(|(k, _)| k == "user")
        .and_then(|(_, id)| Uuid::try_parse(&id).ok());
    let mut people: Vec<Uuid> = match kind {
        Kind::McpRequestOpened | Kind::McpRequestDecided => {
            let Some(request) = id_attr(ev.try_get("attrs")?, "request_id") else {
                return Ok(Some(Vec::new()));
            };
            let askers: Vec<Uuid> = sql::query_scalar(
                "SELECT requested_by FROM mcp_requests WHERE org_id = $1 AND id = $2 \
                 UNION SELECT user_id FROM mcp_request_askers WHERE org_id = $1 AND request_id = $2",
            )
            .bind(org_id)
            .bind(request)
            .fetch_all(&mut *c)
            .await?;
            if kind == Kind::McpRequestDecided {
                askers
            } else {
                let stewards: Vec<Uuid> = sql::query_scalar(
                    "SELECT gm.user_id FROM mcp_requests r \
                     JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
                     JOIN group_members gm ON gm.org_id = s.org_id AND gm.group_id = s.steward_group_id \
                     WHERE r.org_id = $1 AND r.id = $2",
                )
                .bind(org_id)
                .bind(request)
                .fetch_all(&mut *c)
                .await?;
                owners_and_admins
                    .iter()
                    .copied()
                    .chain(stewards)
                    .filter(|u| !askers.contains(u))
                    .collect()
            }
        }
        Kind::AgentApprovalRequested | Kind::AgentApprovalDecided => {
            let person = person_of_agent(&mut *c, org_id, ev).await?;
            if kind == Kind::AgentApprovalRequested
                && let Some(chosen) = chosen_approvers(&mut *c, org_id, ev).await?
            {
                let all = owners_and_admins.iter().copied().chain(chosen);
                return Ok(Some(each_once(all.chain(person).collect())));
            }
            let asked_by_admin =
                kind == Kind::AgentApprovalRequested && asked_by_admin(c, org_id, ev).await?;
            match (kind, person) {
                // The agent's own person may refuse the call, and only they can say what the agent is doing.
                (_, Some(person)) if asked_by_admin => {
                    owners_and_admins.iter().copied().chain([person]).collect()
                }
                (_, Some(person)) => vec![person],
                // An agent identity's ask goes to the people who manage the workspace.
                (Kind::AgentApprovalRequested, None) => owners_and_admins.to_vec(),
                _ => Vec::new(),
            }
        }
        Kind::SecretChangeRequested
        | Kind::SecretChangeDecided
        | Kind::SecretChangeApprovalGiven
        | Kind::SecretChangeBypassed => {
            let attrs: &str = ev.try_get("attrs")?;
            let Some(change) = id_attr(attrs, "request_id") else {
                return Ok(Some(Vec::new()));
            };
            if kind == Kind::SecretChangeDecided {
                sql::query_scalar(
                    "SELECT requested_by FROM secret_changes \
                     WHERE org_id = $1 AND id = $2 AND requested_by IS NOT NULL",
                )
                .bind(org_id)
                .bind(change)
                .fetch_all(&mut *c)
                .await?
            } else {
                let mut deciders: Vec<Uuid> =
                    sql::query_scalar("SELECT secret_change_deciders($1)")
                        .bind(change)
                        .fetch_all(&mut *c)
                        .await?;
                // A policy says itself who approves: an owner it does not name is not asked.
                let by_policy: bool = sql::query_scalar("SELECT secret_change_by_policy($1)")
                    .bind(change)
                    .fetch_one(&mut *c)
                    .await?;
                if kind == Kind::SecretChangeBypassed || !by_policy {
                    deciders.extend(owners_and_admins);
                }
                deciders
            }
        }
        Kind::AccessRequestOpened | Kind::AccessRequestDecided => {
            id_attr(ev.try_get("attrs")?, "member_id")
                .into_iter()
                .collect()
        }
        Kind::AccessRequestSent => match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => {
                sql::query_scalar(
                    "SELECT a.user_id FROM access_request_approvers($1) a JOIN access_requests r ON r.id = $1 \
                      WHERE r.asked_first IS NULL OR ($2 AND a.user_id <> r.asked_first) \
                     UNION ALL \
                     SELECT asked_first FROM access_requests WHERE id = $1 AND asked_first IS NOT NULL AND NOT $2",
                )
                .bind(request)
                .bind(by_service(ev)?)
                .fetch_all(&mut *c)
                .await?
            }
            None => Vec::new(),
        },
        Kind::RotationFailed | Kind::RotationOldValueKept | Kind::RotationDue => {
            // The `admin` role and no other: a custom project role of a private build is not told.
            let admins: Vec<Uuid> = match rotation_project(c, org_id, ev).await? {
                Some(project) => {
                    sql::query_scalar("SELECT project_admins($1)")
                        .bind(project)
                        .fetch_all(&mut *c)
                        .await?
                }
                None => Vec::new(),
            };
            owners_and_admins.iter().copied().chain(admins).collect()
        }
        Kind::AgentSignInEnding => {
            let agent = match parse_ref(ev.try_get("target")?) {
                Some((k, id)) if k == "agent" => Uuid::try_parse(&id).ok(),
                _ => None,
            };
            match agent {
                Some(agent) => {
                    sql::query_scalar(
                        "SELECT owner_user_id FROM agents \
                     WHERE org_id = $1 AND id = $2 AND owner_user_id IS NOT NULL",
                    )
                    .bind(org_id)
                    .bind(agent)
                    .fetch_all(&mut *c)
                    .await?
                }
                None => Vec::new(),
            }
        }
        Kind::ApiKeyShortened | Kind::ApiKeyEnding => {
            match id_attr(ev.try_get("attrs")?, "member_id") {
                Some(user) => vec![user],
                None => owners_and_admins.to_vec(),
            }
        }
        // An owner appointed from outside: a workspace without an owner still has its admins to tell, and whoever did it
        // is told too, so they see what the others were told.
        Kind::MemberRoleChanged if appointed(ev.try_get("attrs")?) => {
            return Ok(Some(owners_and_admins.to_vec()));
        }
        _ => return Ok(None),
    };
    people = each_once(people);
    // An admin who shortens keys saw how many there are, not that one is theirs, so they are told of their own.
    if kind != Kind::ApiKeyShortened {
        people.retain(|u| Some(*u) != actor);
    }
    Ok(Some(people))
}

/// Whether a role change is `audit::owner_appointed`: the only one that comes with a reason.
pub(super) fn appointed(attrs: &str) -> bool {
    text_attr(attrs, "reason").is_some()
}
