//! Fan-out from committed ledger rows (N1 decision 1).
//!
//! Per org: read `audit_events` after the cursor, keep the notifiable kinds, resolve recipients
//! from the rules matrix, write one inbox row per recipient and a delivery row per channel, and
//! advance the cursor, all in one transaction. A rerun never duplicates, and a request that
//! rolled back (whose ledger row never committed) notifies nobody.
//!
//! It runs shortly after a change that may notify someone (`live::notify_on_change`), when someone
//! reads their inbox (which suits a process that sleeps between requests), and every minute in a
//! long-running server.

use std::collections::{BTreeMap, HashSet};

use time::OffsetDateTime;
use uuid::Uuid;

use super::{ActorType, Channel, Kind, Payload, PayloadActor, iso_millis};
use crate::db::sql::{self, PgConnection, Row};
use crate::db::{Database, OrgDeleted};
use crate::live::{self, Topic};
use crate::problem::db_error_type;

/// Ledger rows read per org and pass.
const BATCH: i64 = 500;

/// How far a pass over one org got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    /// The end of its ledger.
    End,
    /// Not the end: more rows than one pass reads, another pass at work, or a failure. Run it again.
    Part,
    /// The org is deleted. It keeps its rows, and so its cursor, until the retention purge, but nobody in it is told
    /// anything any more. That is no failure, so nothing is logged.
    Deleted,
}

/// One org, in its own committed transaction. A failure is logged by name and never returned:
/// one org's failure must not stop the others or a request, and no row data is logged.
pub async fn run_org(db: &Database, org_id: Uuid, email: bool) -> Reached {
    let done: Result<Reached, sql::Error> = db
        .with_org(org_id, move |c| {
            Box::pin(async move { process_org(c, org_id, email).await })
        })
        .await;
    match done {
        Ok(reached) => reached,
        Err(sql::Error::Configuration(e)) if e.is::<OrgDeleted>() => Reached::Deleted,
        Err(e) => {
            tracing::error!(org_id = %org_id, error.type = %db_error_type(&e), "notify.fanout failed for one org");
            Reached::Part
        }
    }
}

struct Rule {
    kind: String,
    channel: Channel,
    /// `None`: the org's owners.
    user: Option<Uuid>,
}

/// `email`: whether this deployment can send email. Without a mail transport no email delivery
/// row is written.
async fn process_org(
    c: &mut PgConnection,
    org_id: Uuid,
    email: bool,
) -> Result<Reached, sql::Error> {
    let cursor: Option<i64> =
        // SKIP LOCKED: when another pass holds the cursor it is doing this work, so an inbox read
        // does not queue behind it until the request times out (408).
        sql::query_scalar(
            "SELECT last_seq FROM notification_cursors WHERE org_id = $1 FOR UPDATE SKIP LOCKED",
        )
            .bind(org_id)
            .fetch_optional(&mut *c)
            .await?;
    let Some(cursor) = cursor else {
        // The other pass may have read the ledger before the event this one was started for.
        return Ok(Reached::Part);
    };
    // Agent sign-ins that end soon are written to the ledger here, so this pass tells their people.
    crate::api::agent_sign_in::remind_due(&mut *c, org_id).await?;
    // So are API keys that end soon.
    crate::api::api_keys::remind_due(&mut *c, org_id).await?;
    // Held-call requests nobody answered in time end here, so the person who asked hears it.
    crate::api::mcp_servers::held::expire_due(&mut *c, org_id).await?;
    crate::api::agent_approvals::expire_due(&mut *c, org_id).await?;
    crate::hub_approvals::expire_due(&mut *c, org_id).await?;
    crate::secret_changes::expire_due(&mut *c).await?;
    crate::api::access_requests::expire_due(&mut *c, org_id).await?;
    // Requests a user's manager has not answered go to the others who may.
    crate::api::access_requests::ask_others_due(&mut *c, org_id).await?;
    // Sign-ins to a provider that nobody finished end here too, and their code verifier goes.
    crate::api::integration_oauth::expire_due(&mut *c, org_id).await?;
    let events = sql::query(
        "SELECT seq, kind, actor, target, outcome, attrs::text AS attrs, at FROM audit_events \
         WHERE org_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(org_id)
    .bind(cursor)
    .bind(BATCH)
    .fetch_all(&mut *c)
    .await?;
    let Some(last) = events.last() else {
        return Ok(Reached::End);
    };
    let last_seq: i64 = last.try_get("seq")?;

    let rules: Vec<Rule> = sql::query(
        "SELECT kind, channel, audience, audience_user_id FROM notification_rules \
         WHERE org_id = $1 AND enabled ORDER BY kind, channel",
    )
    .bind(org_id)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .filter_map(|r| {
        let channel = Channel::parse(r.try_get::<&str, _>("channel").ok()?)?;
        let owners = r.try_get::<&str, _>("audience").ok()? == "owner";
        let user: Option<Uuid> = r.try_get("audience_user_id").ok()?;
        // A `user` rule always names someone (a table constraint).
        (owners || user.is_some()).then_some(Rule {
            kind: r.try_get("kind").ok()?,
            channel,
            user: if owners { None } else { user },
        })
    })
    .collect();
    let memberships: Vec<(Uuid, String)> =
        sql::query_as("SELECT user_id, role FROM memberships WHERE org_id = $1 ORDER BY user_id")
            .bind(org_id)
            .fetch_all(&mut *c)
            .await?;
    let owners: Vec<Uuid> = memberships
        .iter()
        .filter(|(_, role)| role == "owner")
        .map(|(id, _)| *id)
        .collect();
    // Some kinds need a fix only an admin can make, so admins are told with the owners.
    let owners_and_admins: Vec<Uuid> = memberships
        .iter()
        .filter(|(_, role)| role == "owner" || role == "admin")
        .map(|(id, _)| *id)
        .collect();
    let members: HashSet<Uuid> = memberships.iter().map(|(id, _)| *id).collect();

    for ev in &events {
        let Some(kind) = Kind::parse(ev.try_get("kind")?) else {
            continue;
        };
        if is_told_otherwise(&mut *c, org_id, kind, ev).await? {
            continue;
        }
        // Kinds about one request or one agent reach only the people it concerns; a rule naming
        // someone else reaches nobody, so a rule can never read another person's request.
        let scoped = scoped_audience(&mut *c, org_id, kind, ev, &owners_and_admins).await?;
        let mut recipients: BTreeMap<Uuid, Vec<Channel>> = BTreeMap::new();
        for rule in rules.iter().filter(|r| r.kind == kind.as_str()) {
            // Slack waits for a sealed webhook (N1 group 7).
            if rule.channel == Channel::Slack || (rule.channel == Channel::Email && !email) {
                continue;
            }
            let users = match (rule.user, &scoped) {
                (Some(user), Some(scoped)) => {
                    scoped.iter().copied().filter(|u| *u == user).collect()
                }
                (None, Some(scoped)) => scoped.clone(),
                (Some(user), None) => std::slice::from_ref(&user).to_vec(),
                (None, None)
                    if matches!(
                        kind,
                        Kind::McpServerNeedsAttention
                            | Kind::McpServerReconnected
                            | Kind::SyncFailing
                            | Kind::LeaseCleanupFailed
                            | Kind::NotificationChannelFailing
                            | Kind::ScimNeedsAttention
                            | Kind::SsoNeedsAttention
                    ) =>
                {
                    owners_and_admins.clone()
                }
                (None, None) => owners.clone(),
            };
            // Only people still in the org; a rule naming someone who left reaches nobody.
            for user in users.into_iter().filter(|u| members.contains(u)) {
                let channels = recipients.entry(user).or_default();
                if !channels.contains(&rule.channel) {
                    channels.push(rule.channel);
                }
            }
        }
        if kind.always_told() {
            // On every channel this deployment has; no rule adds to it or takes from it.
            recipients = scoped
                .as_ref()
                .unwrap_or(&owners)
                .iter()
                .filter(|u| members.contains(u))
                .map(|user| {
                    let mut channels = vec![Channel::Inbox];
                    if email {
                        channels.push(Channel::Email);
                    }
                    (*user, channels)
                })
                .collect();
        }
        if recipients.is_empty() {
            continue;
        }
        let payload = payload(&mut *c, org_id, kind, ev, Users::ByEmail).await?;
        let stored = serde_json::to_string(&payload).map_err(|e| sql::Error::Encode(e.into()))?;
        for (user, channels) in recipients {
            let id: Uuid = sql::query_scalar(
                "INSERT INTO notifications (org_id, user_id, kind, payload) \
                 VALUES ($1, $2, $3, $4::jsonb) RETURNING id",
            )
            .bind(org_id)
            .bind(user)
            .bind(kind.as_str())
            .bind(&stored)
            .fetch_one(&mut *c)
            .await?;
            live::note_user(org_id, user, Topic::Inbox);
            for channel in channels {
                // The inbox row is its own delivery; email waits for the delivery pass.
                let state = if channel == Channel::Inbox {
                    "sent"
                } else {
                    "pending"
                };
                sql::query(
                    "INSERT INTO notification_deliveries (org_id, notification_id, channel, state) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(org_id)
                .bind(id)
                .bind(channel.as_str())
                .bind(state)
                .execute(&mut *c)
                .await?;
            }
        }
    }
    sql::query("UPDATE notification_cursors SET last_seq = $2 WHERE org_id = $1")
        .bind(org_id)
        .bind(last_seq)
        .execute(&mut *c)
        .await?;
    Ok(if events.len() < BATCH as usize {
        Reached::End
    } else {
        Reached::Part
    })
}

/// Whether an event is told through another one, so telling this one too would repeat it.
pub(super) async fn is_told_otherwise(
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
pub(super) async fn is_for_admins(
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
async fn scoped_audience(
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
fn appointed(attrs: &str) -> bool {
    text_attr(attrs, "reason").is_some()
}

/// A ledger reference (`user:<id>`, `agent:<id>`, `service:<code>`, ...), lowercased.
pub(super) fn parse_ref(reference: Option<&str>) -> Option<(String, String)> {
    let (kind, id) = reference?.split_once(':')?;
    let kind = kind.to_ascii_lowercase();
    let known = [
        "user",
        "agent",
        "service",
        "serviceaccount",
        "org",
        "grant",
        "secret",
        "workload",
    ];
    let plain = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    (known.contains(&kind.as_str()) && plain).then(|| (kind, id.to_ascii_lowercase()))
}

/// The secret an event is about, when its target is one.
pub(super) fn secret_target(target: &Option<(String, String)>) -> Option<Uuid> {
    match target {
        Some((kind, id)) if kind == "secret" => Uuid::try_parse(id).ok(),
        _ => None,
    }
}

/// The project a stored secret is in.
pub(super) async fn project_of_secret(
    c: &mut PgConnection,
    org_id: Uuid,
    secret: Uuid,
) -> Result<Option<Uuid>, sql::Error> {
    sql::query_scalar("SELECT project_id FROM secrets WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(secret)
        .fetch_optional(c)
        .await
}

/// The project a rotation event is about: the one it names, which outlives the secret, or else its secret's.
async fn rotation_project(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<Option<Uuid>, sql::Error> {
    if let Some(project) = id_attr(ev.try_get("attrs")?, "project_id") {
        return Ok(Some(project));
    }
    match secret_target(&parse_ref(ev.try_get("target")?)) {
        Some(secret) => project_of_secret(c, org_id, secret).await,
        None => Ok(None),
    }
}

/// An `int` attribute of a ledger event (`{"<key>": {"int": n}}`), or `None`. Nothing else in
/// `attrs` is read.
fn int_attr(attrs: &str, key: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(attrs)
        .ok()?
        .get(key)?
        .get("int")?
        .as_u64()
}

/// An `id` attribute of a ledger event (`{"<key>": {"id": "<uuid>"}}`), or `None`.
pub(super) fn id_attr(attrs: &str, key: &str) -> Option<Uuid> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Uuid::try_parse(v.get(key)?.get("id")?.as_str()?).ok()
}

/// What a request may ask for, and what may become of it; anything else is dropped.
const REQUEST_KINDS: &[&str] = &["server", "access", "call"];
const REQUEST_DECISIONS: &[&str] = &["approved", "denied", "withdrawn", "expired", "connected"];

/// What may happen to a member's custom role; anything else is dropped.
const ROLE_CHANGES: &[&str] = &["given", "changed", "removed"];

/// The workspace roles a notice may name.
const WORKSPACE_ROLES: &[&str] = &["owner", "admin", "member"];

/// What `security.alert` may name: a key found by a scan, and the detections of a paid build. Any other `rule` is
/// dropped.
const ALERT_RULES: &[&str] = &[
    "denied_burst",
    crate::audit::LEAKED_KEY.as_str(),
    "permission_refusals",
    "sign_in_failures",
    // Not sent any more: reads and refused tries are in the activity log and the recordings. Older ones still show.
    "secret_read",
    "secret_refused",
    SECRET_SENT,
    "recording_changed",
    "recording_cut",
    "recorder_quiet",
];

/// An agent sent a secret from a file of its computer to another site.
pub(super) const SECRET_SENT: &str = "secret_sent";

/// Whether Locksmith itself did it, and no user or agent.
fn by_service(ev: &sql::PgRow) -> Result<bool, sql::Error> {
    Ok(parse_ref(ev.try_get("actor")?).is_some_and(|(k, _)| k == "service"))
}

fn of_access_request(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::AccessRequestOpened | Kind::AccessRequestSent | Kind::AccessRequestDecided
    )
}

/// The rules about a computer that records what agents do on it.
pub(super) fn of_a_computer(rule: Option<&str>) -> bool {
    matches!(
        rule,
        Some(
            "secret_read"
                | "secret_refused"
                | SECRET_SENT
                | "recording_changed"
                | "recording_cut"
                | "recorder_quiet"
        )
    )
}

/// The recording an alert is about, by its public id: letters and digits only, because it goes into a link.
fn recording_attr(attrs: &str) -> Option<String> {
    text_attr(attrs, "recording_id").filter(|id| {
        id.strip_prefix("rcd_").is_some_and(|rest| {
            (1..=40).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    })
}

/// A `text` attribute (`{"<key>": {"text": "..."}}`), or `None`.
fn text_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Some(v.get(key)?.get("text")?.as_str()?.to_owned())
}

/// A `code` attribute (`{"<key>": {"code": "..."}}`), or `None`.
pub(super) fn code_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Some(v.get(key)?.get("code")?.as_str()?.to_owned())
}

/// A `host` or `text` attribute (`{"<key>": {"host": "api.example.com"}}`), or `None`, if it reads
/// as a host name: letters, digits, dots, hyphens, colons and brackets only.
fn host_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let inner = v.get(key)?;
    let host = inner.get("host").or_else(|| inner.get("text"))?.as_str()?;
    let plain = (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    plain.then(|| host.to_ascii_lowercase())
}

/// A hold's key (`{"hold": {"text": "billing.suspension"}}`), if it is a valid key.
fn hold_attr(attrs: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let key = v
        .get(ls_audit::attr::HOLD.as_str())?
        .get("text")?
        .as_str()?;
    crate::holds::valid_key(key).then(|| key.to_owned())
}

/// What a hold stops (`{"stops": {"text": "changes,agents"}}`): the stops the core knows.
fn stops_attr(attrs: &str) -> Option<Vec<String>> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let stops = v
        .get(ls_audit::attr::STOPS.as_str())?
        .get("text")?
        .as_str()?;
    Some(
        stops
            .split(',')
            .filter(|s| {
                use crate::holds::stop;
                [stop::CHANGES, stop::AGENTS, stop::RELAY].contains(s)
            })
            .map(str::to_owned)
            .collect(),
    )
}

/// A secret as `environment / NAME`, or `None` when it is gone.
async fn secret_name(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<String>, sql::Error> {
    let row: Option<(String, String)> = sql::query_as(
        "SELECT e.name, s.name FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.org_id = $1 AND s.id = $2",
    )
    .bind(org_id)
    .bind(id)
    .fetch_optional(c)
    .await?;
    Ok(row.map(|(env, name)| format!("{env} / {name}")))
}

/// How a payload names users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Users {
    /// By email: the inbox and email, which only members of the workspace read.
    ByEmail,
    /// By display name, never an email: a chat channel, which may have guests from other companies.
    ByDisplayName,
}

/// A user's name, visible while they are a member of the bound org (migration 0025).
async fn user_name(
    c: &mut PgConnection,
    id: Uuid,
    users: Users,
) -> Result<Option<String>, sql::Error> {
    let row: Option<(Option<String>, Option<String>)> =
        sql::query_as("SELECT email, display_name FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?;
    Ok(row.and_then(|(email, display_name)| match users {
        Users::ByEmail => email,
        // Some sign-in providers fill the display name with the email.
        Users::ByDisplayName => display_name.filter(|n| !n.contains('@')),
    }))
}

/// The allow-listed payload: typed columns and names looked up by id. `attrs` is read for one
/// integer (a revoke's count) or one id (the member a sign-in pass was given to) only.
pub(super) async fn payload(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: Kind,
    ev: &sql::PgRow,
    users: Users,
) -> Result<Payload, sql::Error> {
    let actor = if kind == Kind::AccessRequestSent && by_service(ev)? {
        // Locksmith passed it on: it is still the user who asks.
        id_attr(ev.try_get("attrs")?, "member_id").map(|u| ("user".to_owned(), u.to_string()))
    } else {
        parse_ref(ev.try_get("actor")?)
    };
    let target = parse_ref(ev.try_get("target")?);
    let mut actor = match actor {
        Some((kind, id)) => self::actor(&mut *c, org_id, &kind, id, users).await?,
        None => None,
    };
    // The agent of a recording signs in nowhere, so its name is all there is of it.
    if kind == Kind::SecurityAlert
        && code_attr(ev.try_get("attrs")?, "rule").as_deref() == Some(SECRET_SENT)
        && let Some(name) = text_attr(ev.try_get("attrs")?, "agent").filter(|n| !n.is_empty())
        && let Some(who) = &mut actor
    {
        who.kind = ActorType::Agent;
        who.name = name;
    }
    // Whoever appoints an owner from outside is usually no user here, so their name cannot be read. Say that they are
    // from outside, never "A member".
    if let Some(who) = &mut actor
        && kind == Kind::MemberRoleChanged
        && appointed(ev.try_get("attrs")?)
        && let Ok(id) = Uuid::try_parse(&who.id)
        && user_name(&mut *c, id, users).await?.is_none()
    {
        who.name = "An owner of the main workspace".to_owned();
    }
    let object_name = if kind == Kind::ProductionAccessGiven {
        // The user by email, or the group by name.
        let attrs: &str = ev.try_get("attrs")?;
        match (id_attr(attrs, "member_id"), id_attr(attrs, "group_id")) {
            (Some(member), _) => user_name(&mut *c, member, users).await?,
            (None, Some(group)) => {
                sql::query_scalar("SELECT name FROM groups WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(group)
                    .fetch_optional(&mut *c)
                    .await?
            }
            (None, None) => None,
        }
    } else if matches!(
        kind,
        Kind::SignInPassGiven | Kind::MemberCustomRoleChanged | Kind::MemberRoleChanged
    ) {
        match id_attr(ev.try_get("attrs")?, "member_id") {
            Some(member) => user_name(&mut *c, member, users).await?,
            None => None,
        }
    } else if kind == Kind::SecurityAlert {
        // What the alert is about: an agent by name, a person by email, a scanned repository by name.
        let attrs: &str = ev.try_get("attrs")?;
        match parse_ref(text_attr(attrs, "subject").as_deref()) {
            Some((k, id)) if k == "user" => match Uuid::try_parse(&id) {
                Ok(user) => user_name(&mut *c, user, users).await?,
                Err(_) => None,
            },
            Some((k, id)) => object_name(&mut *c, org_id, &k, &id).await?,
            None => match id_attr(attrs, "scan_source_id") {
                Some(source) => {
                    sql::query_scalar("SELECT name FROM scan_sources WHERE org_id = $1 AND id = $2")
                        .bind(org_id)
                        .bind(source)
                        .fetch_optional(&mut *c)
                        .await?
                }
                None if of_a_computer(code_attr(attrs, "rule").as_deref()) => {
                    text_attr(attrs, "computer")
                }
                None => None,
            },
        }
    } else if kind == Kind::ProjectRestored {
        // The project, by its name.
        match id_attr(ev.try_get("attrs")?, "project_id") {
            Some(project) => {
                sql::query_scalar("SELECT name FROM projects WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(project)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        }
    } else if kind == Kind::CertificateExpiring {
        // The certificate by its common name (else its subject), or the authority by name.
        let attrs: &str = ev.try_get("attrs")?;
        match (id_attr(attrs, "certificate_id"), id_attr(attrs, "ca_id")) {
            (Some(cert), _) => {
                sql::query_scalar(
                    "SELECT coalesce(nullif(common_name, ''), subject) FROM certificates \
                     WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(cert)
                .fetch_optional(&mut *c)
                .await?
            }
            (None, Some(ca)) => {
                sql::query_scalar(
                    "SELECT name FROM certificate_authorities WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(ca)
                .fetch_optional(&mut *c)
                .await?
            }
            (None, None) => None,
        }
    } else if matches!(
        kind,
        Kind::McpServerNeedsAttention | Kind::McpServerReconnected
    ) {
        // The server, by its name.
        match id_attr(ev.try_get("attrs")?, "server_id") {
            Some(server) => {
                sql::query_scalar(
                    "SELECT display_name FROM mcp_servers WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(server)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        }
    } else if matches!(kind, Kind::McpRequestOpened | Kind::McpRequestDecided) {
        // The server it is about, by name: a connected one, else the name the requester gave.
        match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => sql::query_scalar::<_, Option<String>>(
                "SELECT coalesce(s.display_name, r.display_name, r.catalog_key) \
                     FROM mcp_requests r \
                     LEFT JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
                     WHERE r.org_id = $1 AND r.id = $2",
            )
            .bind(org_id)
            .bind(request)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
            None => None,
        }
    } else if of_access_request(kind) {
        // The agent it is for, by the name it had.
        match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => sql::query_scalar::<_, Option<String>>(
                "SELECT agent_name FROM access_requests WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(request)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
            None => None,
        }
    } else if matches!(kind, Kind::ApiKeyShortened | Kind::ApiKeyEnding) {
        match id_attr(ev.try_get("attrs")?, "api_key_id") {
            Some(key) => {
                // A service account's key is named with its account.
                sql::query_scalar(
                    "SELECT coalesce(a.name || ' / ', '') || k.name FROM api_keys k \
                     LEFT JOIN service_accounts a ON a.org_id = k.org_id AND a.id = k.service_account_id \
                     WHERE k.org_id = $1 AND k.id = $2",
                )
                    .bind(org_id)
                    .bind(key)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        }
    } else if kind == Kind::SyncFailing {
        // The connection the sync writes through, by name.
        match id_attr(ev.try_get("attrs")?, "connection_id") {
            Some(connection) => {
                sql::query_scalar(
                    "SELECT name FROM integration_connections WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(connection)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        }
    } else if kind == Kind::NotificationChannelFailing {
        // The app the channel is in: its own name is on the Channels page.
        code_attr(ev.try_get("attrs")?, "channel").and_then(|app| match app.as_str() {
            "slack" => Some("Slack".to_owned()),
            "teams" => Some("Microsoft Teams".to_owned()),
            _ => None,
        })
    } else if kind == Kind::HoneyTriggered {
        // The decoy, by name.
        match &target {
            Some((k, id)) if k == "secret" => match Uuid::try_parse(id) {
                Ok(secret) => secret_name(&mut *c, org_id, secret).await?,
                Err(_) => None,
            },
            _ => None,
        }
    } else {
        match &target {
            Some((kind, id)) => object_name(&mut *c, org_id, kind, id).await?,
            None => None,
        }
    };
    let count = match kind {
        Kind::SessionRevoked => int_attr(ev.try_get("attrs")?, "sessions_revoked"),
        Kind::SecurityAlert => int_attr(ev.try_get("attrs")?, "count"),
        Kind::AgentQuarantined => int_attr(ev.try_get("attrs")?, "sessions_revoked"),
        Kind::CertificateExpiring => {
            let attrs: &str = ev.try_get("attrs")?;
            int_attr(attrs, "days_left").or_else(|| int_attr(attrs, "days_before"))
        }
        Kind::AgentSignInEnding | Kind::ApiKeyShortened | Kind::ApiKeyEnding => {
            int_attr(ev.try_get("attrs")?, "days_left")
        }
        Kind::ProjectRestored => int_attr(ev.try_get("attrs")?, "changes"),
        Kind::ScimNeedsAttention => int_attr(ev.try_get("attrs")?, "count"),
        Kind::SsoNeedsAttention => {
            let attrs: &str = ev.try_get("attrs")?;
            int_attr(attrs, "days_left").or_else(|| int_attr(attrs, "count"))
        }
        _ => None,
    };
    // Gateway events: which secret (by name), the host the gateway recorded, and why it refused.
    let gateway = matches!(
        kind,
        Kind::RelayDenied | Kind::GitDenied | Kind::BindingPinned
    );
    let (secret, host, reason) = if gateway {
        let attrs: &str = ev.try_get("attrs")?;
        let secret_id = id_attr(attrs, "secret_id").or_else(|| secret_target(&target));
        let secret = match secret_id {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        let reason = (kind != Kind::BindingPinned)
            .then(|| code_attr(attrs, "reason").or_else(|| ev.try_get("outcome").ok()))
            .flatten();
        (secret, host_attr(attrs, "host"), reason)
    } else if kind == Kind::CertificateExpiring {
        // Which it is, as a code the words switch on: an authority when only `ca_id` is named.
        let attrs: &str = ev.try_get("attrs")?;
        let which =
            if id_attr(attrs, "certificate_id").is_none() && id_attr(attrs, "ca_id").is_some() {
                "authority"
            } else {
                "certificate"
            };
        (None, None, Some(which.to_owned()))
    } else if kind == Kind::McpServerNeedsAttention {
        // Why, as a code the words switch on.
        let why = text_attr(ev.try_get("attrs")?, "reason").filter(|r| {
            matches!(
                r.as_str(),
                "secret_deleted" | "disconnected" | "credential_refused" | "skill_withheld"
            )
        });
        (None, None, why)
    } else if kind == Kind::McpRequestOpened {
        // What was asked, read from the request itself.
        let what: Option<String> = match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => {
                sql::query_scalar("SELECT kind FROM mcp_requests WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(request)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        };
        (
            None,
            None,
            what.filter(|k| REQUEST_KINDS.contains(&k.as_str())),
        )
    } else if kind == Kind::McpRequestDecided {
        // What became of it, as the event says (the row may have moved on since).
        let decision = code_attr(ev.try_get("attrs")?, "decision")
            .filter(|d| REQUEST_DECISIONS.contains(&d.as_str()));
        (None, None, decision)
    } else if kind == Kind::AgentApprovalRequested {
        // The key the call would use, by name.
        let secret = match id_attr(ev.try_get("attrs")?, "secret_id") {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        (secret, None, None)
    } else if kind == Kind::AgentApprovalDecided {
        let decision = code_attr(ev.try_get("attrs")?, "decision")
            .filter(|d| ["approved", "denied", "expired"].contains(&d.as_str()));
        (None, None, decision)
    } else if matches!(
        kind,
        Kind::SecretChangeRequested
            | Kind::SecretChangeDecided
            | Kind::SecretChangeApprovalGiven
            | Kind::SecretChangeBypassed
    ) {
        // The secret by the name it had when the change was asked for (an approved delete has removed it by now), and
        // the change or what became of it, as a code the words switch on.
        let attrs: &str = ev.try_get("attrs")?;
        let secret: Option<String> = match id_attr(attrs, "request_id") {
            Some(change) => {
                sql::query_scalar(
                    "SELECT e.name || ' / ' || x.secret_name FROM secret_changes x \
                     JOIN environments e ON e.org_id = x.org_id AND e.id = x.environment_id \
                     WHERE x.org_id = $1 AND x.id = $2",
                )
                .bind(org_id)
                .bind(change)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        };
        let key = match kind {
            Kind::SecretChangeRequested | Kind::SecretChangeBypassed => "change",
            _ => "decision",
        };
        (secret, None, code_attr(attrs, key))
    } else if of_access_request(kind) {
        // What was asked for, by the names of then.
        let attrs: &str = ev.try_get("attrs")?;
        let what: Option<String> = match id_attr(attrs, "request_id") {
            Some(request) => {
                sql::query_scalar(
                    "SELECT CASE WHEN r.server_name IS NOT NULL THEN r.server_name || CASE r.risk_max \
                         WHEN 'read' THEN ' (queries)' WHEN 'write' THEN ' (queries and mutations)' \
                         ELSE ' (every tool)' END \
                       WHEN count(i.*) = 0 THEN 'all of ' || e.name \
                       WHEN count(i.*) = 1 THEN e.name || ' / ' || min(i.secret_name) \
                       ELSE count(i.*) || ' secrets in ' || e.name END \
                     FROM access_requests r \
                     LEFT JOIN environments e ON e.org_id = r.org_id AND e.id = r.environment_id \
                     LEFT JOIN access_request_items i ON i.org_id = r.org_id AND i.request_id = r.id \
                     WHERE r.org_id = $1 AND r.id = $2 GROUP BY e.name, r.server_name, r.risk_max",
                )
                .bind(org_id)
                .bind(request)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        };
        (what, None, code_attr(attrs, "decision"))
    } else if kind == Kind::ApiKeyEnding {
        // Whose it is, as a code the words switch on.
        let attrs: &str = ev.try_get("attrs")?;
        let account = id_attr(attrs, "member_id").is_none();
        (None, None, account.then(|| "service_account".to_owned()))
    } else if kind == Kind::MemberCustomRoleChanged {
        let change = code_attr(ev.try_get("attrs")?, "change")
            .filter(|c| ROLE_CHANGES.contains(&c.as_str()));
        (None, None, change)
    } else if kind == Kind::MemberRoleChanged {
        let attrs: &str = ev.try_get("attrs")?;
        let role = if appointed(attrs) {
            Some("appointed".to_owned())
        } else {
            text_attr(attrs, "role").filter(|r| WORKSPACE_ROLES.contains(&r.as_str()))
        };
        (None, None, role)
    } else if kind == Kind::SignInRulesChanged {
        // What changed, as a code the words switch on.
        let change = code_attr(ev.try_get("attrs")?, "change")
            .filter(|c| crate::audit::RULE_CHANGES.contains(&c.as_str()));
        (None, None, change)
    } else if matches!(kind, Kind::SyncFailing | Kind::NotificationChannelFailing) {
        // Why, as a code the words switch on.
        (None, None, code_attr(ev.try_get("attrs")?, "reason"))
    } else if matches!(
        kind,
        Kind::LeaseCleanupFailed
            | Kind::RotationFailed
            | Kind::RotationOldValueKept
            | Kind::RotationDue
    ) {
        // The secret by name, and why, as a code the words switch on.
        let secret = match secret_target(&target) {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        (secret, None, code_attr(ev.try_get("attrs")?, "reason"))
    } else if matches!(
        kind,
        Kind::AuditStreamFailing
            | Kind::SsoConnectionAdded
            | Kind::SsoConnectionChanged
            | Kind::SsoConnectionRemoved
    ) {
        // The destination or the sign-in provider, by host only.
        (None, host_attr(ev.try_get("attrs")?, "host"), None)
    } else if kind == Kind::SsoNeedsAttention {
        // Why, as a code the words switch on, and for a certificate the provider it belongs to.
        let attrs: &str = ev.try_get("attrs")?;
        let why = code_attr(attrs, "reason")
            .filter(|r| ["refused", "certificate", "expired"].contains(&r.as_str()));
        (None, host_attr(attrs, "host"), why)
    } else if matches!(kind, Kind::SecurityAlert | Kind::AgentQuarantined) {
        // The rule, as a code the words switch on.
        let rule =
            code_attr(ev.try_get("attrs")?, "rule").filter(|r| ALERT_RULES.contains(&r.as_str()));
        if rule.as_deref() == Some(SECRET_SENT) {
            // The file the secret came from and the site it went to.
            let attrs: &str = ev.try_get("attrs")?;
            (text_attr(attrs, "file"), host_attr(attrs, "host"), rule)
        } else {
            (None, None, rule)
        }
    } else {
        (None, None, None)
    };
    let (hold, stops) = if matches!(kind, Kind::WorkspaceHeld | Kind::WorkspaceReleased) {
        let attrs: &str = ev.try_get("attrs")?;
        (hold_attr(attrs), stops_attr(attrs))
    } else {
        (None, None)
    };
    let link =
        match kind {
            // A missing secret opens the server's settings, where its secret is picked; anything else opens the
            // server's page, which says what the last check found.
            Kind::McpServerNeedsAttention | Kind::McpServerReconnected => {
                match id_attr(ev.try_get("attrs")?, "server_id") {
                    Some(server)
                        if matches!(
                            reason.as_deref(),
                            Some("secret_deleted" | "credential_refused")
                        ) =>
                    {
                        format!("{}/{server}/settings", kind.link())
                    }
                    Some(server) => format!("{}/{server}", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's History, where the restore is listed (and can be undone).
            Kind::ProjectRestored => match id_attr(ev.try_get("attrs")?, "project_id") {
                Some(project) => format!("{}/{project}/history", kind.link()),
                None => kind.link().to_owned(),
            },
            Kind::ApiKeyEnding => kind.link_for(reason.as_deref()).to_owned(),
            // The approval itself, by its public id: the link is a web address.
            Kind::AgentApprovalRequested | Kind::AgentApprovalDecided => {
                let approval: Option<String> =
                    match id_attr(ev.try_get("attrs")?, "request_id") {
                        Some(id) => sql::query_scalar(
                            "SELECT public_id FROM agent_approvals WHERE org_id = $1 AND id = $2",
                        )
                        .bind(org_id)
                        .bind(id)
                        .fetch_optional(&mut *c)
                        .await?,
                        None => None,
                    };
                match approval {
                    Some(id) => format!("{}/{id}", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's Approvals page, where the change is.
            Kind::SecretChangeRequested
            | Kind::SecretChangeDecided
            | Kind::SecretChangeApprovalGiven
            | Kind::SecretChangeBypassed => {
                let project: Option<Uuid> =
                    match id_attr(ev.try_get("attrs")?, "request_id") {
                        Some(change) => sql::query_scalar(
                            "SELECT project_id FROM secret_changes WHERE org_id = $1 AND id = $2",
                        )
                        .bind(org_id)
                        .bind(change)
                        .fetch_optional(&mut *c)
                        .await?,
                        None => None,
                    };
                match project {
                    Some(project) => format!("{}/{project}/approvals", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The request itself, on the Approvals page.
            k if of_access_request(k) => match id_attr(ev.try_get("attrs")?, "request_id") {
                Some(request) => format!("{}/{request}", kind.link()),
                None => kind.link().to_owned(),
            },
            // The project's Syncs page, where the sync and its last run are.
            Kind::SyncFailing => match id_attr(ev.try_get("attrs")?, "project_id") {
                Some(project) => format!("{}/{project}/syncs", kind.link()),
                None => kind.link().to_owned(),
            },
            // The project's Rotation page, where the schedule and its last runs are.
            Kind::RotationFailed | Kind::RotationOldValueKept | Kind::RotationDue => {
                match rotation_project(c, org_id, ev).await? {
                    Some(project) => format!("{}/{project}/rotation", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's Dynamic secrets page, where the login and the next try are.
            Kind::LeaseCleanupFailed => {
                let project = match secret_target(&target) {
                    Some(id) => project_of_secret(c, org_id, id).await?,
                    None => None,
                };
                match project {
                    Some(project) => format!("{}/{project}/dynamic", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The recording itself, where what the agent did before and after is.
            Kind::SecurityAlert if of_a_computer(reason.as_deref()) => {
                match recording_attr(ev.try_get("attrs")?) {
                    Some(recording) => format!("/access/recordings/{recording}"),
                    None => payload_link(kind, reason.as_deref()),
                }
            }
            _ => payload_link(kind, reason.as_deref()),
        };
    let link = with_public_id(&mut *c, link, kind.link()).await?;
    Ok(Payload {
        kind,
        actor,
        object_name,
        count,
        secret_name: secret,
        host,
        reason,
        hold,
        stops,
        occurred_at: iso_millis(ev.try_get::<OffsetDateTime, _>("at")?),
        link,
    })
}

/// `link` with the row it names (`/secrets/<uuid>/rotation`) by its public id, the only id the console knows: the edge
/// layer swaps uuids in API answers, but not in an email. A row that has none leaves the kind's own page.
async fn with_public_id(
    c: &mut PgConnection,
    link: String,
    page: &str,
) -> Result<String, sql::Error> {
    let Some((segment, id)) = link
        .split('/')
        .find_map(|s| Uuid::try_parse(s).ok().map(|id| (s.to_owned(), id)))
    else {
        return Ok(link);
    };
    let public: Option<String> =
        sql::query_scalar("SELECT public_id FROM public_ids WHERE id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?;
    Ok(public.map_or_else(|| page.to_owned(), |p| link.replacen(&segment, &p, 1)))
}

/// The console page a notification opens: the kind's own page, except an expiring authority,
/// which is replaced on the Authorities tab.
pub(super) fn payload_link(kind: Kind, reason: Option<&str>) -> String {
    if kind == Kind::CertificateExpiring && reason == Some("authority") {
        "/app/certs/authorities".to_owned()
    } else if kind == Kind::SecurityAlert && reason == Some(crate::audit::LEAKED_KEY.as_str()) {
        "/app/scan/findings".to_owned()
    } else if kind == Kind::SecurityAlert && of_a_computer(reason) {
        "/access/computers".to_owned()
    } else {
        kind.link_for(reason).to_owned()
    }
}

async fn actor(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: &str,
    id: String,
    users: Users,
) -> Result<Option<PayloadActor>, sql::Error> {
    if kind == "service" {
        return Ok(Some(PayloadActor {
            kind: ActorType::Service,
            id,
            name: "Locksmith".to_owned(),
        }));
    }
    let Ok(uuid) = Uuid::try_parse(&id) else {
        return Ok(None);
    };
    Ok(match kind {
        "agent" => Some(PayloadActor {
            kind: ActorType::Agent,
            id,
            name: agent_name(c, org_id, uuid)
                .await?
                .unwrap_or_else(|| "An agent".to_owned()),
        }),
        "serviceaccount" => {
            let name: Option<String> = sql::query_scalar(
                "SELECT name FROM service_accounts WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(uuid)
            .fetch_optional(c)
            .await?;
            Some(PayloadActor {
                kind: ActorType::Service,
                id,
                name: name.unwrap_or_else(|| "A service account".to_owned()),
            })
        }
        "user" => Some(PayloadActor {
            kind: ActorType::User,
            id,
            name: user_name(c, uuid, users)
                .await?
                .unwrap_or_else(|| match users {
                    Users::ByEmail => "A member".to_owned(),
                    Users::ByDisplayName => "A user".to_owned(),
                }),
        }),
        _ => None,
    })
}

async fn object_name(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: &str,
    id: &str,
) -> Result<Option<String>, sql::Error> {
    let Ok(id) = Uuid::try_parse(id) else {
        return Ok(None);
    };
    match kind {
        "agent" => agent_name(c, org_id, id).await,
        "grant" => {
            sql::query_scalar(
                "SELECT a.name FROM agent_grants g \
                 JOIN agents a ON a.org_id = g.org_id AND a.id = g.agent_id \
                 WHERE g.org_id = $1 AND g.id = $2",
            )
            .bind(org_id)
            .bind(id)
            .fetch_optional(c)
            .await
        }
        _ => Ok(None),
    }
}

async fn agent_name(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<String>, sql::Error> {
    sql::query_scalar("SELECT name FROM agents WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(id)
        .fetch_optional(c)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expiring_authority_opens_the_authorities_tab() {
        assert_eq!(
            payload_link(Kind::CertificateExpiring, Some("authority")),
            "/app/certs/authorities"
        );
        assert_eq!(
            payload_link(Kind::CertificateExpiring, Some("certificate")),
            "/app/certs/certificates"
        );
        assert_eq!(
            payload_link(Kind::SecurityAlert, Some("authority")),
            Kind::SecurityAlert.link()
        );
        assert_eq!(
            payload_link(Kind::SecurityAlert, Some("leaked_key")),
            "/app/scan/findings"
        );
        assert_eq!(
            payload_link(Kind::SecurityAlert, Some("recorder_quiet")),
            "/access/computers"
        );
    }

    #[test]
    fn only_the_id_of_a_recording_goes_into_a_link() {
        let attrs = |id: &str| serde_json::json!({ "recording_id": { "text": id } }).to_string();
        assert_eq!(
            recording_attr(&attrs("rcd_12ab")).as_deref(),
            Some("rcd_12ab")
        );
        for bad in ["rcd_", "rcd_a/../b", "rcd_a?x", "usr_12ab", ""] {
            assert_eq!(recording_attr(&attrs(bad)), None, "{bad}");
        }
        assert_eq!(recording_attr("{}"), None);
    }

    #[test]
    fn reads_ledger_references_and_nothing_else() {
        let id = "0198c0de-0000-7000-8000-000000000001";
        assert_eq!(
            parse_ref(Some(&format!("User:{}", id.to_uppercase()))),
            Some(("user".to_owned(), id.to_owned()))
        );
        assert_eq!(
            parse_ref(Some("service:control_plane")),
            Some(("service".to_owned(), "control_plane".to_owned()))
        );
        for bad in ["", "user", "user:", "robot:1", "user:a b", "user:a:b"] {
            assert_eq!(parse_ref(Some(bad)), None, "{bad}");
        }
        assert_eq!(parse_ref(Some(&format!("user:{}", "a".repeat(65)))), None);
        assert_eq!(parse_ref(None), None);
    }

    #[test]
    fn reads_one_integer_from_the_attributes() {
        let attrs = r#"{"sessions_revoked":{"int":3},"note":{"text":"x"},"neg":{"int":-1}}"#;
        assert_eq!(int_attr(attrs, "sessions_revoked"), Some(3));
        assert_eq!(int_attr(attrs, "note"), None);
        assert_eq!(int_attr(attrs, "neg"), None);
        assert_eq!(int_attr(attrs, "missing"), None);
        assert_eq!(int_attr("not json", "sessions_revoked"), None);
    }

    #[test]
    fn reads_one_id_from_the_attributes() {
        let attrs =
            r#"{"member_id":{"id":"0197c1f0-0000-7000-8000-0000000000b2"},"other":{"int":1}}"#;
        assert_eq!(
            id_attr(attrs, "member_id"),
            Uuid::try_parse("0197c1f0-0000-7000-8000-0000000000b2").ok()
        );
        assert_eq!(id_attr(attrs, "other"), None);
        assert_eq!(id_attr(r#"{"member_id":{"id":"x"}}"#, "member_id"), None);
    }
}
