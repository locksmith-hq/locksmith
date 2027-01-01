//! What a chat channel may be told: the seam for a build that posts the workspace's alerts to Slack and Microsoft Teams.
//!
//! The inbox and email reach one member at a time. A channel reaches whoever is in it, guests from other companies
//! included, so the same ledger events are narrowed first:
//! - a kind is in a channel only when [`group`] puts it in a [`Group`]; what concerns one user stays in their inbox;
//! - users are named by display name, never by email;
//! - [`Notice::without_names`] leaves out the names of secrets, agents, users and hosts too.
//!
//! [`read`] turns the ledger into notices, [`describe`] and [`details`] write their words. Who gets which, and the
//! sending, are the caller's.

use uuid::Uuid;

use super::fanout::{self, Users};
use super::{ActorType, Described, Kind, Payload, PayloadActor, email};
use crate::db::sql::{self, PgConnection, Row};

/// What a channel's events are chosen by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    /// Someone may be misusing the workspace, or who may do what in it changed.
    Security,
    /// Something stopped working, or is about to.
    Attention,
    /// Someone waits for an answer.
    Requests,
    /// What happened, for the record.
    Activity,
}

impl Group {
    pub const ALL: [Self; 4] = [
        Self::Security,
        Self::Attention,
        Self::Requests,
        Self::Activity,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Attention => "attention",
            Self::Requests => "requests",
            Self::Activity => "activity",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|g| g.as_str() == s)
    }
}

/// The group a kind is in, or `None` for one that is never told in a channel: it concerns one user, whom the inbox
/// tells alone, or the channel itself. A new kind does not compile until it has an answer here.
pub fn group(kind: Kind) -> Option<Group> {
    Some(match kind {
        Kind::HoneyTriggered
        | Kind::SecurityAlert
        | Kind::AgentQuarantined
        | Kind::AgentsPaused
        | Kind::AgentsResumed
        | Kind::WorkspaceHeld
        | Kind::WorkspaceReleased
        | Kind::RoleCreated
        | Kind::RoleChanged
        | Kind::RoleDeleted
        | Kind::MemberCustomRoleChanged
        | Kind::MemberRoleChanged
        | Kind::ProductionAccessGiven
        | Kind::SignInPassGiven
        | Kind::SignInRulesChanged
        | Kind::SignInRulesReset
        | Kind::SsoConnectionAdded
        | Kind::SsoConnectionChanged
        | Kind::SsoConnectionRemoved
        | Kind::SsoSettingsChanged => Group::Security,
        Kind::SyncFailing
        | Kind::AuditStreamFailing
        | Kind::ScimNeedsAttention
        | Kind::SsoNeedsAttention
        | Kind::LeaseCleanupFailed
        | Kind::RotationFailed
        | Kind::RotationOldValueKept
        | Kind::RotationDue
        | Kind::CertificateExpiring
        | Kind::McpServerNeedsAttention
        | Kind::McpServerReconnected => Group::Attention,
        // Of the agent approvals, only those an owner or admin decides ([`read`]).
        Kind::McpRequestOpened
        | Kind::SecretChangeRequested
        | Kind::SecretChangeApprovalGiven
        | Kind::AccessRequestSent
        | Kind::AgentApprovalRequested => Group::Requests,
        Kind::RelayDenied
        | Kind::GitDenied
        | Kind::SessionRevoked
        | Kind::GrantRevoked
        | Kind::AgentDeleted
        | Kind::BindingPinned
        | Kind::SecretChangeBypassed
        | Kind::ProjectRestored => Group::Activity,
        Kind::McpRequestDecided
        | Kind::SecretChangeDecided
        // Its agent's user alone answers it, or sends it on.
        | Kind::AccessRequestOpened
        | Kind::AccessRequestDecided
        | Kind::AgentApprovalDecided
        | Kind::AgentSignInEnding
        | Kind::ApiKeyShortened
        | Kind::ApiKeyEnding
        | Kind::NotificationChannelFailing
        | Kind::Test => return None,
    })
}

/// One event that a channel may be told of.
#[derive(Debug, Clone)]
pub struct Notice {
    /// Its place in the ledger.
    pub seq: i64,
    pub group: Group,
    /// The project it is about, when it is about one.
    pub project: Option<Uuid>,
    /// The agent, connection, server or other row it is about: several notices of one kind about the same one can be
    /// told together. An internal id, never to be shown.
    pub about: Option<Uuid>,
    /// Names users by display name. Its actor's `id` is internal, never to be shown.
    pub payload: Payload,
}

impl Notice {
    /// The same notice for a channel that must not see names: what happened, when, and the page to open.
    pub fn without_names(mut self) -> Self {
        let p = &mut self.payload;
        // Locksmith itself is nobody's name.
        if p.actor.as_ref().is_some_and(|a| !is_locksmith(a)) {
            p.actor = None;
        }
        p.object_name = match p.kind {
            // Without one, the words are about every session of the workspace.
            Kind::SessionRevoked => p.object_name.as_ref().map(|_| "an agent".to_owned()),
            Kind::MemberCustomRoleChanged | Kind::MemberRoleChanged | Kind::SignInPassGiven => {
                Some("a user".to_owned())
            }
            Kind::ProductionAccessGiven => Some("a user or group".to_owned()),
            Kind::ProjectRestored => Some("a project".to_owned()),
            _ => None,
        };
        p.secret_name = None;
        p.host = None;
        self
    }
}

/// Whether Locksmith itself acted, not a service account, which has a row.
fn is_locksmith(a: &PayloadActor) -> bool {
    a.kind == ActorType::Service && Uuid::try_parse(&a.id).is_err()
}

/// What one [`read`] found.
#[derive(Debug, Default)]
pub struct Page {
    /// Oldest first.
    pub notices: Vec<Notice>,
    /// The last ledger row it looked at, told or not: where the next read starts. `None` when there was none.
    pub last_seq: Option<i64>,
}

/// The notices among the first `limit` ledger rows after `after`, on a connection bound to the workspace.
pub async fn read(
    c: &mut PgConnection,
    org_id: Uuid,
    after: i64,
    limit: i64,
) -> Result<Page, sql::Error> {
    let events = sql::query(
        "SELECT seq, kind, actor, target, outcome, attrs::text AS attrs, at FROM audit_events \
         WHERE org_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(org_id)
    .bind(after)
    .bind(limit)
    .fetch_all(&mut *c)
    .await?;
    let mut page = Page::default();
    for ev in &events {
        let seq: i64 = ev.try_get("seq")?;
        page.last_seq = Some(seq);
        let Some(kind) = Kind::parse(ev.try_get("kind")?) else {
            continue;
        };
        let Some(group) = group(kind) else {
            continue;
        };
        if fanout::is_told_otherwise(&mut *c, org_id, kind, ev).await?
            || (kind == Kind::AgentApprovalRequested
                && !fanout::is_for_admins(&mut *c, org_id, ev).await?)
        {
            continue;
        }
        page.notices.push(Notice {
            seq,
            group,
            project: project(&mut *c, org_id, kind, ev).await?,
            about: about(ev)?,
            payload: fanout::payload(&mut *c, org_id, kind, ev, Users::ByDisplayName).await?,
        });
    }
    Ok(page)
}

/// The project an event is about: the one it names, else its secret's or its waiting change's.
async fn project(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: Kind,
    ev: &sql::PgRow,
) -> Result<Option<Uuid>, sql::Error> {
    let attrs: &str = ev.try_get("attrs")?;
    if let Some(project) = fanout::id_attr(attrs, "project_id") {
        return Ok(Some(project));
    }
    if matches!(
        kind,
        Kind::SecretChangeRequested | Kind::SecretChangeApprovalGiven | Kind::SecretChangeBypassed
    ) && let Some(change) = fanout::id_attr(attrs, "request_id")
    {
        return sql::query_scalar(
            "SELECT project_id FROM secret_changes WHERE org_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(change)
        .fetch_optional(c)
        .await;
    }
    let secret = fanout::id_attr(attrs, "secret_id")
        .or_else(|| fanout::secret_target(&fanout::parse_ref(ev.try_get("target").ok()?)));
    match secret {
        Some(secret) => fanout::project_of_secret(c, org_id, secret).await,
        None => Ok(None),
    }
}

/// What several events of one kind can have in common: the agent that acted, else the row an attribute names, else the
/// target.
fn about(ev: &sql::PgRow) -> Result<Option<Uuid>, sql::Error> {
    let attrs: &str = ev.try_get("attrs")?;
    let row = |reference: Option<(String, String)>| {
        reference.and_then(|(kind, id)| Some((kind, Uuid::try_parse(&id).ok()?)))
    };
    if let Some((kind, agent)) = row(fanout::parse_ref(ev.try_get("actor")?))
        && kind == "agent"
    {
        return Ok(Some(agent));
    }
    Ok([
        "connection_id",
        "server_id",
        "stream_id",
        "certificate_id",
        "ca_id",
        "member_id",
        "group_id",
    ]
    .iter()
    .find_map(|key| fanout::id_attr(attrs, key))
    .or(row(fanout::parse_ref(ev.try_get("target")?)).map(|(_, id)| id)))
}

/// The words of a notice. Those of the inbox, except where the inbox speaks to the one user it tells.
pub fn describe(p: &Payload) -> Described {
    let mut d = super::describe(p);
    match p.kind {
        Kind::SecurityAlert if p.reason.as_deref() == Some("sign_in_failures") => {
            d.title = format!(
                "Repeated failed sign-ins for {}",
                p.object_name.as_deref().unwrap_or("a user")
            );
            d.body = format!(
                "{} sign-in codes for this user were used up by wrong guesses in a short time. Ask them if it was them. If not, someone may be trying to get into their account.",
                p.count.unwrap_or(0)
            );
        }
        Kind::AgentApprovalRequested => {
            let agent = p.object_name.as_deref().unwrap_or("an agent");
            d.title = match p.secret_name.as_deref() {
                Some(secret) => format!("{agent} is waiting for approval to use {secret}"),
                None => format!("{agent} is waiting for approval"),
            };
            d.body = "One of its limits asks an owner or admin before this call. It closes after a day without an answer.".to_owned();
        }
        Kind::SecretChangeApprovalGiven => {
            let secret = p.secret_name.as_deref().unwrap_or("a secret");
            d.title = format!("A change to {secret} waits for its next approval");
        }
        _ => {}
    }
    // A stand-in for a name ("a secret was not rotated") starts the title when there is none.
    if let Some(rest) = ["a ", "an "].iter().find_map(|article| {
        d.title
            .strip_prefix(article)
            .map(|_| d.title[1..].to_owned())
    }) {
        d.title = format!("A{rest}");
    }
    d
}

/// The names in a notice, each with its label: who acted, what it was about, the secret and the host.
pub fn details(p: &Payload) -> Vec<(&'static str, &str)> {
    let actor = p.actor.as_ref().and_then(|a| match a.kind {
        ActorType::Agent => Some(("Agent", a.name.as_str())),
        ActorType::User => Some(("By", a.name.as_str())),
        ActorType::Service if is_locksmith(a) => None,
        ActorType::Service => Some(("Service account", a.name.as_str())),
    });
    let object = p
        .object_name
        .as_deref()
        .map(|name| (email::object_label(p), name));
    let secret = p
        .secret_name
        .as_deref()
        .map(|name| (email::secret_label(p), name));
    let host = p.host.as_deref().map(|host| (email::host_label(p), host));
    [actor, object, secret, host]
        .into_iter()
        .flatten()
        .collect()
}

/// The console page a notice is about: what its button says and the full address, or `None` when the install has no
/// console address.
pub fn action(p: &Payload, console_url: Option<&str>) -> Option<(&'static str, String)> {
    let href = email::console_link(console_url, &p.link)?;
    Some((email::button(p), href))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(kind: Kind) -> Notice {
        Notice {
            seq: 1,
            group: Group::Activity,
            project: None,
            about: None,
            payload: Payload {
                kind,
                actor: Some(PayloadActor {
                    kind: ActorType::User,
                    id: "u1".into(),
                    name: "NAME-actor".into(),
                }),
                object_name: Some("NAME-object".into()),
                count: Some(3),
                secret_name: Some("NAME-secret".into()),
                host: Some("NAME-host".into()),
                reason: None,
                hold: None,
                stops: None,
                occurred_at: "2026-12-03T10:00:00.000Z".into(),
                link: kind.link().into(),
            },
        }
    }

    #[test]
    fn groups_round_trip() {
        for g in Group::ALL {
            assert_eq!(Group::parse(g.as_str()), Some(g));
        }
        assert_eq!(Group::parse("everything"), None);
    }

    #[test]
    fn what_concerns_one_user_is_in_no_group() {
        for kind in [
            Kind::McpRequestDecided,
            Kind::SecretChangeDecided,
            Kind::AgentApprovalDecided,
            Kind::AgentSignInEnding,
            Kind::NotificationChannelFailing,
            Kind::Test,
        ] {
            assert_eq!(group(kind), None, "{kind:?}");
        }
    }

    #[test]
    fn a_notice_without_names_has_none_and_still_reads_well() {
        for kind in Kind::ALL.into_iter().filter(|k| group(*k).is_some()) {
            for reason in [
                None,
                Some("denied"),
                Some("sign_in_failures"),
                Some("denied_burst"),
                Some("secret_read"),
                Some("secret_sent"),
                Some("recorder_quiet"),
                Some("call"),
                Some("given"),
            ] {
                let mut n = notice(kind);
                n.payload.reason = reason.map(str::to_owned);
                let p = n.without_names().payload;
                let d = describe(&p);
                let all = format!("{} {} {:?}", d.title, d.body, details(&p));
                assert!(!all.contains("NAME"), "{kind:?}: {all}");
                assert!(
                    d.title.chars().next().is_some_and(char::is_uppercase),
                    "{kind:?}: {}",
                    d.title
                );
            }
        }
        let hidden = notice(Kind::SessionRevoked).without_names().payload;
        assert_eq!(
            describe(&hidden).title,
            "A session of an agent was revoked",
            "not every session"
        );
        let mut every = notice(Kind::SessionRevoked);
        every.payload.object_name = None;
        assert_eq!(
            describe(&every.without_names().payload).title,
            "Every live agent session was revoked"
        );
    }

    #[test]
    fn locksmith_is_named_even_when_names_are_not() {
        let mut n = notice(Kind::AgentsPaused);
        n.payload.actor = Some(PayloadActor {
            kind: ActorType::Service,
            id: "system".into(),
            name: "Locksmith".into(),
        });
        let p = n.without_names().payload;
        assert!(describe(&p).body.starts_with("Locksmith paused"));
        assert!(details(&p).is_empty());

        // A service account has a name of its own.
        let mut n = notice(Kind::AgentsPaused);
        let account = n.payload.actor.as_mut().unwrap();
        account.kind = ActorType::Service;
        account.id = Uuid::now_v7().to_string();
        assert_eq!(details(&n.payload)[0], ("Service account", "NAME-actor"));
        assert_eq!(n.without_names().payload.actor, None);
    }

    #[test]
    fn the_words_speak_to_a_channel_and_not_to_one_user() {
        for kind in Kind::ALL.into_iter().filter(|k| group(*k).is_some()) {
            for reason in [None, Some("sign_in_failures")] {
                let mut n = notice(kind);
                n.payload.reason = reason.map(str::to_owned);
                let d = describe(&n.payload);
                let all = format!("{} {}", d.title, d.body);
                for personal in ["your yes", "your account", "your request", "sign in as you"] {
                    assert!(!all.contains(personal), "{kind:?}: {all}");
                }
            }
        }
    }

    #[test]
    fn a_notice_opens_its_page_in_the_console() {
        let p = notice(Kind::HoneyTriggered).payload;
        let (label, href) = action(&p, Some("https://console.example/")).unwrap();
        assert!(!label.is_empty());
        assert_eq!(href, "https://console.example/#/app/scan/decoys");
        assert_eq!(action(&p, None), None);
    }

    #[test]
    fn details_label_who_acted_and_what_it_was_about() {
        let mut n = notice(Kind::RelayDenied);
        n.payload.object_name = None;
        assert_eq!(
            details(&n.payload),
            [
                ("By", "NAME-actor"),
                ("Secret", "NAME-secret"),
                ("Host", "NAME-host")
            ]
        );
        n.payload.actor.as_mut().unwrap().kind = ActorType::Agent;
        assert_eq!(details(&n.payload)[0], ("Agent", "NAME-actor"));
        assert!(
            details(&notice(Kind::SyncFailing).payload).contains(&("Connection", "NAME-object"))
        );
    }
}
