//! Emails sent at once to the users a change is about, when an inbox cannot tell them: a user who was removed is in the
//! workspace no more, and nobody is in a deleted one. No rule turns them off. Each is sent once and not tried again:
//! the change itself is in the audit log.

use std::time::Duration;

use uuid::Uuid;

use super::email::{Message, Tone, console_link, when};
use super::iso_millis;
use super::mailer::OutboundMail;
use crate::app::AppState;
use crate::auth::OrgRole;
use crate::db::sql::{self, PgConnection};

/// How long the request that made the change waits for the mail server.
const TIMEOUT: Duration = Duration::from_secs(5);
const ACCOUNT_FOOTER: &str = "Locksmith sent this about your own account.";
const DELETED_FOOTER: &str = "You get this email because you owned this workspace in Locksmith. Every owner gets it, and it cannot be turned off.";
const WELCOME_FOOTER: &str = "Locksmith sent this once, because you created an account.";

/// A user to email.
#[derive(Clone)]
pub struct Reader {
    pub email: String,
    pub time_zone: Option<String>,
}

/// What an email about a change says of it.
pub struct Change {
    pub workspace: String,
    /// Who made it, by email.
    pub by: String,
    /// Who to tell.
    pub readers: Vec<Reader>,
}

/// The change `by` makes in the bound workspace, for `readers`; those with no verified address are left out. Read before
/// the change: a removed user's row cannot be read after it.
pub async fn change(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
    readers: &[Uuid],
) -> Result<Change, sql::Error> {
    let workspace = sql::query_scalar("SELECT name FROM orgs WHERE id = $1")
        .bind(org_id)
        .fetch_one(&mut *c)
        .await?;
    let by: Option<Option<String>> = sql::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(by)
        .fetch_optional(&mut *c)
        .await?;
    let readers: Vec<(String, Option<String>)> = sql::query_as(
        "SELECT email, time_zone FROM users \
         WHERE id = ANY($1) AND email_verified AND email IS NOT NULL ORDER BY id",
    )
    .bind(readers)
    .fetch_all(&mut *c)
    .await?;
    Ok(Change {
        workspace,
        by: by.flatten().unwrap_or_else(|| "Someone".to_owned()),
        readers: readers
            .into_iter()
            .map(|(email, time_zone)| Reader { email, time_zone })
            .collect(),
    })
}

/// Sends one email. One that cannot be sent never fails the change it is about.
pub async fn send(state: &AppState, mail: OutboundMail) {
    let Some(mailer) = state.mailer() else {
        return;
    };
    match tokio::time::timeout(TIMEOUT, mailer.send(&mail)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(error.type = e.code.as_str(), "email about a change not sent");
        }
        Err(_) => tracing::warn!(error.type = "timeout", "email about a change not sent"),
    }
}

/// Tells each reader of `change`, in their own time zone. `what` names the change in the idempotency key.
pub async fn tell(
    state: &AppState,
    change: &Change,
    what: &str,
    mail: impl Fn(&Change, &str) -> Message,
) {
    let (now, id) = (iso_millis(time::OffsetDateTime::now_utc()), Uuid::now_v7());
    futures_util::future::join_all(change.readers.iter().enumerate().map(|(i, r)| {
        let mail = mail(change, &when(&now, r.time_zone.as_deref()));
        send(state, mail.to(&r.email, format!("{what}-{id}-{i}")))
    }))
    .await;
}

fn rows(c: &Change, when: &str) -> Vec<(String, String)> {
    [
        ("Workspace", c.workspace.as_str()),
        ("By", &c.by),
        ("When", when),
    ]
    .map(|(label, value)| (label.to_owned(), value.to_owned()))
    .into()
}

/// To the user whose role changed.
pub fn role_mail(c: &Change, role: OrgRole, when: &str, console: Option<&str>) -> Message {
    let (now, means) = match role {
        OrgRole::Owner => (
            "an owner",
            "Owners manage everything in the workspace, its billing and other owners included.",
        ),
        OrgRole::Admin => (
            "an admin",
            "Admins manage the workspace's users, projects and agents.",
        ),
        OrgRole::Member => (
            "a member",
            "Members work with the projects they have access to and do not manage the workspace.",
        ),
    };
    Message::account(
        "Your account",
        &format!("You are now {now} of {}", c.workspace),
        &format!("{} changed your role. {means}", c.by),
        ACCOUNT_FOOTER,
    )
    .in_workspace(&c.workspace)
    .with_rows(rows(c, when))
    .with_button("Open Locksmith", console_link(console, "/"))
}

/// To the user who was removed.
pub fn removed_mail(c: &Change, when: &str) -> Message {
    Message::account(
        "Your account",
        &format!("You no longer have access to {}", c.workspace),
        &format!(
            "{} removed you from the workspace, and the agents you connected there are deleted. Your account and your \
             other workspaces stay as they are.",
            c.by
        ),
        ACCOUNT_FOOTER,
    )
    .in_workspace(&c.workspace)
    .with_tone(Tone::Warning)
    .with_rows(rows(c, when))
}

/// To every owner of a deleted workspace.
pub fn deleted_mail(c: &Change, when: &str) -> Message {
    Message::account(
        "Workspace",
        &format!("The {} workspace was deleted", c.workspace),
        &format!(
            "{} deleted it. Its agents are stopped and nobody can open it. If this was a mistake, write to \
             support@withlocksmith.com now, while its data is still kept.",
            c.by
        ),
        DELETED_FOOTER,
    )
    .in_workspace(&c.workspace)
    .with_tone(Tone::Urgent)
    .with_rows(rows(c, when))
}

/// To a user who just signed up.
pub fn welcome_mail(console: Option<&str>) -> Message {
    Message::account(
        "Welcome",
        "Your Locksmith account is ready",
        "Three steps get your first agent working without ever seeing a secret.",
        WELCOME_FOOTER,
    )
    .with_steps(&[
        "Create a project and add a secret",
        "Connect your agent",
        "Give it access to that secret",
    ])
    .with_button("Open Locksmith", console_link(console, "/"))
}
