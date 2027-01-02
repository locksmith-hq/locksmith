//! The emails about an invite.

use super::*;

const INVITE_FOOTER: &str = "Locksmith sent this because an owner or admin of a Locksmith workspace invited this \
                             address. If you did not expect it, ignore this email.";

/// Who sent an invite and to which workspace, as the email names them. Either may be missing.
#[derive(Default)]
pub(crate) struct InviteFrom {
    pub workspace: Option<String>,
    pub inviter: Option<String>,
}

/// The stored hash of the invite a presented link opens, whether it is the link of the invite or of its reminder.
pub(super) async fn invite_hash(
    state: &AppState,
    presented: &PresentedInvite,
) -> Result<TokenHash, ApiError> {
    let hash = presented.hash().ok_or_else(ApiError::not_found)?;
    let stored: Vec<u8> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT invite_hash_of($1)")
                    .bind(hash.as_slice())
                    .fetch_one(&mut *c)
                    .await
                    .map_err(ApiError::from)
            })
        })
        .await?;
    stored
        .try_into()
        .map_err(|_| ApiError::bare(Kind::Internal))
}

/// How many invites of a workspace one pass reminds; the next pass takes the rest.
const REMINDERS_PER_PASS: i64 = 20;

/// An invite whose reminder is this pass's to send.
struct Reminder {
    id: Uuid,
    email: String,
    token: InviteToken,
    from: InviteFrom,
}

/// Emails each user whose invite to `org_id` ends within two days, once ([`crate::notify::catch_up`]). Marked before
/// it is sent, so two servers never send two, and one that fails to go out is not tried again: the inviter still sees
/// the invite in the console. Nothing is marked while the links would not open for the reader.
pub(crate) async fn remind_invited(
    db: &crate::db::Database,
    org_id: Uuid,
    mailer: &dyn crate::notify::mailer::Mailer,
    console_url: Option<&str>,
) {
    let Some(console) = console_url.filter(|c| !crate::app::is_loopback_url(c)) else {
        return;
    };
    let due = db
        .with_org(org_id, move |c| {
            Box::pin(async move { claim_reminders(c, org_id).await })
        })
        .await;
    let due = match due {
        Ok(due) => due,
        Err(e) => {
            tracing::error!(org_id = %org_id, error.type = %crate::problem::db_error_type(&e), "invite reminders not read");
            return;
        }
    };
    for r in due {
        let mail = reminder_mail(console, r.token.link_text(), &r.from)
            .to(&r.email, format!("invite-reminder-{}", r.id));
        if let Err(e) = mailer.send(&mail).await {
            tracing::warn!(org_id = %org_id, error.type = e.code.as_str(), "invite reminder not sent");
        }
    }
}

async fn claim_reminders(c: &mut PgConnection, org_id: Uuid) -> sql::Result<Vec<Reminder>> {
    let rows = sql::query(
        "SELECT i.id, i.email, o.name AS workspace, coalesce(nullif(u.display_name, ''), u.email) AS inviter \
           FROM invites i JOIN orgs o ON o.id = i.org_id LEFT JOIN users u ON u.id = i.invited_by \
          WHERE i.org_id = $1 AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.reminded_at IS NULL \
            AND i.expires_at > now() AND i.expires_at <= now() + interval '2 days' \
          ORDER BY i.expires_at LIMIT $2 FOR UPDATE OF i SKIP LOCKED",
    )
    .bind(org_id)
    .bind(REMINDERS_PER_PASS)
    .fetch_all(&mut *c)
    .await?;
    let mut due = Vec::with_capacity(rows.len());
    for r in rows {
        // No random source: left unmarked for the next pass.
        let Some((token, hash)) = InviteToken::mint() else {
            break;
        };
        let id: Uuid = r.try_get("id")?;
        sql::query("UPDATE invites SET reminder_hash = $2, reminded_at = now() WHERE id = $1")
            .bind(id)
            .bind(hash.as_slice())
            .execute(&mut *c)
            .await?;
        due.push(Reminder {
            id,
            email: r.try_get("email")?,
            token,
            from: InviteFrom {
                workspace: r.try_get("workspace")?,
                inviter: r.try_get("inviter")?,
            },
        });
    }
    Ok(due)
}

/// The one reminder of an invite that ends within two days, with a link of its own to the same invite.
pub(crate) fn reminder_mail(
    console: &str,
    token: &str,
    from: &InviteFrom,
) -> crate::notify::email::Message {
    let mut mail = invite_mail(console, token, from);
    let workspace = from.workspace.as_deref().unwrap_or("Locksmith");
    let title = format!("Your invite to {workspace} ends soon");
    let who = match &from.inviter {
        Some(i) => format!("{i} invited you to the {workspace} workspace on Locksmith. "),
        None => String::new(),
    };
    mail.content.body = format!(
        "{who}The invite works for less than two more days. Create your account with this email address to join. \
         This is the only reminder."
    );
    mail.subject.clone_from(&title);
    mail.content.title = title;
    mail
}

/// The email with an invite link, in the branded template: it names who invited and the workspace.
pub(crate) fn invite_mail(
    console: &str,
    token: &str,
    from: &InviteFrom,
) -> crate::notify::email::Message {
    use crate::notify::email::{Content, Message, Tone, icon_for};
    let link = format!("{}/#/invite/{token}", console.trim_end_matches('/'));
    let title = match &from.workspace {
        Some(w) => format!("Join {w} on Locksmith"),
        None => "You are invited to Locksmith".to_owned(),
    };
    let who = match (&from.inviter, &from.workspace) {
        (Some(i), Some(w)) => format!("{i} invited you to the {w} workspace on Locksmith. "),
        (Some(i), None) => format!("{i} invited you to a workspace on Locksmith. "),
        _ => String::new(),
    };
    let body = format!(
        "{who}Open this link and create your account with this email address to join the workspace. It works \
         once, for 7 days."
    );
    Message::new(
        Content {
            workspace: from
                .workspace
                .clone()
                .unwrap_or_else(|| "Locksmith".to_owned()),
            product: "Invite".to_owned(),
            icon: icon_for("Invite"),
            tone: Tone::Brand,
            title,
            body,
            rows: Vec::new(),
            href: Some(link),
            footer: INVITE_FOOTER.to_owned(),
        },
        "Join the workspace",
    )
}
