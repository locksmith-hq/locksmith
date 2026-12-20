//! Email about a user's own account, sent to that user alone (decision WA-2: sign-in records live in the account log,
//! outside every workspace). Today one kind: the code-guessing alert, written by the paid build's security watch when
//! a user's sign-in codes are used up by wrong guesses again and again. A single refused sign-in sends nothing (owner,
//! 2026-12-20).
//!
//! The email is sent once, at once, and not queued for retries: the alert itself stays in the user's account log
//! (Sign-in activity), whether or not the email went out.

use time::OffsetDateTime;
use uuid::Uuid;

use super::mailer::{Mailer, OutboundMail};
use super::{Kind, Payload, email, iso_millis};
use crate::db::{Database, sql};

/// Why the alert's email did not go out. Neither carries the message: the caller logs it by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The user's address could not be read.
    Database,
    /// The mail provider refused or could not be reached.
    Mail,
}

/// Where the alert links: the user's own Sign-in activity, on User settings.
const ACCOUNT_LINK: &str = "account";

/// The code-guessing alert's email to `user`: `count` codes used up by wrong guesses, the last at `at`. `key` makes a
/// resend of the same alert a no-op at the mail provider. Answers whether an email was sent: none when the user has no
/// verified address.
pub async fn send_sign_in_alert(
    db: &Database,
    mailer: &dyn Mailer,
    console_url: Option<&str>,
    user: Uuid,
    count: u64,
    at: OffsetDateTime,
    key: &str,
) -> Result<bool, SendError> {
    let row: Option<(Option<String>, bool, Option<String>)> = db
        .with_account(user, move |c| {
            Box::pin(async move {
                sql::query_as("SELECT email, email_verified, time_zone FROM users WHERE id = $1")
                    .bind(user)
                    .fetch_optional(c)
                    .await
            })
        })
        .await
        .map_err(|_: sql::Error| SendError::Database)?;
    let Some((Some(to), true, time_zone)) = row else {
        return Ok(false);
    };
    let payload = sign_in_alert(&to, count, at);
    let mail = email::render_account(&payload, time_zone.as_deref(), console_url);
    mailer
        .send(&OutboundMail {
            to,
            subject: mail.subject,
            html: mail.html,
            text: mail.text,
            idempotency_key: key.to_owned(),
            inline: mail.inline,
        })
        .await
        .map_err(|_| SendError::Mail)?;
    Ok(true)
}

/// The alert's payload, about the user by email.
pub fn sign_in_alert(email: &str, count: u64, at: OffsetDateTime) -> Payload {
    Payload {
        kind: Kind::SecurityAlert,
        actor: None,
        object_name: Some(email.to_owned()),
        count: Some(count),
        secret_name: None,
        host: None,
        reason: Some("sign_in_failures".into()),
        hold: None,
        stops: None,
        occurred_at: iso_millis(at),
        link: ACCOUNT_LINK.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alert_email_names_the_account_not_a_workspace_and_links_to_sign_in_activity() {
        let at = OffsetDateTime::from_unix_timestamp(1_797_000_000).unwrap();
        let p = sign_in_alert("ada@acme.test", 2, at);
        let mail = email::render_account(&p, None, Some("https://console.example.test"));
        assert!(
            mail.subject
                .contains("Repeated failed sign-ins for ada@acme.test"),
            "{}",
            mail.subject
        );
        assert!(
            mail.text.starts_with("Your account · Security"),
            "{}",
            mail.text
        );
        assert!(!mail.html.contains(">Workspace<"), "no Workspace row");
        assert!(
            mail.text.contains("https://console.example.test/#/account"),
            "{}",
            mail.text
        );
        assert!(mail.text.contains("about your own Locksmith account"));
        // The account is in no workspace: the email sends the user to their own Sign-in activity, not to an owner.
        assert!(
            !mail.text.to_lowercase().contains("workspace"),
            "{}",
            mail.text
        );
        assert!(mail.text.contains("Sign-in activity"), "{}", mail.text);
    }
}
