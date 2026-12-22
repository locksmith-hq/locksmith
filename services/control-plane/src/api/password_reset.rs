//! Password reset on a self-hosted install with the bundled sign-in (self-host trial 2, finding 4; migration 0063).
//!
//! A reset link (`<console>/#/reset/<token>`) is a one-time bearer token; only its SHA-256 is stored, as for invites.
//! It comes one of two ways:
//! * `POST /v1/orgs/current/members/{user_id}/password-reset-link`: an owner or admin makes one for another member
//!   and passes it on themselves (no email needed). Admins cannot make one for an owner. Lives 24 hours.
//! * `POST /v1/password-reset/request`: "Forgot your password?" on the sign-in page. When the server sends email and
//!   the address belongs to a member, the link is emailed to that address. The answer is the same `202` either way, so
//!   it never tells whether an address has an account. Lives 1 hour.
//!
//! `POST /v1/password-reset` spends the link: the API sets the new password at the sign-in service through its admin
//! API ([`crate::issuer_admin`]) and ends the person's sessions there. A newer link for the same user ends the older
//! ones. All three need a single-workspace install with the issuer's admin client configured: elsewhere the first is
//! a `409` and the other two do not exist (`404`).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::{ApiJson, ApiPath};
use super::responses::WriteErrors;
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row as _};
use crate::invite_token::{InviteToken, PresentedInvite, TokenHash};
use crate::issuer_admin::IssuerAdminError;
use crate::notify::email::{self, Content, Tone};
use crate::notify::mailer::OutboundMail;
use crate::problem::{ApiError, Kind};

/// How long a link an owner or admin made works.
pub const MADE_LINK_LIFE: Duration = Duration::hours(24);
/// How long an emailed link works.
pub const EMAILED_LINK_LIFE: Duration = Duration::hours(1);
/// The shortest wait between two emailed links for one user.
const EMAIL_AGAIN_AFTER: Duration = Duration::minutes(2);
/// The most emailed links one user gets in an hour.
const EMAILS_PER_HOUR: i64 = 5;
/// The shortest password accepted here; the sign-in service's own policy applies on top.
pub const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_CHARS: usize = 256;

const NOT_AVAILABLE: &str =
    "Password reset links are for a self-hosted install that uses its bundled sign-in.";

/// A reset link just made: the token is shown once.
#[derive(Serialize, ToSchema)]
pub struct PasswordResetLink {
    /// The link's token: the console opens it as `#/reset/<token>`. Shown once.
    #[schema(value_type = String)]
    pub token: InviteToken,
    /// Until when the link works (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

/// "Forgot your password?": the address to send a link to.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetRequest {
    #[schema(format = Email)]
    pub email: String,
}

/// A new password for the link's user. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetDone {
    #[schema(value_type = String, format = Password, write_only)]
    pub token: PresentedInvite,
    #[schema(value_type = String, format = Password, write_only)]
    #[serde(deserialize_with = "secret")]
    pub password: SecretString,
}

/// A request field read into a `SecretString`; the text it passes through is wiped.
fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
    let text = zeroize::Zeroizing::new(String::deserialize(d)?);
    Ok(SecretString::from(text.as_str()))
}

/// The issuer and user id of a user, as the sign-in service knows them.
fn principal(issuer: &str, subject: &str) -> String {
    format!("{issuer}|{subject}")
}

/// The install's workspace, or `404` when this is not a single-workspace install with the admin client.
async fn workspace(state: &AppState) -> Result<Uuid, ApiError> {
    if state.single_workspace().is_none() || state.issuer_admin().is_none() {
        return Err(ApiError::not_found());
    }
    crate::install::workspace(state.db())
        .await?
        .ok_or_else(ApiError::not_found)
}

/// Store a new link for `user`, ending their older ones.
async fn store(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
    made_by: Option<Uuid>,
    hash: &TokenHash,
    life: Duration,
) -> sql::Result<OffsetDateTime> {
    sql::query(
        "UPDATE password_resets SET expires_at = now() \
         WHERE org_id = $1 AND user_id = $2 AND used_at IS NULL AND expires_at > now()",
    )
    .bind(org_id)
    .bind(user)
    .execute(&mut *c)
    .await?;
    sql::query_scalar(
        "INSERT INTO password_resets (org_id, user_id, made_by, token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5)) RETURNING expires_at",
    )
    .bind(org_id)
    .bind(user)
    .bind(made_by)
    .bind(hash.as_slice())
    .bind(life.as_seconds_f64())
    .fetch_one(c)
    .await
}

/// `POST /v1/orgs/current/members/{user_id}/password-reset-link`: a link for a member who forgot their password.
#[utoipa::path(
    post,
    path = "/v1/orgs/current/members/{user_id}/password-reset-link",
    operation_id = "make_password_reset_link",
    tag = "members",
    summary = "Make a password reset link for a member",
    description = "Self-hosted installs with the bundled sign-in only (`409` elsewhere). Owners and admins, for another member (`409` for yourself: use Forgot your password, or ask another owner or admin); admins cannot make one for an owner, and nobody makes one for a member they gave a sign-in pass in the last 24 hours (`409`). The link works once, for 24 hours, and ends older links for the same member. Audited.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses((status = 201, description = "Made", body = PasswordResetLink), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn make_link(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(target): ApiPath<String>,
) -> Result<(StatusCode, Json<PasswordResetLink>), ApiError> {
    let me = org.require_user(Permission::SignInRecover)?;
    let Some(admin) = state.issuer_admin() else {
        return Err(ApiError::conflict(NOT_AVAILABLE));
    };
    if state.single_workspace().is_none() || org.member.is_none() {
        return Err(ApiError::conflict(NOT_AVAILABLE));
    }
    let member = super::resolve(&state, org, crate::public_id::Kind::User, &target).await?;
    if member == me {
        return Err(ApiError::conflict(
            "You cannot make a reset link for yourself. Use Forgot your password on the sign-in page, or ask another \
             owner or admin.",
        ));
    }
    let (token, hash) = InviteToken::mint().ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
    let org_id = org.org_id;
    let principal_prefix_ok = |issuer: &str, subject: &str| admin.owns(&principal(issuer, subject));
    let row = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT m.role, p.issuer, p.subject FROM memberships m JOIN users u ON u.id = m.user_id \
                     JOIN LATERAL (SELECT i.issuer, i.subject FROM user_identities i WHERE i.user_id = u.id \
                     ORDER BY (i.provider = 'password') IS TRUE DESC, (i.issuer = u.issuer AND i.subject = u.subject) DESC, \
                     i.created_at LIMIT 1) p ON true \
                     WHERE m.org_id = $1 AND m.user_id = $2",
                )
                .bind(org_id)
                .bind(member)
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                Ok::<_, ApiError>((
                    row.try_get::<String, _>("role")?,
                    row.try_get::<String, _>("issuer")?,
                    row.try_get::<String, _>("subject")?,
                ))
            })
        })
        .await?;
    let (role, issuer, subject) = row;
    if role == "owner" && !org.has(Permission::OwnersManage) {
        return Err(org.refused(Permission::OwnersManage, ApiError::forbidden()));
    }
    if !principal_prefix_ok(&issuer, &subject) {
        return Err(ApiError::conflict(
            "This member signs in with another service: their password is not kept here.",
        ));
    }
    let expires_at = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // One person must not both choose a member's password and let them skip their code.
                crate::second_step::lock_member(c, org_id, member).await?;
                if crate::second_step::gave_pass_recently(c, org_id, me, member).await? {
                    return Err(ApiError::conflict(
                        "You gave this member a sign-in pass in the last 30 days. Ask another owner or admin to \
                         make the reset link.",
                    ));
                }
                let expires_at = store(c, org_id, member, Some(me), &hash, MADE_LINK_LIFE).await?;
                audit::append(
                    c,
                    org_id,
                    &audit::password_reset_link_made(me, org_id, member),
                )
                .await?;
                Ok::<_, ApiError>(expires_at)
            })
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(PasswordResetLink { token, expires_at }),
    ))
}

/// `POST /v1/password-reset/request`: email a reset link to a member who forgot their password.
#[utoipa::path(
    post,
    path = "/v1/password-reset/request",
    operation_id = "request_password_reset",
    tag = "members",
    summary = "Email a password reset link",
    description = "No sign-in needed. On a self-hosted install that sends email, a member's address gets a link that works once, for an hour. The answer is the same `202` whether or not the address has an account. `409` when the server sends no email: an owner or admin makes the link instead.",
    request_body = PasswordResetRequest,
    responses((status = 202, description = "Sent, if the address has an account"), WriteErrors),
)]
pub async fn request(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<PasswordResetRequest>,
) -> Result<StatusCode, ApiError> {
    let org_id = workspace(&state).await?;
    let Some(mailer) = state.mailer().cloned() else {
        return Err(ApiError::conflict(
            "This install sends no email. Ask a workspace owner or admin for a password reset link.",
        ));
    };
    let email = input.email.trim().to_lowercase();
    if email.is_empty() || email.len() > 320 || !email.contains('@') {
        return Err(ApiError::new(Kind::Validation, "Enter your email address."));
    }
    let Some(console) = state.console_url().map(str::to_owned) else {
        return Err(ApiError::conflict(NOT_AVAILABLE));
    };
    // An install still on its localhost default would mail a link that opens nothing.
    if crate::app::is_loopback_url(&console) {
        return Err(ApiError::conflict(
            "This install's address is not set, so it emails no links. Ask a workspace owner or admin for a password \
             reset link.",
        ));
    }
    if state.issuer_admin().is_none() {
        return Err(ApiError::not_found());
    }
    let state = state.clone();
    // Everything that depends on the address happens after the answer, so neither the answer nor the time it takes
    // says whether the address has an account.
    tokio::spawn(async move {
        if let Err(e) = email_link(&state, &*mailer, org_id, email, &console).await {
            tracing::warn!(
                org_id = %org_id,
                error.type = e.error_type(),
                error.source = e.source_line(),
                "could not email a password reset link"
            );
        }
    });
    Ok(StatusCode::ACCEPTED)
}

/// Email a reset link to the member with the verified address `email`, unless one went out too recently.
async fn email_link(
    state: &AppState,
    mailer: &dyn crate::notify::mailer::Mailer,
    org_id: Uuid,
    email: String,
    console: &str,
) -> Result<(), ApiError> {
    let (token, hash) = InviteToken::mint().ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
    let admin = state.issuer_admin().ok_or_else(ApiError::not_found)?;
    let found = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // Only a proven address gets a link that can change the account's password.
                let Some(user) = sql::query(
                    "SELECT u.id, p.issuer, p.subject, u.email FROM memberships m JOIN users u ON u.id = m.user_id \
                     JOIN LATERAL (SELECT i.issuer, i.subject FROM user_identities i WHERE i.user_id = u.id \
                     ORDER BY (i.provider = 'password') IS TRUE DESC, (i.issuer = u.issuer AND i.subject = u.subject) DESC, \
                     i.created_at LIMIT 1) p ON true \
                     WHERE m.org_id = $1 AND u.email_verified AND lower(u.email) = $2 ORDER BY u.id LIMIT 1",
                )
                .bind(org_id)
                .bind(email)
                .fetch_optional(&mut *c)
                .await?
                else {
                    return Ok::<_, ApiError>(None);
                };
                Ok(Some((
                    user.try_get::<Uuid, _>("id")?,
                    user.try_get::<String, _>("issuer")?,
                    user.try_get::<String, _>("subject")?,
                    user.try_get::<String, _>("email")?,
                )))
            })
        })
        .await?;
    let Some((user_id, issuer, subject, to)) = found else {
        return Ok(());
    };
    if !admin.owns(&principal(&issuer, &subject)) {
        return Ok(());
    }
    let stored = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                // One request per user at a time, so concurrent requests cannot get past the limits.
                sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind(format!("password_reset:{user_id}"))
                    .execute(&mut *c)
                    .await?;
                let recent = sql::query(
                    "SELECT count(*) AS n, COALESCE(max(created_at) > now() - make_interval(secs => $3), false) AS soon \
                     FROM password_resets WHERE org_id = $1 AND user_id = $2 AND made_by IS NULL \
                     AND created_at > now() - interval '1 hour'",
                )
                .bind(org_id)
                .bind(user_id)
                .bind(EMAIL_AGAIN_AFTER.as_seconds_f64())
                .fetch_one(&mut *c)
                .await?;
                let (n, soon): (i64, bool) = (recent.try_get("n")?, recent.try_get("soon")?);
                if soon || n >= EMAILS_PER_HOUR {
                    return Ok::<_, ApiError>(false);
                }
                store(c, org_id, user_id, None, &hash, EMAILED_LINK_LIFE).await?;
                audit::append(c, org_id, &audit::password_reset_emailed(user_id, org_id)).await?;
                Ok(true)
            })
        })
        .await?;
    if !stored {
        return Ok(());
    }
    let mail = reset_mail(&to, console, token.link_text());
    mailer
        .send(&mail)
        .await
        .map_err(|_| ApiError::bare(Kind::Unavailable))
}

/// `POST /v1/password-reset`: choose a new password with a reset link.
#[utoipa::path(
    post,
    path = "/v1/password-reset",
    operation_id = "reset_password",
    tag = "members",
    summary = "Choose a new password with a reset link",
    description = "No sign-in needed: the link's token is the proof. The password must have at least 12 characters, and the sign-in service's own rules apply too (`422`). Spends the link, signs the person out everywhere, emails them that it changed (when the server sends email), and is audited. `404` for a link that is wrong, used or expired.",
    request_body = PasswordResetDone,
    responses((status = 204, description = "The password is changed"), WriteErrors),
)]
pub async fn reset(
    State(state): State<AppState>,
    ApiJson(input): ApiJson<PasswordResetDone>,
) -> Result<StatusCode, ApiError> {
    let org_id = workspace(&state).await?;
    let hash = input.token.hash().ok_or_else(ApiError::not_found)?;
    let chars = input.password.expose_secret().chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(ApiError::new(
            Kind::Unprocessable,
            format!("Use at least {MIN_PASSWORD_CHARS} characters."),
        ));
    }
    if chars > MAX_PASSWORD_CHARS {
        return Err(ApiError::new(
            Kind::Unprocessable,
            format!("Use at most {MAX_PASSWORD_CHARS} characters."),
        ));
    }
    let admin = state.issuer_admin().ok_or_else(ApiError::not_found)?;
    // The link is claimed first, in its own transaction, so two tries with one link cannot both set a password.
    let claimed = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    // Only for someone still in the workspace: removing a member ends their links. A link an owner
                    // or admin made works only while its maker could still make it: an admin removed or demoted
                    // since, or a member made an owner since (only owners make an owner's link), ends it.
                    "UPDATE password_resets r SET used_at = now() FROM users u, memberships m \
                     WHERE r.org_id = $1 AND r.token_hash = $2 AND r.used_at IS NULL AND r.expires_at > now() \
                     AND u.id = r.user_id AND m.org_id = r.org_id AND m.user_id = r.user_id \
                     AND (r.made_by IS NULL OR EXISTS (SELECT 1 FROM memberships k \
                       WHERE k.org_id = r.org_id AND k.user_id = r.made_by \
                       AND (k.role = 'owner' OR (k.role = 'admin' AND m.role <> 'owner')))) \
                     RETURNING r.id, r.user_id, u.email",
                )
                .bind(org_id)
                .bind(hash.as_slice())
                .fetch_optional(&mut *c)
                .await?
                .ok_or_else(ApiError::not_found)?;
                let user_id = row.try_get::<Uuid, _>("user_id")?;
                let (issuer, subject): (String, String) = sql::query_as(PASSWORD_IDENTITY)
                    .bind(user_id)
                    .fetch_one(&mut *c)
                    .await?;
                Ok::<_, ApiError>((
                    row.try_get::<Uuid, _>("id")?,
                    user_id,
                    issuer,
                    subject,
                    row.try_get::<Option<String>, _>("email")?,
                ))
            })
        })
        .await?;
    let (reset_id, user_id, issuer, subject, email) = claimed;
    match admin
        .set_password(&principal(&issuer, &subject), &input.password)
        .await
    {
        Ok(()) => {}
        Err(e) => {
            // Nothing changed at the sign-in service: give the link back so the person can try again.
            let _ = state
                .db()
                .with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query("UPDATE password_resets SET used_at = NULL WHERE id = $1")
                            .bind(reset_id)
                            .execute(c)
                            .await
                    })
                })
                .await;
            tracing::warn!(reason = e.reason(), "password reset not done");
            return Err(match e {
                IssuerAdminError::PasswordRefused => ApiError::new(
                    Kind::Unprocessable,
                    "The sign-in service refused this password: it is too short or too common. Try a longer one that is not a common password.",
                ),
                IssuerAdminError::ForeignPrincipal => ApiError::not_found(),
                _ => ApiError::new(
                    Kind::Unavailable,
                    "The sign-in service did not answer. Try again in a minute: the link still works.",
                ),
            });
        }
    }
    state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                audit::append(c, org_id, &audit::password_reset_done(user_id, org_id)).await
            })
        })
        .await?;
    // Tell the user, so a password changed through a link someone else made does not go unnoticed.
    if let (Some(mailer), Some(to)) = (state.mailer().cloned(), email)
        && let Err(e) = mailer.send(&changed_mail(&to, user_id)).await
    {
        tracing::warn!(user_id = %user_id, error.type = e.code.as_str(), "password changed email not sent");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The identity of user `$1` whose password the sign-in service keeps: the one that last signed in with a password,
/// else the user's first one (a user may also sign in with Google or GitHub, as other identities).
const PASSWORD_IDENTITY: &str = "SELECT i.issuer, i.subject FROM user_identities i JOIN users u ON u.id = i.user_id \
                                 WHERE i.user_id = $1 \
                                 ORDER BY (i.provider = 'password') IS TRUE DESC, \
                                          (i.issuer = u.issuer AND i.subject = u.subject) DESC, i.created_at LIMIT 1";

const FOOTER: &str = "Locksmith sent this because someone asked to reset the password of this account. If it was \
                      not you, ignore this email: your password stays as it is.";

/// The email with the reset link, in the branded template.
fn reset_mail(to: &str, console: &str, token: &str) -> OutboundMail {
    let link = format!("{}/#/reset/{token}", console.trim_end_matches('/'));
    let minutes = EMAILED_LINK_LIFE.whole_minutes();
    let title = "Reset your Locksmith password".to_owned();
    let body =
        format!("Open this link to choose a new password. It works once, for {minutes} minutes.");
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product: "Password reset".to_owned(),
        icon: None,
        tone: Tone::Brand,
        title: title.clone(),
        body: body.clone(),
        rows: Vec::new(),
        href: Some(link.clone()),
        footer: FOOTER.to_owned(),
    });
    let text =
        format!("Locksmith · Password reset\n\n{title}\n\n{body}\n\n{link}\n\n--\n{FOOTER}\n");
    OutboundMail {
        to: to.to_owned(),
        subject: title,
        html,
        text,
        idempotency_key: format!("password-reset-{}", Uuid::now_v7()),
        inline: email::inline_images(),
    }
}

const CHANGED_FOOTER: &str = "Locksmith sent this because the password of this account was changed with a reset link. \
                              If it was not you, ask your workspace owner to make you a new reset link at once.";

/// The email that tells a member their password was changed.
fn changed_mail(to: &str, user: Uuid) -> OutboundMail {
    let title = "Your Locksmith password was changed".to_owned();
    let body = "The password of your Locksmith account was just changed with a reset link, and you were signed out \
                everywhere."
        .to_owned();
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product: "Password changed".to_owned(),
        icon: None,
        tone: Tone::Brand,
        title: title.clone(),
        body: body.clone(),
        rows: Vec::new(),
        href: None,
        footer: CHANGED_FOOTER.to_owned(),
    });
    let text =
        format!("Locksmith · Password changed\n\n{title}\n\n{body}\n\n--\n{CHANGED_FOOTER}\n");
    OutboundMail {
        to: to.to_owned(),
        subject: title,
        html,
        text,
        idempotency_key: format!("password-changed-{user}-{}", Uuid::now_v7()),
        inline: email::inline_images(),
    }
}
