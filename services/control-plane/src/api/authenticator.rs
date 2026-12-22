//! The user's authenticator app ([`crate::authenticator`]).
//!
//! * `POST /v1/me/authenticator`: a new secret to add to an app.
//! * `POST /v1/me/authenticator/confirm`: turn it on with its first code; answers the recovery codes.
//! * `DELETE /v1/me/authenticator`: remove it, back to codes by email.
//!
//! Adding and removing one ask for a recent code (a step-up), and the user is emailed about both, so neither goes
//! unnoticed. The secret and the recovery codes are each in one response, never in a log or the ledger.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::account_append;
use super::extract::ApiJson;
use super::responses::WriteErrors;
use super::sign_in_code::{SignInCode, view};
use crate::app::AppState;
use crate::audit;
use crate::auth::HumanSession;
use crate::authenticator::{self, Checked};
use crate::notify::email::{self, Content, Tone};
use crate::notify::mailer::OutboundMail;
use crate::problem::{ApiError, Kind};
use crate::second_step;

/// A new authenticator, not on yet. No `Debug`: it holds the secret.
#[derive(Serialize, ToSchema)]
pub struct AuthenticatorSetup {
    /// The setup key to type into an app that cannot read the QR code (base32). Shown once.
    pub setup_key: String,
    /// What the QR code says (`otpauth://totp/...`). Shown once.
    pub otpauth_uri: String,
}

/// `POST /v1/me/authenticator`: make a secret to add to an authenticator app.
#[utoipa::path(
    post,
    path = "/v1/me/authenticator",
    operation_id = "start_my_authenticator",
    tag = "me",
    summary = "Start setting up an authenticator app",
    description = "Answers a new setup key, shown once. Nothing changes until `POST /v1/me/authenticator/confirm` gets the app's first code, within 30 minutes. Needs a code entered in the last 10 minutes (`403` step-up-required). `409` when one is set up already; `503` when this Locksmith has no agent signing key.",
    responses((status = 201, description = "Made", body = AuthenticatorSetup), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn start(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<(StatusCode, Json<AuthenticatorSetup>), ApiError> {
    second_step::require_step_up(&state, &s).await?;
    let account = s.email.as_deref().unwrap_or("account");
    let setup = authenticator::begin(&state, s.user_id, account).await?;
    Ok((
        StatusCode::CREATED,
        Json(AuthenticatorSetup {
            setup_key: setup.secret.to_string(),
            otpauth_uri: setup.uri.to_string(),
        }),
    ))
}

/// The app's first code. No `Debug`: it is a credential while it is live.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FirstCode {
    /// The 6 digits the app shows.
    #[schema(example = "042917")]
    pub code: String,
}

/// The recovery codes of an authenticator just turned on. No `Debug`.
#[derive(Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Each works once, in place of the app's code. Shown once.
    pub recovery_codes: Vec<String>,
}

/// `POST /v1/me/authenticator/confirm`: turn the authenticator on.
#[utoipa::path(
    post,
    path = "/v1/me/authenticator/confirm",
    operation_id = "confirm_my_authenticator",
    tag = "me",
    summary = "Turn on an authenticator app with its first code",
    description = "From then on codes come from the app, every sign-in asks for one, and none is sent by email. Answers 10 recovery codes, shown once; each works once when the app is not at hand. `400` for a wrong code; `409` when the setup is over 30 minutes old.",
    request_body = FirstCode,
    responses((status = 200, description = "On", body = RecoveryCodes), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn confirm(
    State(state): State<AppState>,
    s: HumanSession,
    ApiJson(body): ApiJson<FirstCode>,
) -> Result<Json<RecoveryCodes>, ApiError> {
    let codes = authenticator::confirm(&state, s.user_id, s.sign_in, &body.code).await?;
    drop(body);
    account_append(
        &state,
        s.user_id,
        audit::auth_authenticator(ls_audit::kind::AUTH_AUTHENTICATOR_ADDED, s.user_id),
    )
    .await?;
    if !s.email_code_on {
        crate::users::set_email_code_on(state.db(), &s, true).await?;
        account_append(
            &state,
            s.user_id,
            audit::auth_email_code_switched(s.user_id, true),
        )
        .await?;
    }
    tell(
        &state,
        &s,
        "Authenticator app added",
        "An authenticator app was added to your Locksmith account",
        "Signing in now asks for a code from that app, and codes are no longer sent by email.",
    )
    .await;
    Ok(Json(RecoveryCodes {
        recovery_codes: codes.iter().map(|c| c.to_string()).collect(),
    }))
}

/// `DELETE /v1/me/authenticator`: remove the authenticator app.
#[utoipa::path(
    delete,
    path = "/v1/me/authenticator",
    operation_id = "delete_my_authenticator",
    tag = "me",
    summary = "Remove the authenticator app",
    description = "Its codes and the recovery codes stop working, and codes come by email again. When this Locksmith cannot send email, asking for a code at every sign-in is turned off too. Needs a code entered in the last 10 minutes (`403` step-up-required). `404` when none is set up.",
    responses((status = 200, description = "Removed", body = SignInCode), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn remove(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<Json<SignInCode>, ApiError> {
    second_step::require_step_up(&state, &s).await?;
    if !authenticator::remove(&state, s.user_id).await? {
        return Err(ApiError::not_found());
    }
    account_append(
        &state,
        s.user_id,
        audit::auth_authenticator(ls_audit::kind::AUTH_AUTHENTICATOR_REMOVED, s.user_id),
    )
    .await?;
    // With no way left to get a code, asking for one would lock the user out.
    let mut ask = s.email_code_on;
    if ask && (state.mailer().is_none() || s.email.is_none()) {
        crate::users::set_email_code_on(state.db(), &s, false).await?;
        account_append(
            &state,
            s.user_id,
            audit::auth_email_code_switched(s.user_id, false),
        )
        .await?;
        ask = false;
    }
    tell(
        &state,
        &s,
        "Authenticator app removed",
        "The authenticator app was removed from your Locksmith account",
        "Its codes and your recovery codes no longer work.",
    )
    .await;
    let code = second_step::state(state.db(), state.code_store(), s.user_id, s.sign_in).await?;
    Ok(Json(view(&state, &s, code, ask).await?))
}

/// Answer an entered code of the authenticator, for `POST /v1/me/sign-in-code/verify`.
pub(super) async fn entered(
    state: &AppState,
    s: &HumanSession,
    checked: Checked,
) -> Result<Json<SignInCode>, ApiError> {
    use ls_audit::kind;
    let log = |k| account_append(state, s.user_id, audit::auth_authenticator(k, s.user_id));
    match checked {
        Checked::Proven => log(kind::AUTH_AUTHENTICATOR_PASSED).await?,
        Checked::Recovered { left } => {
            log(kind::AUTH_RECOVERY_CODE_USED).await?;
            let body = format!(
                "That code no longer works; you have {left} left. If you lost your phone, remove the authenticator \
                 app in your account settings and add it again.",
            );
            tell(
                state,
                s,
                "Recovery code used",
                "Someone signed in to your Locksmith account with a recovery code",
                &body,
            )
            .await;
        }
        Checked::Wrong { tries_left } => {
            return Err(ApiError::validation(format!(
                "That code is not right. {tries_left} {} left.",
                if tries_left == 1 { "try" } else { "tries" }
            )));
        }
        Checked::Used => {
            return Err(ApiError::validation(
                "That code was used already. Wait for the app to show the next one.",
            ));
        }
        Checked::LockedNow { until } => {
            log(kind::AUTH_AUTHENTICATOR_FAILED).await?;
            tell(
                state,
                s,
                "Wrong codes entered",
                "Someone entered 5 wrong codes for your Locksmith account",
                "They had already signed in with your sign-in service. If it was not you, change your password there now.",
            )
            .await;
            return Err(locked(until));
        }
        Checked::Locked { until } => return Err(locked(until)),
    }
    let code = second_step::state(state.db(), state.code_store(), s.user_id, s.sign_in).await?;
    Ok(Json(view(state, s, code, s.email_code_on).await?))
}

fn locked(until: OffsetDateTime) -> ApiError {
    let minutes = ((until - OffsetDateTime::now_utc()).whole_seconds().max(1) + 59) / 60;
    ApiError::new(
        Kind::TooManyRequests,
        format!(
            "Too many wrong codes. Try again in {minutes} {}.",
            if minutes == 1 { "minute" } else { "minutes" }
        ),
    )
}

const FOOTER: &str = "Locksmith sent this because the two-factor authentication (2FA) of your account changed or was \
                      used. If it was not you, change the password of your sign-in service and tell your workspace \
                      admin.";

/// Email the user what happened to their account. A mail that cannot be sent never undoes the change.
async fn tell(state: &AppState, s: &HumanSession, product: &str, title: &str, body: &str) {
    let (Some(mailer), Some(to)) = (state.mailer(), s.email.as_deref()) else {
        return;
    };
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product: product.to_owned(),
        icon: None,
        tone: Tone::Brand,
        title: title.to_owned(),
        body: body.to_owned(),
        rows: Vec::new(),
        href: None,
        footer: FOOTER.to_owned(),
    });
    let mail = OutboundMail {
        to: to.to_owned(),
        subject: title.to_owned(),
        html,
        text: format!("Locksmith · {product}\n\n{title}\n\n{body}\n\n--\n{FOOTER}\n"),
        idempotency_key: format!("authenticator-{}-{}", s.user_id, Uuid::now_v7()),
        inline: email::inline_images(),
    };
    if mailer.send(&mail).await.is_err() {
        tracing::warn!("authenticator email not sent");
    }
}
