//! Email sign-in codes and workspace sign-in rules (locksmith-roadmap
//! `docs/design/email-codes-and-sign-in-rules.md`).
//!
//! * `GET /v1/me/sign-in-code`: where this sign-in stands.
//! * `POST /v1/me/sign-in-code`: email a code for this sign-in.
//! * `POST /v1/me/sign-in-code/step-up`: email a code even when this sign-in is proven, for a change that asks for
//!   a recent one (`403` step-up-required); entering it with `verify` proves the sign-in anew.
//! * `POST /v1/me/sign-in-code/verify`: enter it.
//! * `PUT /v1/me/sign-in-code/setting`: ask for a code at every sign-in, or stop asking.
//! * `GET` and `PUT /v1/orgs/current/sign-in-rules`: the methods a workspace accepts and whether
//!   it requires a code. Everyone in it reads them; owners and admins change them.
//! * `POST /v1/orgs/current/members/{user_id}/sign-in-pass`: an owner or admin lets a member who cannot reach their
//!   email into the workspace without a code for 24 hours (MF-7).
//!
//! A user with an authenticator app enters its code (or a recovery code) with the same `verify`, and none is sent by
//! email ([`crate::authenticator`]; [`super::authenticator`] sets it up).
//!
//! The code routes need a verified human bearer token and no workspace, so a user whose workspace
//! refuses every request until the code is entered can still get one. The code is never in a
//! response, a log or the ledger.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::account_append;
use super::extract::{ApiJson, ApiPath};
use super::responses::{ReadErrors, WriteErrors};
use crate::app::AppState;
use crate::audit;
use crate::auth::{HumanSession, OrgBinding, SignInMethod};
use crate::authenticator;
use crate::authz::Permission;
use crate::problem::{ApiError, Kind};
use crate::second_step::{self, Checked, CodeState, Sent};
use crate::users::SignInRules;

/// Where this sign-in stands.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInCode {
    /// This sign-in entered a right code.
    pub proven: bool,
    /// The user asks for a code at every sign-in, in every workspace.
    pub ask_every_sign_in: bool,
    /// Where the code goes, partly hidden (`t•••@example.com`). Null when the issuer gave no email.
    pub email_hint: Option<String>,
    /// This Locksmith can send email. Without it no code can be sent.
    pub can_send: bool,
    /// When the code sent last stops working, while it still can be entered.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub code_expires_at: Option<OffsetDateTime>,
    /// When another code can be sent. Null: now.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub send_after: Option<OffsetDateTime>,
    /// The code comes from the user's authenticator app (or is one of their recovery codes): none is sent by email.
    pub authenticator: bool,
    /// The user can set up an authenticator app here.
    pub can_add_authenticator: bool,
    /// How many recovery codes still work. Null without an authenticator app.
    pub recovery_codes_left: Option<usize>,
}

pub(super) async fn view(
    state: &AppState,
    s: &HumanSession,
    code: CodeState,
    ask: bool,
) -> Result<SignInCode, ApiError> {
    let app = authenticator::status(state, s.user_id).await?;
    Ok(SignInCode {
        proven: code.proven,
        ask_every_sign_in: ask,
        email_hint: s.email.as_deref().map(second_step::email_hint),
        can_send: state.mailer().is_some(),
        code_expires_at: code.code_expires_at,
        send_after: code.send_after,
        authenticator: app.is_some(),
        can_add_authenticator: app.is_none() && state.agent_signer().is_some(),
        recovery_codes_left: app.map(|a| a.recovery_codes_left),
    })
}

/// `GET /v1/me/sign-in-code`: whether this sign-in entered a code, and when one can be sent.
#[utoipa::path(
    get,
    path = "/v1/me/sign-in-code",
    operation_id = "get_sign_in_code",
    tag = "me",
    summary = "Get where this sign-in's email code stands",
    responses((status = 200, description = "OK", body = SignInCode), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<Json<SignInCode>, ApiError> {
    let code = second_step::state(state.db(), state.code_store(), s.user_id, s.sign_in).await?;
    Ok(Json(view(&state, &s, code, s.email_code_on).await?))
}

/// `POST /v1/me/sign-in-code`: email a 6-digit code for this sign-in, valid for 10 minutes.
#[utoipa::path(
    post,
    path = "/v1/me/sign-in-code",
    operation_id = "send_sign_in_code",
    tag = "me",
    summary = "Email a code to finish signing in",
    description = "Sends a new code unless this sign-in is proven already. A new code makes the one before it stop working. One code every 30 seconds per sign-in and 5 an hour per user at most (`429`); `409` when the codes come from an authenticator app; `503` when this Locksmith cannot send email.",
    responses(
        (status = 200, description = "Sent, or the sign-in is proven already", body = SignInCode),
        (status = 429, description = "Too soon after the last code", body = crate::problem::Problem),
        WriteErrors,
    ),
    security(("bearer" = [])),
)]
pub async fn send(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<Json<SignInCode>, ApiError> {
    send_code(&state, &s, false).await
}

/// `POST /v1/me/sign-in-code/step-up`: email a code for a change that asks for a recent one.
#[utoipa::path(
    post,
    path = "/v1/me/sign-in-code/step-up",
    operation_id = "send_step_up_code",
    tag = "me",
    summary = "Email a code to confirm a sensitive change",
    description = "Like `POST /v1/me/sign-in-code`, but sends a code even when this sign-in is proven: a change that answers `403` step-up-required (restoring a project to an earlier moment, say) wants a code entered in the last 10 minutes. Enter it with `POST /v1/me/sign-in-code/verify`, then try the change again. `proven` in the answer is false until then. The same limits apply (`429`, `503`), and `409` when the codes come from an authenticator app: enter its code instead.",
    responses(
        (status = 200, description = "Sent", body = SignInCode),
        (status = 429, description = "Too soon after the last code", body = crate::problem::Problem),
        WriteErrors,
    ),
    security(("bearer" = [])),
)]
pub async fn step_up(
    State(state): State<AppState>,
    s: HumanSession,
) -> Result<Json<SignInCode>, ApiError> {
    let mut sent = send_code(&state, &s, true).await?;
    sent.0.proven = false;
    Ok(sent)
}

async fn send_code(
    state: &AppState,
    s: &HumanSession,
    again: bool,
) -> Result<Json<SignInCode>, ApiError> {
    if authenticator::is_on(state, s.user_id).await? {
        return Err(ApiError::conflict(
            "Your codes come from your authenticator app, so none is sent by email. Enter the code it shows.",
        ));
    }
    let mailer = state.mailer().cloned().ok_or_else(|| {
        ApiError::new(
            Kind::Unavailable,
            "This Locksmith cannot send email, so it cannot send a sign-in code. Ask its admin to set up email.",
        )
    })?;
    let to = s.email.clone().ok_or_else(|| {
        ApiError::unprocessable("Your account has no email address to send a code to.")
    })?;
    match second_step::issue(
        state.db(),
        state.code_store(),
        s.user_id,
        to,
        s.sign_in,
        again,
    )
    .await?
    {
        Sent::Proven(code) => Ok(Json(view(state, s, code, s.email_code_on).await?)),
        Sent::TooSoon(code) => {
            let wait = code
                .send_after
                .map(|t| (t - OffsetDateTime::now_utc()).whole_seconds().max(1))
                .unwrap_or(1);
            Err(ApiError::new(
                Kind::TooManyRequests,
                format!("Wait {wait} seconds before asking for another code."),
            ))
        }
        Sent::Mail(mail, code) => {
            if let Err(e) = mailer.send(&mail).await {
                tracing::warn!(error.type = e.code.as_str(), "sign-in code email not sent");
                return Err(ApiError::new(
                    Kind::Unavailable,
                    "The code could not be sent. Try again in a minute.",
                ));
            }
            let event =
                audit::auth_email_code(ls_audit::kind::AUTH_EMAIL_CODE_SENT, s.user_id, &s.issuer);
            account_append(state, s.user_id, event).await?;
            Ok(Json(view(state, s, code, s.email_code_on).await?))
        }
    }
}

/// The code a user typed. No `Debug`: it is a credential while it is live.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EnteredCode {
    /// The 6 digits from the email or the authenticator app, or a recovery code. Spaces and dashes are ignored.
    #[schema(example = "042917")]
    pub code: String,
}

/// `POST /v1/me/sign-in-code/verify`: enter the code. Right: this sign-in is proven.
#[utoipa::path(
    post,
    path = "/v1/me/sign-in-code/verify",
    operation_id = "verify_sign_in_code",
    tag = "me",
    summary = "Enter the code",
    description = "`400` for a wrong code, with the tries left; after 5 wrong tries, or once it expires, the code stops working and a new one must be sent. With an authenticator app the code is the app's, or a recovery code, which works once; 5 wrong tries stop every try for 15 minutes (`429`).",
    request_body = EnteredCode,
    responses((status = 200, description = "Proven", body = SignInCode), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn verify(
    State(state): State<AppState>,
    s: HumanSession,
    ApiJson(body): ApiJson<EnteredCode>,
) -> Result<Json<SignInCode>, ApiError> {
    if let Some(checked) = authenticator::check(&state, s.user_id, s.sign_in, &body.code).await? {
        drop(body);
        return super::authenticator::entered(&state, &s, checked).await;
    }
    let Some(code) = second_step::normalise(&body.code) else {
        return Err(ApiError::validation("Enter the 6 digits from the email."));
    };
    drop(body);
    match second_step::check(state.db(), state.code_store(), s.user_id, s.sign_in, code).await? {
        Checked::Proven => {
            let event = audit::auth_email_code(
                ls_audit::kind::AUTH_EMAIL_CODE_PASSED,
                s.user_id,
                &s.issuer,
            );
            account_append(&state, s.user_id, event).await?;
            let code =
                second_step::state(state.db(), state.code_store(), s.user_id, s.sign_in).await?;
            Ok(Json(view(&state, &s, code, s.email_code_on).await?))
        }
        Checked::Wrong { tries_left } => Err(ApiError::validation(format!(
            "That code is not right. {tries_left} {} left.",
            if tries_left == 1 { "try" } else { "tries" }
        ))),
        Checked::UsedUp => {
            let event = audit::auth_email_code(
                ls_audit::kind::AUTH_EMAIL_CODE_FAILED,
                s.user_id,
                &s.issuer,
            );
            account_append(&state, s.user_id, event).await?;
            Err(ApiError::validation(
                "That code is not right, and it no longer works. Send a new one.",
            ))
        }
        Checked::NoLiveCode => Err(ApiError::validation(
            "This code no longer works. Send a new one.",
        )),
    }
}

/// Ask for a code at every sign-in, or stop asking.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AskEverySignIn {
    pub ask_every_sign_in: bool,
}

/// `PUT /v1/me/sign-in-code/setting`: ask for a code at every sign-in, in every workspace.
#[utoipa::path(
    put,
    path = "/v1/me/sign-in-code/setting",
    operation_id = "set_sign_in_code_setting",
    tag = "me",
    summary = "Ask for an email code at every sign-in",
    description = "Turning it on or off needs this sign-in to have entered a code first (`403` second-step-required), so a stolen password alone cannot turn it off, and a user cannot turn it on with an address that gets no mail.",
    request_body = AskEverySignIn,
    responses((status = 200, description = "Saved", body = SignInCode), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn set(
    State(state): State<AppState>,
    s: HumanSession,
    ApiJson(body): ApiJson<AskEverySignIn>,
) -> Result<Json<SignInCode>, ApiError> {
    let code = second_step::state(state.db(), state.code_store(), s.user_id, s.sign_in).await?;
    if !code.proven {
        return Err(ApiError::second_step_required());
    }
    let on = body.ask_every_sign_in;
    // A sign-in can be proven by an authenticator app that was removed since.
    let by_email = state.mailer().is_some() && s.email.is_some();
    if on && !by_email && !authenticator::is_on(&state, s.user_id).await? {
        return Err(ApiError::conflict(
            "This Locksmith cannot email you a code. Add an authenticator app first.",
        ));
    }
    if on != s.email_code_on {
        crate::users::set_email_code_on(state.db(), &s, on).await?;
        let event = audit::auth_email_code_switched(s.user_id, on);
        account_append(&state, s.user_id, event).await?;
    }
    Ok(Json(view(&state, &s, code, on).await?))
}

/// How people sign in to a workspace.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignInRulesBody {
    /// Email and password at the sign-in service.
    pub allow_password: bool,
    pub allow_google: bool,
    pub allow_github: bool,
    /// Every request needs a sign-in that entered a code sent by email.
    pub require_email_code: bool,
}

/// A workspace's sign-in rules, with what this Locksmith can do.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInRulesView {
    #[serde(flatten)]
    pub rules: SignInRulesBody,
    /// This Locksmith can send email; without it a code cannot be required.
    pub can_send: bool,
}

impl From<SignInRules> for SignInRulesBody {
    fn from(r: SignInRules) -> Self {
        Self {
            allow_password: r.allow_password,
            allow_google: r.allow_google,
            allow_github: r.allow_github,
            require_email_code: r.require_email_code,
        }
    }
}

impl From<SignInRulesBody> for SignInRules {
    fn from(r: SignInRulesBody) -> Self {
        Self {
            allow_password: r.allow_password,
            allow_google: r.allow_google,
            allow_github: r.allow_github,
            require_email_code: r.require_email_code,
        }
    }
}

/// `GET /v1/orgs/current/sign-in-rules`: how people sign in to the bound workspace.
#[utoipa::path(
    get,
    path = "/v1/orgs/current/sign-in-rules",
    operation_id = "get_sign_in_rules",
    tag = "orgs",
    summary = "Get the workspace's sign-in rules",
    responses((status = 200, description = "OK", body = SignInRulesView), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get_rules(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<SignInRulesView>, ApiError> {
    let user = org.user.ok_or_else(ApiError::unauthenticated)?;
    let rules = crate::users::access_in(&state, user, org.org_id)
        .await?
        .rules;
    Ok(Json(SignInRulesView {
        rules: rules.into(),
        can_send: state.mailer().is_some(),
    }))
}

/// `PUT /v1/orgs/current/sign-in-rules`: change how people sign in to the bound workspace.
#[utoipa::path(
    put,
    path = "/v1/orgs/current/sign-in-rules",
    operation_id = "set_sign_in_rules",
    tag = "orgs",
    summary = "Change the workspace's sign-in rules",
    description = "Owners and admins tighten them; only owners turn the code off or let a method back in (`403`). At least one method stays on (`400`); the method the caller signed in with cannot be turned off (`409`), nor a code required while this Locksmith cannot send email (`409`). Requiring a code needs the caller's own sign-in to have entered one (`403` second-step-required).",
    request_body = SignInRulesBody,
    responses((status = 200, description = "Saved", body = SignInRulesView), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn set_rules(
    State(state): State<AppState>,
    org: OrgBinding,
    s: HumanSession,
    ApiJson(body): ApiJson<SignInRulesBody>,
) -> Result<Json<SignInRulesView>, ApiError> {
    let me = org.require_user(Permission::SignInRules)?;
    let rules: SignInRules = body.into();
    if !(rules.allow_password || rules.allow_google || rules.allow_github) {
        return Err(ApiError::validation(
            "Keep at least one sign-in method on, or nobody can sign in.",
        ));
    }
    let mine = SignInMethod::of(&s.login_provider);
    if !mine.allowed_by(&rules) {
        return Err(ApiError::conflict(
            "You signed in this way, so you cannot turn it off. Sign in another way first.",
        ));
    }
    let before = crate::users::access_in(&state, me, org.org_id).await?.rules;
    // Admins may tighten the rules; only an owner loosens them. Dropping the workspace's code, or letting a sign-in
    // method back in, lowers every member's second step, owners' included, and would let an admin take over a
    // member with a reset link alone (no second person giving a pass).
    let loosens = (before.require_email_code && !rules.require_email_code)
        || (rules.allow_password && !before.allow_password)
        || (rules.allow_google && !before.allow_google)
        || (rules.allow_github && !before.allow_github);
    if loosens && !org.has(Permission::SignInLoosen) {
        return Err(org.refused(
            Permission::SignInLoosen,
            ApiError::new(
                crate::problem::Kind::Forbidden,
                "Only a workspace owner turns off the sign-in code or lets a sign-in method back in.",
            ),
        ));
    }
    if rules.require_email_code && !before.require_email_code {
        if state.mailer().is_none() {
            return Err(ApiError::conflict(
                "This Locksmith cannot send email, so it cannot require a code. Set up email first.",
            ));
        }
        if !second_step::is_proven(state.db(), s.user_id, s.sign_in).await? {
            return Err(ApiError::second_step_required());
        }
    }
    if rules != before {
        let org_id = org.org_id;
        state
            .db()
            .with_org(org, move |c| {
                Box::pin(async move {
                    crate::db::sql::query(
                        "UPDATE orgs SET allow_password = $2, allow_google = $3, allow_github = $4, \
                         require_email_code = $5 WHERE id = $1",
                    )
                    .bind(org_id)
                    .bind(rules.allow_password)
                    .bind(rules.allow_google)
                    .bind(rules.allow_github)
                    .bind(rules.require_email_code)
                    .execute(&mut *c)
                    .await?;
                    audit::append(c, org_id, &audit::org_sign_in_rules_changed(me, org_id, &before, &rules))
                        .await?;
                    Ok::<_, ApiError>(())
                })
            })
            .await?;
    }
    Ok(Json(SignInRulesView {
        rules: rules.into(),
        can_send: state.mailer().is_some(),
    }))
}

/// A sign-in pass just given.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInPass {
    /// Until when the member gets into this workspace without a code (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
}

/// `POST /v1/orgs/current/members/{user_id}/sign-in-pass`: let a member in without a code for 24 hours.
#[utoipa::path(
    post,
    path = "/v1/orgs/current/members/{user_id}/sign-in-pass",
    operation_id = "give_sign_in_pass",
    tag = "members",
    summary = "Let a member sign in without a code for 24 hours",
    description = "For a member who cannot reach their email. Owners and admins, for another member (`409` for yourself: ask another owner or admin); only an owner gives one to an owner (`403`), and not the person who made the member a password reset link in the last 24 hours (`409`). The pass covers this workspace only, stands in only for a code the workspace requires (never for one the member asks for themselves), and ends after 24 hours; it is audited, the owners are notified and the member is emailed.",
    params(("user_id" = String, Path, description = "The member's user public id")),
    responses((status = 201, description = "Given", body = SignInPass), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn give_pass(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiPath(target): ApiPath<String>,
) -> Result<(StatusCode, Json<SignInPass>), ApiError> {
    let me = org.require_user(Permission::SignInRecover)?;
    let member = super::resolve(&state, org, crate::public_id::Kind::User, &target).await?;
    if member == me {
        return Err(ApiError::conflict(
            "You cannot give yourself a sign-in pass. Ask another owner or admin.",
        ));
    }
    let org_id = org.org_id;
    let caller_is_owner = org.has(Permission::OwnersManage);
    let (expires_at, email) = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let row: Option<(String, Option<String>)> = crate::db::sql::query_as(
                    "SELECT m.role, u.email FROM memberships m JOIN users u ON u.id = m.user_id \
                     WHERE m.org_id = $1 AND m.user_id = $2",
                )
                .bind(org_id)
                .bind(member)
                .fetch_optional(&mut *c)
                .await?;
                let Some((role, email)) = row else {
                    return Err(ApiError::not_found());
                };
                // Only an owner lets an owner in without a code: an admin must not lower an owner's second step.
                if role == "owner" && !caller_is_owner {
                    return Err(org.refused(Permission::OwnersManage, ApiError::forbidden()));
                }
                // One person must not both choose a member's password (a reset link they made) and skip their code.
                second_step::lock_member(c, org_id, member).await?;
                if second_step::made_reset_recently(c, org_id, me, member).await? {
                    return Err(ApiError::conflict(
                        "You made a password reset link for this member in the last 30 days. Ask another owner or \
                         admin to give the sign-in pass.",
                    ));
                }
                let expires_at = second_step::give_pass(c, org_id, me, member).await?;
                audit::append(c, org_id, &audit::sign_in_pass_given(me, org_id, member)).await?;
                Ok((expires_at, email))
            })
        })
        .await?;
    // The member hears of it too, so a pass they did not ask for does not go unnoticed.
    if let (Some(mailer), Some(to)) = (state.mailer().cloned(), email) {
        let mail = second_step::pass_mail().to(
            &to,
            format!("sign-in-pass-{member}-{}", uuid::Uuid::now_v7()),
        );
        if let Err(e) = mailer.send(&mail).await {
            tracing::warn!(error.type = e.code.as_str(), "sign-in pass email not sent");
        }
    }
    Ok((StatusCode::CREATED, Json(SignInPass { expires_at })))
}
