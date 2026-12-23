//! The signed-in user's own profile: `GET` and `PATCH /v1/me`, `PUT` and `DELETE /v1/me/avatar`, and
//! `POST /v1/me/terms` to accept the terms of service ([`crate::terms`]).
//!
//! The profile belongs to the identity (one `users` row per issuer and subject), so it follows the
//! user into every workspace. Email is read-only: it is what the issuer says, refreshed at each
//! sign-in, and a `PATCH` that sends one is refused with `403`. The login provider is read from
//! the token of the request, not stored. Name and picture are how the user looks, not who may do
//! what, so, like a workspace's icon, they are not audit events.
//!
//! Every route needs a verified human bearer token; the dev org header names nobody.

use axum::Json;
use axum::extract::State;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use super::extract::ApiJson;
use super::responses::{ReadErrors, WriteErrors};
use super::utc;
use crate::app::AppState;
use crate::auth::HumanSession;
use crate::auth::human::LoginProvider;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind};

/// The longest display name, in characters (the column's check constraint).
pub const MAX_DISPLAY_NAME_CHARS: usize = 100;
/// The longest picture data URL: 64 KB of image, base64 (the column's check constraint).
pub const MAX_AVATAR_CHARS: usize = 90_000;

/// How the user signed in, for display.
#[derive(Debug, Serialize, ToSchema)]
pub struct LoginMethod {
    /// `password` for the issuer's own email and password; `google`, `github`, `apple`,
    /// `microsoft` or `facebook` for those providers; `sso` for any other provider the issuer
    /// brokers (a company's SAML or OIDC provider).
    pub kind: String,
    /// The provider's name as people know it: "Email and password", "Google", or the name the
    /// issuer gives a company's provider.
    pub name: String,
}

impl From<&LoginProvider> for LoginMethod {
    fn from(p: &LoginProvider) -> Self {
        let (kind, name) = match p {
            LoginProvider::Password => ("password", "Email and password".to_owned()),
            LoginProvider::Federated(raw) => match raw.to_ascii_lowercase().as_str() {
                "google" => ("google", "Google".to_owned()),
                "github" => ("github", "GitHub".to_owned()),
                "apple" | "signinwithapple" => ("apple", "Apple".to_owned()),
                "microsoft" | "azure" | "azuread" | "entra" => {
                    ("microsoft", "Microsoft".to_owned())
                }
                "facebook" => ("facebook", "Facebook".to_owned()),
                _ => ("sso", raw.clone()),
            },
        };
        Self {
            kind: kind.to_owned(),
            name,
        }
    }
}

/// One way the user can sign in: an identity of theirs at the issuer (`user_identities`).
#[derive(Debug, Serialize, ToSchema)]
pub struct SignInWay {
    /// How it signs in, as [`LoginMethod`] names it. `unknown` with the name "Sign-in service" until an identity
    /// that was there before this list existed signs in again.
    #[serde(flatten)]
    pub method: LoginMethod,
    /// The address its provider gave.
    #[schema(required = true)]
    pub email: Option<String>,
    /// It is the one this request's token comes from.
    pub current: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub added_at: OffsetDateTime,
}

/// The terms of service this install asks users to accept, and what the user accepted.
#[derive(Debug, Serialize, ToSchema)]
pub struct TermsState {
    /// The current version of the terms.
    pub version: String,
    /// Where they are published.
    pub url: String,
    /// The user has accepted the current version.
    pub accepted: bool,
    /// The last version the user accepted; null until they accept one.
    #[schema(required = true)]
    pub accepted_version: Option<String>,
    /// When they accepted it.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub accepted_at: Option<OffsetDateTime>,
}

/// Body of `POST /v1/me/terms`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptTerms {
    /// The version the user read and accepts: the current one, as `GET /v1/me` gives it.
    pub version: String,
}

/// A way to hear about changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum LiveUpdates {
    /// Server-sent events from `GET /v1/live/stream`.
    Stream,
}

/// The signed-in user's profile.
#[derive(Debug, Serialize, ToSchema)]
pub struct Me {
    /// The user's public id (`usr_` and 14 characters).
    pub user_id: String,
    /// From the sign-in provider; read-only. Null when the issuer gave none.
    #[schema(required = true)]
    pub email: Option<String>,
    pub email_verified: bool,
    /// The name the user chose; null until they set one (a console then shows the name in their
    /// token, else the email).
    #[schema(required = true)]
    pub display_name: Option<String>,
    /// The user's picture as an image data URL (PNG, JPEG or WebP); null when they have none.
    #[schema(required = true)]
    pub avatar: Option<String>,
    /// How the user signed in for this request's token.
    pub login: LoginMethod,
    /// Every way the user can sign in, oldest first: one per provider their verified email was seen with.
    pub sign_in_methods: Vec<SignInWay>,
    /// The workspace (its public id) whose own single sign-on connection this sign-in came through; null for any
    /// other sign-in. A console opens it first. Grants nothing.
    #[schema(required = true)]
    pub single_sign_on_workspace: Option<String>,
    /// The IANA time zone the console last saw in the user's browser (`Asia/Jerusalem`); emails
    /// show times in it. Null until a console saves one, and emails then show GMT.
    #[schema(required = true)]
    pub time_zone: Option<String>,
    /// The user asks for a code by email at every sign-in (`PUT /v1/me/sign-in-code/setting`).
    pub ask_every_sign_in: bool,
    /// The terms of service and whether the user accepted them; null on an install without terms.
    #[schema(required = true)]
    pub terms: Option<TermsState>,
    /// Workspaces the user created and still owns, not deleted: what `max_created_workspaces` limits. A workspace
    /// joined by invite never counts.
    pub workspaces_created: u32,
    /// The most workspaces the user may create (`LOCKSMITH_MAX_OWNED_WORKSPACES`); null when nothing limits it.
    #[schema(required = true)]
    pub max_created_workspaces: Option<u32>,
    /// How this server tells an open console that something changed; null when it does not, and a console then reads
    /// again by itself.
    #[schema(required = true)]
    pub live_updates: Option<LiveUpdates>,
    /// The issuer that vouched for the user (its URL).
    pub issuer: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

/// Body of `PATCH /v1/me`: the display name and the time zone. Fields left out stay.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchMe {
    /// The new display name (trimmed, 1 to 100 characters), or null to go back to the name the
    /// sign-in provider gives. Left out, it stays.
    #[serde(default, deserialize_with = "sent")]
    #[schema(value_type = Option<String>)]
    pub display_name: Option<Option<String>>,
    /// The browser's IANA time zone (`Asia/Jerusalem`), which emails then show times in, or null to
    /// go back to GMT. A console sends it when the browser's zone differs from the saved one. Left
    /// out, it stays.
    #[serde(default, deserialize_with = "sent")]
    #[schema(value_type = Option<String>)]
    pub time_zone: Option<Option<String>>,
    /// Refused with `403`: the email comes from the sign-in provider and cannot be changed here.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub email: bool,
}

/// Body of `PUT /v1/me/avatar`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAvatar {
    /// A PNG, JPEG or WebP image as a base64 data URL, at most 64 KB of image. A console crops
    /// and scales the chosen file to a small square before it sends it.
    pub avatar: String,
}

/// A field that was sent, even as null: `Some(None)`. Absent stays `None` through `default`.
fn sent<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// True when the field was sent at all, whatever its value.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(d).map(|_| true)
}

/// The image types a picture may be, with the bytes each file starts with.
fn magic_matches(kind: &str, bytes: &[u8]) -> bool {
    match kind {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpeg" => bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
        "webp" => bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP",
        _ => false,
    }
}

/// A picture the console can show as an `<img>`: a PNG, JPEG or WebP base64 data URL, at most
/// [`MAX_AVATAR_CHARS`] long, whose bytes really are that type (so a page or script labelled as
/// an image is refused).
pub(crate) fn is_avatar(data_url: &str) -> bool {
    if data_url.len() > MAX_AVATAR_CHARS {
        return false;
    }
    let Some(rest) = data_url.strip_prefix("data:image/") else {
        return false;
    };
    let Some((kind, body)) = ["png", "jpeg", "webp"]
        .iter()
        .find_map(|k| Some((*k, rest.strip_prefix(k)?.strip_prefix(";base64,")?)))
    else {
        return false;
    };
    match STANDARD.decode(body) {
        Ok(bytes) => magic_matches(kind, &bytes),
        Err(_) => false,
    }
}

/// The user's row, read or written in a sign-in transaction for exactly their identity (the
/// `users` policy lets a user write only their own row, signed in as it).
async fn profile_row(
    c: &mut PgConnection,
    user_id: Uuid,
) -> Result<
    (
        String,
        Option<String>,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        OffsetDateTime,
        Option<(String, OffsetDateTime)>,
    ),
    ApiError,
> {
    let r = sql::query(
        "SELECT public_id, email, email_verified, display_name, avatar, time_zone, created_at, \
         terms_version, terms_accepted_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(c)
    .await?
    .ok_or_else(ApiError::unauthenticated)?;
    Ok((
        r.try_get("public_id")?,
        r.try_get("email")?,
        r.try_get("email_verified")?,
        r.try_get("display_name")?,
        r.try_get("avatar")?,
        r.try_get("time_zone")?,
        utc(&r, "created_at")?,
        match r.try_get::<Option<String>, _>("terms_version")? {
            Some(v) => Some((v, utc(&r, "terms_accepted_at")?)),
            None => None,
        },
    ))
}

/// The user's identities, oldest first, the one signed in as `(issuer, subject)` marked current. Read in the
/// transaction bound to the user's account (migration 0122).
async fn sign_in_ways(
    c: &mut PgConnection,
    user_id: Uuid,
    issuer: &str,
    subject: &str,
) -> Result<Vec<SignInWay>, ApiError> {
    let rows = sql::query(
        "SELECT provider, email, issuer = $2 AND subject = $3 AS current, created_at FROM user_identities \
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(user_id)
    .bind(issuer)
    .bind(subject)
    .fetch_all(c)
    .await?;
    rows.iter()
        .map(|r| {
            let provider: Option<String> = r.try_get("provider")?;
            let method = match provider.as_deref() {
                None => LoginMethod {
                    kind: "unknown".to_owned(),
                    name: "Sign-in service".to_owned(),
                },
                Some("password") => LoginMethod::from(&LoginProvider::Password),
                Some(p) => LoginMethod::from(&LoginProvider::Federated(p.to_owned())),
            };
            Ok(SignInWay {
                method,
                email: r.try_get("email")?,
                current: r.try_get("current")?,
                added_at: utc(r, "created_at")?,
            })
        })
        .collect()
}

/// What one transaction does to the row before it is read back.
enum Change {
    None,
    Profile {
        display_name: Option<Option<String>>,
        time_zone: Option<Option<String>>,
    },
    Avatar(Option<String>),
    /// Accept this version of the terms, now.
    Terms(String),
}

async fn run(state: &AppState, s: HumanSession, change: Change) -> Result<Json<Me>, ApiError> {
    let HumanSession {
        user_id,
        issuer,
        subject,
        login_provider,
        email_code_on,
        ..
    } = s;
    let (issuer_now, subject_now) = (issuer.clone(), subject.clone());
    let (
        (public_id, email, email_verified, display_name, avatar, time_zone, created_at, accepted),
        sign_in_methods,
        workspaces_created,
    ) = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                // The user's own account (migration 0122): their row and identities, in no workspace.
                match change {
                    Change::None => {}
                    Change::Profile {
                        display_name,
                        time_zone,
                    } => {
                        if let Some(name) = display_name {
                            sql::query("UPDATE users SET display_name = $2 WHERE id = $1")
                                .bind(user_id)
                                .bind(name)
                                .execute(&mut *c)
                                .await?;
                        }
                        if let Some(zone) = time_zone {
                            sql::query("UPDATE users SET time_zone = $2 WHERE id = $1")
                                .bind(user_id)
                                .bind(zone)
                                .execute(&mut *c)
                                .await?;
                        }
                    }
                    Change::Terms(version) => {
                        sql::query(
                            "UPDATE users SET terms_version = $2, terms_accepted_at = now() WHERE id = $1",
                        )
                        .bind(user_id)
                        .bind(version)
                        .execute(&mut *c)
                        .await?;
                    }
                    Change::Avatar(avatar) => {
                        sql::query("UPDATE users SET avatar = $2 WHERE id = $1")
                            .bind(user_id)
                            .bind(avatar)
                            .execute(&mut *c)
                            .await?;
                    }
                }
                let row = profile_row(c, user_id).await?;
                let ways = sign_in_ways(c, user_id, &issuer_now, &subject_now).await?;
                let created = super::orgs::created_count(c, user_id).await?;
                Ok::<_, ApiError>((row, ways, created))
            })
        })
        .await?;
    let single_sign_on_workspace = match state
        .sign_in_policy()
        .connection_workspace(state.db(), &login_provider)
        .await?
    {
        Some(org) => Some(
            state
                .db()
                .with_org(org, move |c| {
                    Box::pin(async move {
                        let id: String =
                            sql::query_scalar("SELECT public_id FROM orgs WHERE id = $1")
                                .bind(org)
                                .fetch_one(c)
                                .await?;
                        Ok::<_, ApiError>(id)
                    })
                })
                .await?,
        ),
        None => None,
    };
    Ok(Json(Me {
        user_id: public_id,
        email,
        email_verified,
        display_name,
        avatar,
        time_zone,
        login: LoginMethod::from(&login_provider),
        sign_in_methods,
        single_sign_on_workspace,
        ask_every_sign_in: email_code_on,
        workspaces_created: u32::try_from(workspaces_created).unwrap_or(u32::MAX),
        max_created_workspaces: state.max_owned_workspaces(),
        terms: state.terms().map(|t| TermsState {
            version: t.version.clone(),
            url: t.url.clone(),
            accepted: accepted.as_ref().is_some_and(|(v, _)| *v == t.version),
            accepted_version: accepted.as_ref().map(|(v, _)| v.clone()),
            accepted_at: accepted.as_ref().map(|(_, at)| *at),
        }),
        live_updates: state.db().live().map(|_| LiveUpdates::Stream),
        issuer,
        created_at,
    }))
}

/// `GET /v1/me`: the signed-in user's profile and how they signed in.
#[utoipa::path(
    get,
    path = "/v1/me",
    operation_id = "get_me",
    tag = "me",
    summary = "Get the signed-in user's profile",
    responses((status = 200, description = "OK", body = Me), ReadErrors),
    security(("bearer" = [])),
)]
pub async fn get(
    State(state): State<AppState>,
    session: HumanSession,
) -> Result<Json<Me>, ApiError> {
    run(&state, session, Change::None).await
}

/// `PATCH /v1/me`: change the display name or the time zone. An `email` is refused with `403`: it comes from the
/// sign-in provider.
#[utoipa::path(
    patch,
    path = "/v1/me",
    operation_id = "patch_me",
    tag = "me",
    summary = "Change the signed-in user's display name or time zone",
    request_body = PatchMe,
    responses((status = 200, description = "OK", body = Me), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn patch(
    State(state): State<AppState>,
    session: HumanSession,
    ApiJson(input): ApiJson<PatchMe>,
) -> Result<Json<Me>, ApiError> {
    if input.email {
        return Err(ApiError::new(
            Kind::Forbidden,
            "Your email comes from how you sign in and cannot be changed here",
        ));
    }
    let display_name = match input.display_name {
        None => None,
        Some(None) => Some(None),
        Some(Some(name)) => {
            let name = name.trim().to_owned();
            if name.is_empty() || name.chars().count() > MAX_DISPLAY_NAME_CHARS {
                return Err(ApiError::validation(
                    "`display_name` must be 1 to 100 characters",
                ));
            }
            if name.chars().any(char::is_control) {
                return Err(ApiError::validation(
                    "`display_name` cannot hold control characters",
                ));
            }
            Some(Some(name))
        }
    };
    let time_zone = match input.time_zone {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => Some(Some(crate::caller::timezone(&raw).ok_or_else(|| {
            ApiError::validation("`time_zone` is not a time zone Locksmith knows")
        })?)),
    };
    let change = if display_name.is_none() && time_zone.is_none() {
        Change::None
    } else {
        Change::Profile {
            display_name,
            time_zone,
        }
    };
    run(&state, session, change).await
}

/// `PUT /v1/me/avatar`: set the signed-in user's picture.
#[utoipa::path(
    put,
    path = "/v1/me/avatar",
    operation_id = "set_my_avatar",
    tag = "me",
    summary = "Set the signed-in user's picture",
    request_body = NewAvatar,
    responses((status = 200, description = "OK", body = Me), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn set_avatar(
    State(state): State<AppState>,
    session: HumanSession,
    ApiJson(input): ApiJson<NewAvatar>,
) -> Result<Json<Me>, ApiError> {
    if !is_avatar(&input.avatar) {
        return Err(ApiError::validation(
            "`avatar` must be a base64 PNG, JPEG or WebP data URL of at most 64 KB",
        ));
    }
    run(&state, session, Change::Avatar(Some(input.avatar))).await
}

/// The workspace to open by default.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DefaultWorkspace {
    /// The workspace's public id (`org_...`). The user must be a member of it.
    pub workspace: String,
}

/// `PUT /v1/me/workspace`: the workspace a request that names none acts in, for this user, set when they switch
/// workspaces in the console (decision WA-2). Naming a workspace in a request's `X-Locksmith-Org` header does not
/// change it, so an agent's MCP calls stay in one workspace while the console moves between others. `404` when the user
/// is not a member of it.
#[utoipa::path(
    put,
    path = "/v1/me/workspace",
    operation_id = "set_my_default_workspace",
    tag = "me",
    summary = "Set the workspace a request that names none acts in",
    request_body = DefaultWorkspace,
    responses((status = 204, description = "Set"), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn set_default_workspace(
    State(state): State<AppState>,
    session: HumanSession,
    ApiJson(input): ApiJson<DefaultWorkspace>,
) -> Result<axum::http::StatusCode, ApiError> {
    let db = state.db();
    let (org, _) = crate::users::access_by_public_id(&state, session.user_id, input.workspace)
        .await?
        .ok_or_else(ApiError::not_found)?;
    if state.single_workspace().is_some() {
        let install = crate::install::workspace(db).await?;
        if install != Some(org) {
            return Err(ApiError::not_found());
        }
    }
    db.with_account(session.user_id, move |c| {
        Box::pin(async move {
            sql::query("UPDATE users SET last_org_id = $2 WHERE id = $1")
                .bind(session.user_id)
                .bind(org)
                .execute(c)
                .await?;
            Ok::<_, ApiError>(())
        })
    })
    .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// `DELETE /v1/me/avatar`: remove the signed-in user's picture (their initials show instead).
#[utoipa::path(
    delete,
    path = "/v1/me/avatar",
    operation_id = "delete_my_avatar",
    tag = "me",
    summary = "Remove the signed-in user's picture",
    responses((status = 200, description = "OK", body = Me), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn delete_avatar(
    State(state): State<AppState>,
    session: HumanSession,
) -> Result<Json<Me>, ApiError> {
    run(&state, session, Change::Avatar(None)).await
}

/// `POST /v1/me/terms`: accept the current terms of service. `404` on an install without terms; `409` when the
/// version sent is not the current one (the terms changed while the user read them).
#[utoipa::path(
    post,
    path = "/v1/me/terms",
    operation_id = "accept_terms",
    tag = "me",
    summary = "Accept the current terms of service",
    request_body = AcceptTerms,
    responses((status = 200, description = "OK", body = Me), WriteErrors),
    security(("bearer" = [])),
)]
pub async fn accept_terms(
    State(state): State<AppState>,
    session: HumanSession,
    ApiJson(input): ApiJson<AcceptTerms>,
) -> Result<Json<Me>, ApiError> {
    let Some(terms) = state.terms() else {
        return Err(ApiError::new(
            Kind::NotFound,
            "This install has no terms of service to accept",
        ));
    };
    if input.version != terms.version {
        return Err(ApiError::new(
            Kind::Conflict,
            "These terms have changed since you opened them: read the current version and accept it",
        ));
    }
    let version = terms.version.clone();
    run(&state, session, Change::Terms(version)).await
}

#[cfg(test)]
mod tests {
    use super::{LoginMethod, LoginProvider, PatchMe, is_avatar};

    const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";

    #[test]
    fn a_picture_is_a_small_image_whose_bytes_match_its_type() {
        assert!(is_avatar(PNG));
        assert!(is_avatar("data:image/jpeg;base64,/9j/4AAQ"));
        assert!(is_avatar("data:image/webp;base64,UklGRgAAAABXRUJQ"));
        let long = format!("{PNG}{}", "A".repeat(90_000));
        for bad in [
            // An SVG can carry script.
            "data:image/svg+xml;base64,PHN2Zy8+",
            // HTML labelled as a PNG.
            "data:image/png;base64,PGh0bWw+PHNjcmlwdD4=",
            // A JPEG labelled as a PNG.
            "data:image/png;base64,/9j/4AAQ",
            "data:image/png;base64,not base64!",
            "data:image/png;base64,",
            "data:image/gif;base64,R0lGODlh",
            "https://example.com/me.png",
            long.as_str(),
        ] {
            assert!(!is_avatar(bad), "{}", &bad[..bad.len().min(40)]);
        }
    }

    #[test]
    fn an_email_in_a_patch_is_noticed_even_when_null() {
        let p: PatchMe = serde_json::from_str(r#"{"email":"x@acme.example"}"#).unwrap();
        assert!(p.email);
        let p: PatchMe = serde_json::from_str(r#"{"email":null}"#).unwrap();
        assert!(p.email);
        let p: PatchMe = serde_json::from_str(r#"{"display_name":null}"#).unwrap();
        assert!(!p.email);
        assert_eq!(p.display_name, Some(None));
        let p: PatchMe = serde_json::from_str("{}").unwrap();
        assert_eq!(p.display_name, None);
        assert!(serde_json::from_str::<PatchMe>(r#"{"role":"owner"}"#).is_err());
    }

    #[test]
    fn login_methods_are_named_as_people_know_them() {
        let m = |p: LoginProvider| {
            let l = LoginMethod::from(&p);
            (l.kind, l.name)
        };
        assert_eq!(
            m(LoginProvider::Password),
            ("password".into(), "Email and password".into())
        );
        assert_eq!(
            m(LoginProvider::Federated("Google".into())),
            ("google".into(), "Google".into())
        );
        assert_eq!(
            m(LoginProvider::Federated("github".into())),
            ("github".into(), "GitHub".into())
        );
        assert_eq!(
            m(LoginProvider::Federated("AcmeOkta".into())),
            ("sso".into(), "AcmeOkta".into())
        );
    }
}
