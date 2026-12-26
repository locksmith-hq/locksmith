//! Org binding. A human request carries a bearer access token, verified against the configured
//! OIDC issuer's JWKS ([`human`], [`jwks`]); the dev-only `X-Locksmith-Dev-Org` header is
//! honoured only when dev auth is enabled and no bearer token is sent. A signed-in person acts in
//! the org named by [`ORG_HEADER`] when they have a membership in it (T6 design decision 2), else in the one they
//! last opened or any they are a member of; one who is in none gets `409` no-workspace (decision WA-2). On a self-hosted single-workspace install every request acts in the install's
//! workspace, and a person who is not its member is refused (`not-invited`). Handlers depend only on [`OrgBinding`].
//!
//! The `/internal/v1` routes use [`ServiceOrgBinding`] instead: the caller is the gateway
//! service, authenticated by a static bearer token compared in constant time (S3 design
//! decision 2), which names the org it acts for in [`SERVICE_ORG_HEADER`].

pub mod human;

pub use ls_oidc_verify::{abuse, external, issuers, jwks, jwt};

use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::app::AppState;
use crate::authz::roles::Held;
use crate::db::sql;
use crate::problem::ApiError;
use crate::public_id::Kind;
use crate::users;

pub const DEV_ORG_HEADER: &str = "x-locksmith-dev-org";
/// The org an internal (service-token) request acts for.
pub const SERVICE_ORG_HEADER: &str = "x-locksmith-org";

/// The org a signed-in person chooses to act in, by its public id (`org_...`). Honoured only with a bearer token and
/// only after a membership check; the same header name as [`SERVICE_ORG_HEADER`], which internal services send with
/// the org's internal uuid. The dev-only [`DEV_ORG_HEADER`] takes the public id or the internal uuid.
pub const ORG_HEADER: &str = SERVICE_ORG_HEADER;

/// A person's role in an org (T6 design decision 6): data for member management, not a policy.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
}

impl OrgRole {
    /// The role as `memberships.role` and the API spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    /// The role a `memberships.role` value names.
    pub fn parse(role: &str) -> Option<Self> {
        match role {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

/// The org a request is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgBinding {
    pub org_id: Uuid,
    /// The signed-in person's role in the org, read on this request. `None` for a service account
    /// ([`Held::service_account`]), and with the dev header
    /// (it names no person): a signed-in person acts only where they are a member.
    pub role: Option<OrgRole>,
    /// The signed-in person: every tenant transaction of the request checks their membership
    /// again (see [`crate::db::Scope`]). `None` with the dev header.
    pub member: Option<Uuid>,
    /// The signed-in person, in whichever org they act. `None` with the dev header, which names
    /// an org but nobody to hold accountable.
    pub user: Option<Uuid>,
    /// The development caller: a request with the dev header, honoured only when dev auth is on. It may do everything.
    /// Set only where that header is read, so a user missing by mistake is refused, never let through.
    pub dev: bool,
    /// What the user holds beyond `role`, and the most their token allows ([`crate::authz::roles`]).
    pub held: Held,
}

impl OrgBinding {
    /// The development caller, bound to `org_id`.
    pub fn dev(org_id: Uuid) -> Self {
        Self {
            org_id,
            role: None,
            member: None,
            user: None,
            dev: true,
            held: Held::NONE,
        }
    }

    /// Who the ledger names for this request: the service account, the signed-in person, or the dev-auth service with
    /// the dev header, which names no person.
    pub fn actor(&self) -> ls_audit::Actor {
        if let Some(id) = self.held.service_account() {
            return ls_audit::Actor::ServiceAccount(id);
        }
        self.user
            .map_or(crate::audit::DEV_AUTH_ACTOR, ls_audit::Actor::User)
    }
}

impl From<OrgBinding> for crate::db::Scope {
    fn from(org: OrgBinding) -> Self {
        Self {
            org_id: org.org_id,
            member: org.member,
        }
    }
}

/// The org named by [`ORG_HEADER`], by public id: `None` when the header is absent, `404` when it is sent more
/// than once or is not an org public id (the same answer as an org that does not exist).
fn selected_org(parts: &Parts) -> Result<Option<String>, ApiError> {
    let mut values = parts.headers.get_all(ORG_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    value
        .to_str()
        .ok()
        .map(str::trim)
        .filter(|s| Kind::Org.is(s) && values.next().is_none())
        .map(|s| Some(s.to_owned()))
        .ok_or_else(ApiError::not_found)
}

/// Rejection for a request with no valid org binding: `401` problem details, no detail about why.
#[derive(Debug)]
pub struct Unauthenticated;

impl From<Unauthenticated> for ApiError {
    fn from(_: Unauthenticated) -> Self {
        ApiError::unauthenticated()
    }
}

impl IntoResponse for Unauthenticated {
    fn into_response(self) -> Response {
        ApiError::unauthenticated().into_response()
    }
}

impl FromRequestParts<AppState> for OrgBinding {
    type Rejection = ApiError;

    /// The org, then the workspace-hold check ([`crate::holds::gate`]) for what the request does, then the permission the
    /// route declares ([`crate::authz::routes`]), before the handler reads the rest of the request.
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let org = Self::resolve(parts, state).await?;
        crate::holds::gate(state, org.org_id, &parts.method, request_path(parts)).await?;
        if let Some(crate::authz::routes::Need::Permission(p)) = parts.extensions.get() {
            org.require(*p)?;
        }
        Ok(org)
    }
}

/// The request's path as the client sent it, before any nesting stripped a prefix.
fn request_path(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<axum::extract::OriginalUri>()
        .map_or(parts.uri.path(), |u| u.0.path())
}

/// The two bound routes that are about the user rather than the workspace they happen to be bound to: the list of their
/// workspaces, and joining another one. The workspace's own network rule does not stop them, or a user whose last
/// workspace is closed to this network could reach none of their others.
fn about_the_account(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    matches!(
        (method, path),
        (&Method::GET, "/v1/orgs") | (&Method::POST, "/v1/invites/accept")
    )
}

/// Whose sign-in rules a request bound to a workspace has to pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignInRulesOf {
    /// The workspace's (method and code), and the user's own.
    Workspace,
    /// The user's own alone. For the list of their workspaces (owner, 2026-12-26): it says nothing of the workspace it
    /// is bound to but its name and the user's role, and is how they reach another when this one refuses them.
    User,
}

impl SignInRulesOf {
    fn request(method: &axum::http::Method, path: &str) -> Self {
        if method == axum::http::Method::GET && path == "/v1/orgs" {
            Self::User
        } else {
            Self::Workspace
        }
    }
}

impl OrgBinding {
    async fn resolve(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        // A bearer token is a human credential: it is verified, and a bad one is never
        // downgraded to the dev header. Without human auth configured it is refused too.
        if let Some(value) = parts.headers.get(header::AUTHORIZATION) {
            // An API key and a service account token name their workspace, so a header may only name the same one.
            let bound = if let Some(key) = crate::api_keys::sent(value.as_bytes()) {
                Some(crate::api_keys::bind(state, parts, key).await?)
            } else if let Some(claims) = crate::service_auth::sent(state, value.as_bytes()) {
                Some(crate::api_keys::bind_service(state, parts, &claims).await?)
            } else {
                None
            };
            if let Some(org) = bound {
                if let Some(named) = selected_org(parts)? {
                    let id = org.org_id;
                    let own: Option<String> = state
                        .db()
                        .with_org(org, move |c| {
                            Box::pin(async move {
                                sql::query_scalar("SELECT public_id FROM orgs WHERE id = $1")
                                    .bind(id)
                                    .fetch_optional(c)
                                    .await
                            })
                        })
                        .await
                        .map_err(|e: sql::Error| ApiError::from(e))?;
                    if own != Some(named) {
                        return Err(ApiError::not_found());
                    }
                }
                return Ok(org);
            }
            let (identity, user) = human_login(state, value.as_bytes()).await?;
            let selected = selected_org(parts)?;
            let rules_of = SignInRulesOf::request(&parts.method, request_path(parts));
            let org = bind_human(state, &identity, &user, selected, rules_of).await?;
            if !about_the_account(&parts.method, request_path(parts)) {
                let ip = crate::caller::address(state, &parts.extensions, &parts.headers);
                network_gate(state, org.org_id, user.user_id, ip).await?;
            }
            return Ok(org);
        }
        if !state.dev_auth() {
            return Err(ApiError::unauthenticated());
        }
        let value = parts
            .headers
            .get(DEV_ORG_HEADER)
            .ok_or_else(ApiError::unauthenticated)?;
        let value = value
            .to_str()
            .map_err(|_| ApiError::unauthenticated())?
            .trim()
            .to_owned();
        let org_id = match Uuid::parse_str(&value) {
            Ok(id) => id,
            Err(_) if Kind::Org.is(&value) => {
                let found: Option<Uuid> = state
                    .db()
                    .without_org(move |c| {
                        Box::pin(async move {
                            sql::query_scalar("SELECT org_of_public_id($1)")
                                .bind(value)
                                .fetch_one(c)
                                .await
                        })
                    })
                    .await
                    .map_err(ApiError::from)?;
                found.ok_or_else(ApiError::unauthenticated)?
            }
            Err(_) => return Err(ApiError::unauthenticated()),
        };
        tracing::Span::current().record("org_id", tracing::field::display(org_id));
        Ok(Self::dev(org_id))
    }
}

/// The workspace a signed-in person's request acts in, and their role there: the one named by `selected` (the
/// `X-Locksmith-Org` header's public id), else the one they last opened, else any they are a member of; `409`
/// no-workspace when they are in none (one kind of workspace, decision WA-2). A self-hosted install always acts in its
/// one workspace. Then the sign-in rules `rules_of` names ([`sign_in_gate`]). The REST API and the MCP tools share it.
pub(crate) async fn bind_human(
    state: &AppState,
    identity: &human::HumanIdentity,
    user: &users::ResolvedUser,
    selected: Option<String>,
    rules_of: SignInRulesOf,
) -> Result<OrgBinding, ApiError> {
    // A self-hosted install has one workspace, and every request acts in it: no other workspace can be chosen, by the
    // header or by leaving it out.
    let install = match state.single_workspace() {
        Some(_) => Some(
            crate::install::workspace(state.db())
                .await?
                .ok_or_else(ApiError::not_invited)?,
        ),
        None => None,
    };
    // The header is only a request: the membership row decides, read on every request so
    // a removed member is refused next time. A miss is `404` and never another org.
    let (org_id, access) = match (selected, install) {
        (Some(public), _) => {
            let (chosen, access) = users::access_by_public_id(state, user.user_id, public)
                .await?
                .ok_or_else(ApiError::not_found)?;
            if install.is_some_and(|w| w != chosen) {
                return Err(ApiError::not_found());
            }
            // Naming a workspace does not make it the default: only an explicit switch does (`PUT
            // /v1/me/workspace`), so an agent's calls that name none stay where they were.
            (chosen, access)
        }
        (None, Some(workspace)) => (
            workspace,
            users::access_in(state, user.user_id, workspace).await?,
        ),
        // No workspace named: the one the user last switched to, else any they are a member of (one kind of
        // workspace, decision WA-2). A user in none is told to create one.
        (None, None) => {
            let mut found = None;
            if let Some(last) = user.org_id {
                let access = users::access_in(state, user.user_id, last).await?;
                if access.role.is_some() {
                    found = Some((last, access));
                }
            }
            match found {
                Some(f) => f,
                None => {
                    let any = users::any_workspace(state.db(), user.user_id)
                        .await?
                        .ok_or_else(ApiError::no_workspace)?;
                    (any, users::access_in(state, user.user_id, any).await?)
                }
            }
        }
    };
    let role = access.role;
    if role.is_none() && install.is_some() {
        // Signed up once but not (or no longer) a member of the install's workspace.
        return Err(ApiError::not_a_member_now());
    }
    if role.is_none() {
        return Err(ApiError::not_found());
    }
    match rules_of {
        SignInRulesOf::Workspace => {
            sign_in_gate(state, identity, user, org_id, access.rules).await?;
        }
        SignInRulesOf::User => own_code_gate(state, identity, user).await?,
    }
    let span = tracing::Span::current();
    span.record("org_id", tracing::field::display(org_id));
    span.record("user_id", tracing::field::display(user.user_id));
    // This first check answers early and reads the role; each tenant transaction of
    // the request repeats it, so a removal in between cannot slip through.
    let member = Some(user.user_id);
    Ok(OrgBinding {
        org_id,
        role,
        member,
        user: Some(user.user_id),
        dev: false,
        held: access.held,
    })
}

/// The way a user signed in, as a workspace's sign-in rules name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignInMethod {
    Password,
    Google,
    Github,
    /// Any other provider the issuer brokers (a company's own, Apple, Microsoft): not one the
    /// workspace rules switch, so always allowed.
    Other,
}

impl SignInMethod {
    pub fn of(provider: &human::LoginProvider) -> Self {
        match provider {
            human::LoginProvider::Password => Self::Password,
            human::LoginProvider::Federated(p) => match p.to_ascii_lowercase().as_str() {
                "google" => Self::Google,
                "github" => Self::Github,
                _ => Self::Other,
            },
        }
    }

    /// The method a stored provider name stands for (`user_identities.provider`: `password` or a provider's name).
    pub fn named(provider: &str) -> Self {
        match provider {
            "password" => Self::Password,
            p => Self::of(&human::LoginProvider::Federated(p.to_owned())),
        }
    }

    /// Whether `rules` let this method in.
    pub fn allowed_by(self, rules: &users::SignInRules) -> bool {
        match self {
            Self::Password => rules.allow_password,
            Self::Google => rules.allow_google,
            Self::Github => rules.allow_github,
            Self::Other => true,
        }
    }

    /// The methods `rules` allow, by the names people know them by.
    pub fn allowed_names(rules: &users::SignInRules) -> Vec<&'static str> {
        let mut names = Vec::new();
        if rules.allow_google {
            names.push("Google");
        }
        if rules.allow_github {
            names.push("GitHub");
        }
        if rules.allow_password {
            names.push("email and password");
        }
        names
    }
}

/// A workspace's sign-in rules, applied to one request bound to `org_id` (email-codes-and-sign-in-rules.md): `403`
/// when the workspace does not accept how the user signed in, and `403` (second step) when the workspace or the
/// user asks for an email code this sign-in has not entered yet. In a team workspace, a live sign-in pass from one
/// of its owners or admins stands in for a code the workspace requires (MF-7), never for one the user asked for
/// themselves: someone else's pass must not switch off a user's own second step.
pub(crate) async fn sign_in_gate(
    state: &AppState,
    identity: &human::HumanIdentity,
    user: &users::ResolvedUser,
    org_id: Uuid,
    rules: users::SignInRules,
) -> Result<(), ApiError> {
    let verdict = state
        .sign_in_policy()
        .verdict(state.db(), identity, user, org_id)
        .await?;
    let method_ok = verdict
        .method
        .unwrap_or_else(|| SignInMethod::of(&identity.login_provider).allowed_by(&rules));
    if !method_ok {
        return Err(ApiError::sign_in_method_not_allowed(
            &SignInMethod::allowed_names(&rules),
        ));
    }
    let workspace_code = verdict.email_code.unwrap_or(rules.require_email_code);
    if workspace_code || user.email_code_on {
        let key = crate::second_step::SignInKey::of(identity);
        if !crate::second_step::is_proven(state.db(), user.user_id, key).await?
            && (user.email_code_on
                || !crate::second_step::has_pass(state.db(), org_id, user.user_id).await?)
        {
            return Err(ApiError::second_step_required());
        }
    }
    Ok(())
}

/// The user's own "ask me every sign-in", without any workspace's rules: `403` (second step) until this sign-in entered
/// a code.
async fn own_code_gate(
    state: &AppState,
    identity: &human::HumanIdentity,
    user: &users::ResolvedUser,
) -> Result<(), ApiError> {
    if user.email_code_on {
        let key = crate::second_step::SignInKey::of(identity);
        if !crate::second_step::is_proven(state.db(), user.user_id, key).await? {
            return Err(ApiError::second_step_required());
        }
    }
    Ok(())
}

/// `403` network-not-allowed when `org_id` does not open for this user from `ip`
/// ([`crate::sign_in_policy::SignInPolicy::network_allowed`]). Both ways into a workspace as a user ask it: the REST
/// API's [`OrgBinding`] and the hub's `/mcp`.
pub(crate) async fn network_gate(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
    ip: Option<std::net::IpAddr>,
) -> Result<(), ApiError> {
    if state
        .sign_in_policy()
        .network_allowed(state.db(), org_id, user_id, ip)
        .await?
    {
        return Ok(());
    }
    Err(ApiError::network_not_allowed(ip))
}

/// Verify the bearer token in an `Authorization` value and resolve its user (T1): `401` for any
/// bad token, `403` for an unverified email. A first sign-in creates the user (and their first workspace, when they
/// came neither by invite nor by single sign-on).
pub(crate) async fn human_login(
    state: &AppState,
    authorization: &[u8],
) -> Result<(human::HumanIdentity, users::ResolvedUser), ApiError> {
    let identity = human_identity(state, authorization).await?;
    let user = crate::sign_in_policy::resolve(state, &identity, state.admission()).await?;
    Ok((identity, user))
}

/// Verify the bearer token in an `Authorization` value, without resolving a user: `401` for any
/// bad token. For the routes that decide themselves how the person gets in (`POST /v1/setup`).
pub(crate) async fn human_identity(
    state: &AppState,
    authorization: &[u8],
) -> Result<human::HumanIdentity, ApiError> {
    let auth = state.human_auth().ok_or_else(ApiError::unauthenticated)?;
    let token = bearer(authorization)
        .and_then(|t| std::str::from_utf8(t).ok())
        .ok_or_else(ApiError::unauthenticated)?;
    // Not a way to sign in: an account's own settings, and everything that asks who is there, refuse a key.
    if crate::api_keys::sent(authorization).is_some() {
        return Err(ApiError::not_with_api_key());
    }
    auth.verify(token)
        .await
        .map_err(|_| ApiError::unauthenticated())
}

/// The person behind a request that acts before any org is bound (`POST /v1/orgs`). A bearer
/// token is verified and its user resolved, and a bad one is the usual `401`; a request with no
/// token is `Person(None)`, and the handler decides what an anonymous caller may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person(pub Option<Uuid>);

impl FromRequestParts<AppState> for Person {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Some(value) = parts.headers.get(header::AUTHORIZATION) else {
            return Ok(Self(None));
        };
        let (_, user) = human_login(state, value.as_bytes()).await?;
        Ok(Self(Some(user.user_id)))
    }
}

/// A signed-in human: requires a verified bearer token (the dev header is never accepted) and
/// names the user as well as the org. Used by the sign-in and sign-out routes, whose audit
/// events need the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanSession {
    pub user_id: Uuid,
    /// The issuer that vouched for the identity (public configuration, not a claim to trust
    /// beyond verification).
    pub issuer: String,
    /// The identity's `sub` at that issuer: with `issuer`, the key of its `users` row.
    pub subject: String,
    /// How the person signed in this time (for display on their own settings page).
    pub login_provider: human::LoginProvider,
    /// The email the issuer gave (verified unless a self-hosted link proved it).
    pub email: Option<String>,
    /// This sign-in at the issuer, for the email code (second step).
    pub sign_in: crate::second_step::SignInKey,
    /// The user asks for an email code on every sign-in.
    pub email_code_on: bool,
    /// The OAuth client the token was issued to, when the issuer says.
    pub client_id: Option<String>,
}

impl FromRequestParts<AppState> for HumanSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get(header::AUTHORIZATION)
            .ok_or_else(ApiError::unauthenticated)?;
        let (identity, user) = human_login(state, value.as_bytes()).await?;
        Ok(Self::new(identity, &user))
    }
}

impl HumanSession {
    fn new(identity: human::HumanIdentity, user: &users::ResolvedUser) -> Self {
        Self {
            user_id: user.user_id,
            sign_in: crate::second_step::SignInKey::of(&identity),
            issuer: identity.issuer,
            subject: identity.subject,
            login_provider: identity.login_provider,
            email: identity.email,
            email_code_on: user.email_code_on,
            client_id: identity.client_id,
        }
    }
}

/// A [`HumanSession`] whose account may be waiting to be deleted: for the routes that show and undo that, and for
/// signing out. Everything else refuses such a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeavingSession(pub HumanSession);

impl FromRequestParts<AppState> for LeavingSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get(header::AUTHORIZATION)
            .ok_or_else(ApiError::unauthenticated)?;
        let identity = human_identity(state, value.as_bytes()).await?;
        let user =
            crate::sign_in_policy::resolve_leaving(state, &identity, state.admission()).await?;
        Ok(Self(HumanSession::new(identity, &user)))
    }
}

/// `None` for a request with no `Authorization` header (the development caller).
impl axum::extract::OptionalFromRequestParts<AppState> for HumanSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(None);
        }
        <Self as FromRequestParts<AppState>>::from_request_parts(parts, state)
            .await
            .map(Some)
    }
}

/// The gateway service token (S3 design decision 2), and others accepted while it is being replaced. No `Debug`,
/// `Display` or `Clone`; a value is only ever compared, in constant time, and never logged or returned.
pub struct ServiceToken(Vec<SecretString>);

impl ServiceToken {
    pub fn new(token: SecretString) -> Self {
        Self(vec![token])
    }

    /// Accept these too ([`ls_service::auth::ServiceTokens::also_accepted`]).
    pub fn accepting(mut self, others: Vec<SecretString>) -> Self {
        self.0.extend(others);
        self
    }

    /// Constant-time equality of `presented` with each accepted token. Only the length can leak through timing
    /// (`subtle` returns early on a length mismatch); the token's bytes cannot.
    pub fn matches(&self, presented: &[u8]) -> bool {
        self.0
            .iter()
            .fold(subtle::Choice::from(0), |ok, t| {
                ok | t.expose_secret().as_bytes().ct_eq(presented)
            })
            .into()
    }
}

/// The org an internal request acts for, after its service token was verified. Built only by
/// its extractor: `401` when no token is configured (fail closed), when the bearer token is
/// missing or wrong, or when [`SERVICE_ORG_HEADER`] is missing or not a UUID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceOrgBinding {
    pub org_id: Uuid,
}

impl FromRequestParts<AppState> for ServiceOrgBinding {
    type Rejection = ApiError;

    /// The org, then the workspace-hold check ([`crate::holds::gate`]) for what the service asks.
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let org = Self::resolve(parts, state).await?;
        crate::holds::gate(state, org.org_id, &parts.method, request_path(parts)).await?;
        Ok(org)
    }
}

impl ServiceOrgBinding {
    async fn resolve(parts: &mut Parts, state: &AppState) -> Result<Self, Unauthenticated> {
        let expected = state.service_token().ok_or(Unauthenticated)?;
        let presented = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| bearer(v.as_bytes()))
            .ok_or(Unauthenticated)?;
        if !expected.matches(presented) {
            return Err(Unauthenticated);
        }
        let org_id = parts
            .headers
            .get(SERVICE_ORG_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Uuid::parse_str(s.trim()).ok())
            .ok_or(Unauthenticated)?;
        // A self-hosted install serves its one workspace only: an agent enrolled in any other org gets nothing through
        // the gateway.
        if state.single_workspace().is_some()
            && crate::install::workspace(state.db()).await.ok().flatten() != Some(org_id)
        {
            return Err(Unauthenticated);
        }
        tracing::Span::current().record("org_id", tracing::field::display(org_id));
        Ok(Self { org_id })
    }
}

pub use ls_service::auth::{bearer, bearer_challenge};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_token_matches_only_the_exact_value() {
        let t = ServiceToken::new(SecretString::from("0123456789abcdef0123456789abcdef"));
        assert!(t.matches(b"0123456789abcdef0123456789abcdef"));
        assert!(!t.matches(b"0123456789abcdef0123456789abcdeF"));
        assert!(!t.matches(b"0123456789abcdef0123456789abcde"));
        assert!(!t.matches(b""));
        let t = t.accepting(vec![SecretString::from("the-token-it-replaces-0123456789")]);
        assert!(t.matches(b"0123456789abcdef0123456789abcdef"));
        assert!(t.matches(b"the-token-it-replaces-0123456789"));
        assert!(!t.matches(b"the-token-it-replaces-012345678X"));
    }
}
