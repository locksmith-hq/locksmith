//! Users and their first workspace (T1 design decision 6; workspaces and accounts, WA-2).
//!
//! [`resolve`] turns a verified [`HumanIdentity`] into the user and the workspace a request that names none acts in.
//! A first sign-in creates the `users` row, and the user's first workspace when they did not arrive by invite or by
//! single sign-on, in one transaction; a repeat sign-in only reads. The transaction takes a per-identity advisory lock
//! before creating, so concurrent first requests for the same `(issuer, subject)` produce exactly one user.
//!
//! There is one kind of workspace (decision WA-2): the first one is an ordinary workspace the user owns, named after
//! them, and the user's own records live in their account, outside every workspace (migration 0122).
//!
//! Identity linking (`apps/docs/content/sign-in/account-linking.md`): a user is a person, with one or more identities
//! (`user_identities`, one per `(issuer, subject)`). A new identity whose email the issuer reports as verified is added
//! to the existing user with the same verified email, when the sign-in policy lets it link by email, and the user is
//! told. Nothing links on an unverified email, and an unverified identity is refused before any row is read or written
//! ([`resolve`]).
//!
//! Only public identity claims are stored or logged here; a token never reaches this module.

use std::sync::Arc;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::app::AppState;
use crate::audit;
use crate::auth::OrgRole;
use crate::auth::human::HumanIdentity;
use crate::authz::roles::Held;
use crate::db::{Database, bind_account, bind_org, sql};
use crate::problem::ApiError;
use crate::project_access::{InviteAccess, OpenAccess, ProjectAccessSource};
use crate::sign_in_policy::{Admit, OpenSignIn, SignInPolicy};

/// The name of a user's first workspace: "<first name>'s workspace", the first name taken from the email address
/// (`tomer.levi@...` is Tomer), or "My workspace" without one. The user renames it in Settings.
pub fn first_workspace_name(email: Option<&str>) -> String {
    let first = email
        .and_then(|e| e.split('@').next())
        .and_then(|local| {
            local
                .split(|c: char| !c.is_alphabetic())
                .find(|part| part.chars().count() >= 2)
        })
        .map(|part| {
            let lower = part.to_lowercase();
            let mut chars = lower.chars();
            chars
                .next()
                .map(|c| c.to_uppercase().chain(chars).collect::<String>())
                .unwrap_or_default()
        })
        .filter(|name| !name.is_empty() && name.chars().count() <= 40);
    match first {
        Some(name) => format!("{name}'s workspace"),
        None => "My workspace".to_owned(),
    }
}

/// Who a verified identity is, and the workspace a request that names none acts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedUser {
    pub user_id: Uuid,
    /// The workspace a request that names none acts in: the one the user last opened (`users.last_org_id`). `None` for
    /// a user with none; the request then acts in
    /// a workspace they are a member of, or is refused with `409` no-workspace ([`crate::auth`]).
    pub org_id: Option<Uuid>,
    /// The identity was seen for the first time by this call.
    pub created: bool,
    /// This call added the identity to an existing user by its verified email (a new way to sign in).
    pub linked: bool,
    /// The user's first workspace was created by this call.
    pub org_created: bool,
    /// The user asks for a code by email on every sign-in (`users.email_code_on`).
    pub email_code_on: bool,
    /// The user asked to delete their account, which is erased after this moment ([`crate::account_deletion`]).
    pub erase_after: Option<OffsetDateTime>,
    /// The account is suspended ([`crate::account_suspension`]).
    pub suspended: bool,
}

/// Who may become a user on first sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Anyone with a verified email (the hosted service).
    Open,
    /// A self-hosted single-workspace install ([`crate::install`]): only an identity with an open
    /// invite to the workspace for its verified email. Its first sign-in accepts that invite.
    Invited,
    /// The install's setup link was spent on this sign-in (`POST /v1/setup`): the first owner.
    Setup,
    /// A self-hosted install's invite link, presented with this sign-in (`POST /v1/invites/accept`):
    /// the open invite with this token hash, for the identity's email, is accepted.
    InviteLink(crate::invite_token::TokenHash),
}

impl Admission {
    /// On a self-hosted install the setup and invite links prove the email (decision of
    /// 2026-12-08: no mail server is needed), so an identity whose issuer did not verify it may
    /// still get in through one, and keep signing in as the address the link proved.
    fn links_prove_email(self) -> bool {
        !matches!(self, Self::Open)
    }
}

/// Find or create the user for `identity`.
///
/// `403` ([`ApiError::email_verification_required`]) when the identity's email is not verified,
/// before the database is touched: an unverified address may be someone else's, so it gets no
/// user, no org and no link.
pub async fn resolve(db: &Database, identity: &HumanIdentity) -> Result<ResolvedUser, ApiError> {
    resolve_with(db, identity, Admission::Open).await
}

/// [`resolve`], admitting a new identity only as `admission` allows: with [`Admission::Invited`]
/// an identity with no user and no open invite is `403` ([`ApiError::not_invited`]) and nothing is
/// written. An identity that already has a user is never refused here.
pub async fn resolve_with(
    db: &Database,
    identity: &HumanIdentity,
    admission: Admission,
) -> Result<ResolvedUser, ApiError> {
    let open: Arc<dyn SignInPolicy> = Arc::new(OpenSignIn);
    resolve_linking(db, identity, admission, open, Arc::new(OpenAccess)).await
}

/// [`resolve_with`] under a sign-in `policy` ([`crate::sign_in_policy`]). When the policy answers
/// [`SignInPolicy::links_by_email`] false (a workspace's own connection vouched for the identity), a new identity stays
/// out of an existing user's account even when their verified emails match: it becomes a user of its own.
/// Such an identity takes an invite sent to its address, or gets into an install that admits invited users only
/// without one, only as far as [`SignInPolicy::admits`] vouches for it. An invite accepted on the way gives its groups
/// and project roles through `access` ([`ProjectAccessSource::joined`]).
pub async fn resolve_linking(
    db: &Database,
    identity: &HumanIdentity,
    admission: Admission,
    policy: Arc<dyn SignInPolicy>,
    access: Arc<dyn ProjectAccessSource>,
) -> Result<ResolvedUser, ApiError> {
    if !identity.email_verified && !admission.links_prove_email() {
        record_unverified(db, identity).await;
        return Err(ApiError::email_verification_required());
    }
    let link_by_email = policy.links_by_email(db, identity).await?;
    let vouching = Vouching {
        policy,
        identity: identity.clone(),
        access,
    };
    let verified = identity.email_verified;
    let email = identity
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let issuer = identity.issuer.clone();
    let subject = identity.subject.clone();
    let email_owned = email.map(str::to_owned);
    let provider = provider_name(&identity.login_provider);
    // An unverified address opens no other user's row (no linking by email).
    let login_email = email.filter(|_| verified);
    db.with_login(&identity.issuer, &identity.subject, login_email, move |c| {
        Box::pin(async move {
            let login = Login {
                issuer: &issuer,
                subject: &subject,
                email: email_owned.as_deref(),
                verified,
                link_by_email,
                provider: &provider,
            };
            resolve_in_tx(c, login, admission, &vouching).await
        })
    })
    .await
}

/// How a workspace lets people sign in (migration 0060). The default lets everyone in with no code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInRules {
    pub allow_password: bool,
    pub allow_google: bool,
    pub allow_github: bool,
    pub require_email_code: bool,
}

impl Default for SignInRules {
    fn default() -> Self {
        Self {
            allow_password: true,
            allow_google: true,
            allow_github: true,
            require_email_code: false,
        }
    }
}

/// What a user is in a workspace now, read on every request.
#[derive(Debug, Clone, Copy, Default)]
pub struct WorkspaceAccess {
    /// `None` when they are not a member.
    pub role: Option<OrgRole>,
    /// What a role in `member_roles` adds ([`crate::authz::roles`]).
    pub held: Held,
    pub rules: SignInRules,
}

/// The user's [`WorkspaceAccess`]; none anywhere while their account is suspended. The rules of an org the user is not a
/// member of are not visible (migration 0024), so they are the default there, as they are for a workspace whose only
/// member is the user.
///
/// It fails when what their role gives cannot be read: a request never goes on with less than the whole answer.
pub async fn access_in(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<WorkspaceAccess, ApiError> {
    Ok(access_to(state, user_id, Named::Id(org_id))
        .await?
        .map(|(_, access)| access)
        .unwrap_or_default())
}

/// [`access_in`] for the workspace whose public id is `public_id` (the `X-Locksmith-Org` header), with its uuid, in one
/// transaction. `None` when the user is not a member of it, the same as a workspace that does not exist.
pub async fn access_by_public_id(
    state: &AppState,
    user_id: Uuid,
    public_id: String,
) -> Result<Option<(Uuid, WorkspaceAccess)>, ApiError> {
    access_to(state, user_id, Named::Public(public_id)).await
}

/// How a request names a workspace.
enum Named {
    Id(Uuid),
    Public(String),
}

async fn access_to(
    state: &AppState,
    user_id: Uuid,
    named: Named,
) -> Result<Option<(Uuid, WorkspaceAccess)>, ApiError> {
    type Row = (Uuid, String, bool, bool, bool, bool, bool);
    let (id, public) = match named {
        Named::Id(id) => (Some(id), None),
        Named::Public(public) => (None, Some(public)),
    };
    let db = state.db();
    let row: Option<Row> = db
        .without_org(move |c| {
            Box::pin(async move {
                sql::query(
                    "SELECT set_config('app.login_user', $1, true), set_config('app.account_user', $1, true)",
                )
                .bind(user_id.to_string())
                .execute(&mut *c)
                .await?;
                let row = sql::query_as(
                    "SELECT o.id, m.role, o.allow_password, o.allow_google, o.allow_github, o.require_email_code, \
                       m.role = 'member' AND EXISTS (SELECT 1 FROM member_roles r \
                         WHERE r.org_id = m.org_id AND r.user_id = m.user_id) \
                     FROM memberships m JOIN orgs o ON o.id = m.org_id JOIN users u ON u.id = m.user_id \
                     WHERE (o.id = $1 OR o.public_id = $3) AND m.user_id = $2 AND o.deleted_at IS NULL \
                       AND u.suspended_at IS NULL",
                )
                .bind(id)
                .bind(user_id)
                .bind(public)
                .fetch_optional(c)
                .await?;
                Ok::<_, ApiError>(row)
            })
        })
        .await?;
    let Some((org_id, role, allow_password, allow_google, allow_github, require_email_code, more)) =
        row
    else {
        return Ok(None);
    };
    let held = if more {
        let roles = state.roles().clone();
        db.with_org(org_id, move |c| {
            Box::pin(async move { roles.held(c, org_id, user_id).await })
        })
        .await?
    } else {
        Held::NONE
    };
    let access = WorkspaceAccess {
        role: OrgRole::parse(&role),
        held,
        rules: SignInRules {
            allow_password,
            allow_google,
            allow_github,
            require_email_code,
        },
    };
    Ok(Some((org_id, access)))
}

/// A workspace `user_id` is a member of, for a request that names none when the one they last opened is gone: the
/// oldest membership in a workspace that is not deleted. `None` when they are in none (decision WA-2).
pub async fn any_workspace(db: &Database, user_id: Uuid) -> Result<Option<Uuid>, ApiError> {
    db.without_org(move |c| {
        Box::pin(async move {
            sql::query("SELECT set_config('app.login_user', $1, true)")
                .bind(user_id.to_string())
                .execute(&mut *c)
                .await?;
            let id = sql::query_scalar(
                "SELECT m.org_id FROM memberships m JOIN orgs o ON o.id = m.org_id \
                 WHERE m.user_id = $1 AND o.deleted_at IS NULL ORDER BY m.created_at, m.id LIMIT 1",
            )
            .bind(user_id)
            .fetch_optional(c)
            .await?;
            Ok(id)
        })
    })
    .await
}

/// Remember `org_id` as the workspace `user_id` last opened (`users.last_org_id`): a request that names no workspace
/// acts in it. Best effort: a failure only means the next such request picks another workspace of theirs.
pub async fn remember_last_org(db: &Database, user_id: Uuid, org_id: Uuid) {
    let result = db
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query("UPDATE users SET last_org_id = $2 WHERE id = $1")
                    .bind(user_id)
                    .bind(org_id)
                    .execute(c)
                    .await?;
                Ok::<_, ApiError>(())
            })
        })
        .await;
    if let Err(e) = result {
        tracing::warn!(
            org_id = %org_id,
            user_id = %user_id,
            error.type = e.error_type(),
            error.source = e.source_line(),
            "could not remember the last workspace"
        );
    }
}

/// Ledger a refusal for an identity that already has a user, in that user's account log. An
/// identity with no user has no account to write to and gets no row at all. Best effort: the
/// refusal stands whether or not the event could be written.
async fn record_unverified(db: &Database, identity: &HumanIdentity) {
    let issuer = identity.issuer.clone();
    let subject = identity.subject.clone();
    let result = db
        .with_login(&identity.issuer, &identity.subject, None, move |c| {
            Box::pin(async move {
                let Some(Found { user_id, .. }) = find(c, &issuer, &subject).await? else {
                    return Ok::<_, ApiError>(());
                };
                bind_account(c, user_id).await?;
                let event = audit::auth_verify_failed(
                    user_id,
                    &issuer,
                    ls_audit::Code::new("email_unverified"),
                );
                audit::append_account(c, user_id, &event).await?;
                Ok(())
            })
        })
        .await;
    if let Err(e) = result {
        tracing::warn!(
            error.type = e.error_type(),
            error.source = e.source_line(),
            "could not record auth.verify_failed"
        );
    }
}

/// The user an identity belongs to, and what is stored about the identity itself.
struct Found {
    user_id: Uuid,
    /// The workspace a request that names none acts in: the last one opened.
    org_id: Option<Uuid>,
    /// The user's email (their first identity's).
    email: Option<String>,
    email_code_on: bool,
    /// The identity is the user's first one (`users.issuer, users.subject`), whose email is the user's.
    first: bool,
    identity_email: Option<String>,
    provider: Option<String>,
    erase_after: Option<OffsetDateTime>,
    suspended: bool,
}

/// A [`find`] row: user id, default workspace, user email, email code on, first identity, identity email, provider,
/// when the account is erased, whether it is suspended.
type FoundRow = (
    Uuid,
    Option<Uuid>,
    Option<String>,
    bool,
    bool,
    Option<String>,
    Option<String>,
    Option<OffsetDateTime>,
    bool,
);

async fn find(
    c: &mut sql::PgConnection,
    issuer: &str,
    subject: &str,
) -> sql::Result<Option<Found>> {
    let row: Option<FoundRow> = sql::query_as(
        "SELECT u.id, u.last_org_id, u.email, u.email_code_on, \
                (u.issuer = i.issuer AND u.subject = i.subject), \
                i.email, i.provider, u.erase_after, u.suspended_at IS NOT NULL \
           FROM user_identities i JOIN users u ON u.id = i.user_id \
          WHERE i.issuer = $1 AND i.subject = $2",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(c)
    .await?;
    Ok(row.map(
        |(
            user_id,
            org_id,
            email,
            email_code_on,
            first,
            identity_email,
            provider,
            erase_after,
            suspended,
        )| {
            Found {
                user_id,
                org_id,
                email,
                email_code_on,
                first,
                identity_email,
                provider,
                erase_after,
                suspended,
            }
        },
    ))
}

/// How an identity signed in, as stored in `user_identities.provider`: `password`, or the brokered provider's name in
/// lower case (`google`, `github`, a connection's name).
fn provider_name(provider: &crate::auth::human::LoginProvider) -> String {
    match provider {
        crate::auth::human::LoginProvider::Password => "password".to_owned(),
        crate::auth::human::LoginProvider::Federated(p) => p.trim().to_lowercase(),
    }
}

/// The identity being resolved: its key, its email claim and whether the issuer verified it.
#[derive(Clone, Copy)]
struct Login<'a> {
    issuer: &'a str,
    subject: &'a str,
    email: Option<&'a str>,
    verified: bool,
    /// A new identity may be added to an existing user with the same verified email.
    link_by_email: bool,
    /// How it signed in ([`provider_name`]).
    provider: &'a str,
}

/// The installed policy and the identity it is asked about, for an identity it kept from linking by email.
struct Vouching {
    policy: Arc<dyn SignInPolicy>,
    identity: HumanIdentity,
    /// Applies an accepted invite's groups and project roles.
    access: Arc<dyn ProjectAccessSource>,
}

impl Vouching {
    /// What the policy vouches for in the install's workspace, leaving the transaction bound to it. Nothing when the
    /// install has no workspace yet.
    async fn in_workspace(&self, c: &mut sql::PgConnection) -> Result<Admit, ApiError> {
        let Some(workspace) = crate::install::workspace_in(c).await? else {
            return Ok(Admit::default());
        };
        bind_org(c, workspace).await?;
        self.policy.admits(c, &self.identity, workspace).await
    }
}

async fn resolve_in_tx(
    c: &mut sql::PgConnection,
    login: Login<'_>,
    admission: Admission,
    vouching: &Vouching,
) -> Result<ResolvedUser, ApiError> {
    let Login {
        issuer,
        subject,
        email,
        verified,
        link_by_email,
        provider,
    } = login;
    if let Some(found) = find(c, issuer, subject).await? {
        return known(c, found, login).await;
    }
    // A new identity with an unverified email gets in only with a setup or invite link.
    if !verified && !matches!(admission, Admission::Setup | Admission::InviteLink(_)) {
        return Err(match admission {
            Admission::Open => ApiError::email_verification_required(),
            _ => ApiError::not_invited(),
        });
    }
    if email.is_none() && admission != Admission::Open {
        return Err(ApiError::not_invited());
    }

    // Serialise first sign-ins of one identity: the loser waits here, then finds the winner's
    // committed row. The unique `(issuer, subject)` key is the backstop (a violation is a `409`).
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("user:{}:{issuer}{subject}", issuer.len()))
        .execute(&mut *c)
        .await?;
    if let Some(found) = find(c, issuer, subject).await? {
        return known(c, found, login).await;
    }

    // Link by verified email: the identity becomes another way for the existing user with that address to sign in.
    if let Some(email) = email.filter(|_| verified && link_by_email)
        && let Some(user) = link(c, login, email).await?
    {
        return Ok(user);
    }

    // One kind of workspace (decision WA-2): a user who signs up on their own gets a first workspace, named after them;
    // one who arrives by invite, or through a workspace's single sign-on, joins that workspace and gets none. A
    // self-hosted install has one workspace, so nobody there gets one of their own.
    let first_workspace = match (admission, email) {
        (Admission::Open, _) if !link_by_email => false,
        (Admission::Open, Some(email)) => !has_open_invite(c, email).await?,
        (Admission::Open, None) => true,
        _ => false,
    };
    let org_id = first_workspace.then(Uuid::now_v7);
    if let Some(org_id) = org_id {
        bind_org(c, org_id).await?;
        sql::query("INSERT INTO orgs (id, name) VALUES ($1, $2)")
            .bind(org_id)
            .bind(first_workspace_name(email))
            .execute(&mut *c)
            .await?;
    }
    let user_id: Uuid = sql::query_scalar(
        "INSERT INTO users (issuer, subject, email, email_verified, last_org_id, links_by_email) \
         VALUES ($1, $2, $3, true, $4, $5) RETURNING id",
    )
    .bind(issuer)
    .bind(subject)
    .bind(email)
    .bind(org_id)
    .bind(link_by_email)
    .fetch_one(&mut *c)
    .await?;
    // The `users_first_identity` trigger added the identity; say how it signed in.
    sql::query("UPDATE user_identities SET provider = $3 WHERE issuer = $1 AND subject = $2")
        .bind(issuer)
        .bind(subject)
        .bind(provider)
        .execute(&mut *c)
        .await?;
    if let Some(org_id) = org_id {
        // The user created this workspace (migration 0120): it counts toward the workspaces they may create.
        sql::query("UPDATE orgs SET created_by = $1 WHERE id = $2")
            .bind(user_id)
            .bind(org_id)
            .execute(&mut *c)
            .await?;
        sql::query("INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner')")
            .bind(org_id)
            .bind(user_id)
            .execute(&mut *c)
            .await?;
        audit::append(c, org_id, &audit::org_created(user_id, org_id)).await?;
    }
    // Invite-only: the first sign-in accepts the open invite for this address, or nothing above
    // is kept (the error rolls the transaction back). A linked identity was added to an existing
    // user above, who was admitted already.
    // An identity whose email the policy would not link by is trusted with an invite sent to that address only when
    // the policy vouches for it in the workspace (its own connection); and it gets in without one when the policy
    // makes it a member itself (just-in-time, or a person the company's directory added).
    {
        let admit = match (admission, email) {
            (Admission::Invited | Admission::InviteLink(_), Some(_)) if !link_by_email => {
                vouching.in_workspace(c).await?
            }
            _ => Admit {
                invite: true,
                member: false,
            },
        };
        let invited = match (admission, email) {
            _ if !admit.invite => false,
            (Admission::Invited, Some(email)) => {
                accept_install_invite(c, user_id, email, &*vouching.access).await?
            }
            (Admission::InviteLink(hash), Some(email)) => {
                accept_invite_link(c, user_id, email, hash, &*vouching.access).await?
            }
            _ => true,
        };
        let accepted = invited || admit.member;
        if !accepted {
            return Err(match admission {
                Admission::InviteLink(_) => ApiError::not_found(),
                _ => ApiError::not_invited(),
            });
        }
    }
    Ok(ResolvedUser {
        user_id,
        org_id,
        created: true,
        linked: false,
        org_created: first_workspace,
        email_code_on: false,
        erase_after: None,
        suspended: false,
    })
}

/// Whether `email` has an open invite to any workspace (migration 0123), asked at sign-up only, with the verified
/// email of the identity signing in.
async fn has_open_invite(c: &mut sql::PgConnection, email: &str) -> sql::Result<bool> {
    sql::query_scalar("SELECT has_open_invite($1)")
        .bind(email)
        .fetch_one(c)
        .await
}

/// Add the new identity in `login` to the oldest user with the verified address `email` that links by email (one a
/// workspace's own connection vouched for on a domain it has not proved does not: migration 0069), and record it in
/// that user's account log. `None` when there is no such user.
async fn link(
    c: &mut sql::PgConnection,
    login: Login<'_>,
    email: &str,
) -> Result<Option<ResolvedUser>, ApiError> {
    /// The account the address belongs to: its id, last workspace, email code on, when it is erased, whether it is
    /// suspended.
    type Target = (Uuid, Option<Uuid>, bool, Option<OffsetDateTime>, bool);
    let target: Option<Target> = sql::query_as(
        "SELECT id, last_org_id, email_code_on, erase_after, suspended_at IS NOT NULL FROM users \
         WHERE email_verified AND links_by_email AND email_key = lower($1) \
         ORDER BY created_at, id LIMIT 1",
    )
    .bind(email)
    .fetch_optional(&mut *c)
    .await?;
    let Some((user_id, org_id, email_code_on, erase_after, suspended)) = target else {
        return Ok(None);
    };
    // A suspended account gets no new way in.
    if suspended {
        return Err(ApiError::account_suspended());
    }
    // The identity becomes the user's: it belongs to their account (migration 0122), not to any workspace.
    bind_account(c, user_id).await?;
    sql::query(
        "INSERT INTO user_identities (user_id, issuer, subject, provider, email, email_verified) \
         VALUES ($1, $2, $3, $4, $5, true)",
    )
    .bind(user_id)
    .bind(login.issuer)
    .bind(login.subject)
    .bind(login.provider)
    .bind(email)
    .execute(&mut *c)
    .await?;
    let method = crate::auth::SignInMethod::named(login.provider);
    let event = audit::auth_identity_linked(user_id, login.issuer, method);
    audit::append_account(c, user_id, &event).await?;
    Ok(Some(ResolvedUser {
        user_id,
        org_id,
        created: true,
        linked: true,
        org_created: false,
        email_code_on,
        erase_after,
        suspended,
    }))
}

/// Accept the oldest open invite for `email` to the install's workspace, as `user_id`: their
/// membership with the invited role, the invite marked accepted and `invite.accepted` in the
/// workspace's ledger, as `POST /v1/invites/accept` does. False when there is no workspace yet or
/// no open invite. Leaves the transaction bound to the workspace.
async fn accept_install_invite(
    c: &mut sql::PgConnection,
    user_id: Uuid,
    email: &str,
    access: &dyn ProjectAccessSource,
) -> Result<bool, ApiError> {
    let Some(workspace) = crate::install::workspace_in(c).await? else {
        return Ok(false);
    };
    bind_org(c, workspace).await?;
    let invite: Option<(Uuid, String, String)> = sql::query_as(
        "SELECT id, role, access::text FROM invites \
         WHERE org_id = $1 AND email = lower($2) \
           AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now() \
         ORDER BY created_at, id LIMIT 1 FOR UPDATE",
    )
    .bind(workspace)
    .bind(email)
    .fetch_optional(&mut *c)
    .await?;
    let Some((invite_id, role, given)) = invite else {
        return Ok(false);
    };
    sql::query("INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3)")
        .bind(workspace)
        .bind(user_id)
        .bind(&role)
        .execute(&mut *c)
        .await?;
    sql::query("UPDATE invites SET accepted_at = now() WHERE id = $1")
        .bind(invite_id)
        .execute(&mut *c)
        .await?;
    let role =
        ls_audit::Text::parse(&role).map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
    let event = audit::invite_accepted(user_id, workspace, invite_id, role);
    audit::append(c, workspace, &event).await?;
    give_invite_access(c, access, workspace, user_id, &given).await?;
    Ok(true)
}

/// The groups and project roles an accepted invite gives (its `access` column as text), after its membership.
async fn give_invite_access(
    c: &mut sql::PgConnection,
    source: &dyn ProjectAccessSource,
    org_id: Uuid,
    user_id: Uuid,
    given: &str,
) -> Result<(), ApiError> {
    let given: InviteAccess =
        serde_json::from_str(given).map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
    if given.is_empty() {
        return Ok(());
    }
    source.joined(c, org_id, user_id, &given).await
}

/// Accept the open invite whose token hash is `hash`, when it is for `email`: as
/// [`accept_install_invite`] does, reached through `app.invite_hash` and `app.login_user`
/// (migration 0023). False when there is no such open invite or the address differs.
async fn accept_invite_link(
    c: &mut sql::PgConnection,
    user_id: Uuid,
    email: &str,
    hash: crate::invite_token::TokenHash,
    access: &dyn ProjectAccessSource,
) -> Result<bool, ApiError> {
    sql::query(
        "SELECT set_config('app.login_user', $1, true), set_config('app.invite_hash', $2, true)",
    )
    .bind(user_id.to_string())
    .bind(hex::encode(hash))
    .execute(&mut *c)
    .await?;
    let invite: Option<(Uuid, Uuid, String, String, String)> = sql::query_as(
        "SELECT id, org_id, email, role, access::text FROM invites \
         WHERE token_hash = $1 AND accepted_at IS NULL AND revoked_at IS NULL \
           AND expires_at > now() FOR UPDATE",
    )
    .bind(hash.as_slice())
    .fetch_optional(&mut *c)
    .await?;
    let Some((invite_id, org_id, invited, role, given)) = invite else {
        return Ok(false);
    };
    if invited != email.to_lowercase() {
        return Ok(false);
    }
    // Only an invite to the install's workspace admits anyone: never one to any other org.
    if crate::install::workspace_in(c).await? != Some(org_id) {
        return Ok(false);
    }
    bind_org(c, org_id).await?;
    sql::query("INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, $3)")
        .bind(org_id)
        .bind(user_id)
        .bind(&role)
        .execute(&mut *c)
        .await?;
    sql::query("UPDATE invites SET accepted_at = now() WHERE id = $1")
        .bind(invite_id)
        .execute(&mut *c)
        .await?;
    let role =
        ls_audit::Text::parse(&role).map_err(|_| ApiError::bare(crate::problem::Kind::Internal))?;
    let event = audit::invite_accepted(user_id, org_id, invite_id, role);
    audit::append(c, org_id, &event).await?;
    give_invite_access(c, access, org_id, user_id, &given).await?;
    Ok(true)
}

/// A known identity: bind its org and keep its email claim and provider current. A token without an email claim (an
/// access token from an issuer that puts it only in the ID token) keeps the stored one: the console and agent names
/// show it ("Claude Code (dana@acme.example)"). Only the user's first identity changes the user's own email: a linked
/// one keeps its own address on its identity row.
async fn known(
    c: &mut sql::PgConnection,
    found: Found,
    login: Login<'_>,
) -> Result<ResolvedUser, ApiError> {
    let Login {
        email,
        verified,
        provider,
        ..
    } = login;
    let user = ResolvedUser {
        user_id: found.user_id,
        org_id: found.org_id,
        created: false,
        linked: false,
        org_created: false,
        email_code_on: found.email_code_on,
        erase_after: found.erase_after,
        suspended: found.suspended,
    };
    // Unverified (only reachable where links prove the email): the user signs in as the address
    // a link proved, and an unverified change of address is refused rather than taken.
    if !verified {
        let stored = if found.first {
            found.email.as_deref()
        } else {
            found.identity_email.as_deref()
        };
        let same = match (email, stored) {
            (Some(claim), Some(stored)) => claim.eq_ignore_ascii_case(stored),
            _ => false,
        };
        if !same {
            return Err(ApiError::email_verification_required());
        }
        return Ok(user);
    }
    let new_email = email.filter(|e| found.identity_email.as_deref() != Some(*e));
    let new_user_email = email.filter(|e| found.first && found.email.as_deref() != Some(*e));
    let new_provider = found.provider.as_deref() != Some(provider);
    if new_email.is_none() && new_user_email.is_none() && !new_provider {
        return Ok(user);
    }
    bind_account(c, found.user_id).await?;
    if new_user_email.is_some() {
        sql::query("UPDATE users SET email = $1, email_verified = true WHERE id = $2")
            .bind(email)
            .bind(found.user_id)
            .execute(&mut *c)
            .await?;
    }
    sql::query(
        "UPDATE user_identities SET provider = $3, email = COALESCE($4, email), \
                email_verified = email_verified OR $4 IS NOT NULL \
          WHERE issuer = $1 AND subject = $2",
    )
    .bind(login.issuer)
    .bind(login.subject)
    .bind(provider)
    .bind(new_email)
    .execute(&mut *c)
    .await?;
    Ok(user)
}

/// Turn asking for an email code at every sign-in on or off, for the signed-in user's own row
/// (the `users` policy lets a user write only their own row, signed in as it).
pub async fn set_email_code_on(
    db: &Database,
    s: &crate::auth::HumanSession,
    on: bool,
) -> Result<(), ApiError> {
    let user_id = s.user_id;
    db.with_account(user_id, move |c| {
        Box::pin(async move { Ok::<_, ApiError>(set_email_code_on_in(c, user_id, on).await?) })
    })
    .await
}

/// [`set_email_code_on`] in the caller's transaction, bound to the account.
pub(crate) async fn set_email_code_on_in(
    c: &mut sql::PgConnection,
    user_id: Uuid,
    on: bool,
) -> sql::Result<()> {
    sql::query("UPDATE users SET email_code_on = $2 WHERE id = $1")
        .bind(user_id)
        .bind(on)
        .execute(c)
        .await?;
    Ok(())
}
