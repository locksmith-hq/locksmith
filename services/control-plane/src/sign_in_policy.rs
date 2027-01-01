//! Paid sign-in rules: the seam a private build uses for single sign-on (design `sso-scim-audit-streaming.md`, E0).
//!
//! The open build has one answer ([`OpenSignIn`]): a workspace's own rules (`sign_in_gate` in [`crate::auth`]) decide
//! alone, and a new identity joins the account of an existing user with the same verified email, as it always has. A paid build installs its own [`SignInPolicy`] with
//! [`AppState::with_sign_in_policy`](crate::app::AppState::with_sign_in_policy); nothing in this repository depends on
//! it. It can:
//! - refuse linking by email for an identity a workspace's connection vouched for, so a connection never opens
//!   someone else's account ([`SignInPolicy::links_by_email`]);
//! - add or link the user as a member of the workspace whose connection they signed in through
//!   ([`SignInPolicy::signed_in`]);
//! - say whether a sign-in method is accepted and whether the workspace's email code is needed, before the open rules
//!   ([`SignInPolicy::verdict`]);
//! - refuse a workspace to a user whose request comes from a network address it does not allow
//!   ([`SignInPolicy::network_allowed`]);
//! - refuse an invite to an address the workspace's directory manages, which joins through single sign-on instead
//!   ([`SignInPolicy::invite_refusal`]);
//! - vouch for an identity it kept from linking by email: trust its address with an invite to the workspace whose
//!   connection it signed in through, and let it into an install that admits invited users only when the policy
//!   makes it a member itself, just-in-time or from the company's directory ([`SignInPolicy::admits`]);
//! - hear of a sign-in that was refused while its user was looked for, so the workspace's admins can see why
//!   ([`SignInPolicy::refused`]);
//! - take a sign-in that only tries a connection nobody uses yet, which then signs nobody in
//!   ([`SignInPolicy::only_tests`], [`SignInPolicy::test_failed`]);
//! - name the workspace whose own connection this sign-in came through, so a console opens it first
//!   ([`SignInPolicy::connection_workspace`]).
//!
//! Whatever the policy, a workspace's gates (`verdict` and the open rules) judge the identity used for this sign-in,
//! never another identity of the same user: a person who also has a Google identity still needs the workspace's
//! single sign-on to get into a workspace that requires it.
//!
//! These run on every signed-in request, so an implementation answers from memory or one indexed query. A policy
//! decides sign-in only: unlock, export, read and write are never gated by a plan.

use std::borrow::Cow;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use uuid::Uuid;

use crate::app::AppState;
use crate::auth::human::{HumanIdentity, LoginProvider};
use crate::db::Database;
use crate::db::sql::PgConnection;
use crate::notify::told;
use crate::problem::{ApiError, Kind};
use crate::users::{self, Admission, ResolvedUser};

pub type PolicyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + Send + 'a>>;

/// A policy's say over one sign-in to one workspace. `None` leaves the question to the workspace's open rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignInVerdict {
    /// `Some(true)`: the method is accepted whatever the open rules allow (the workspace's own connection, or an
    /// owner's break-glass). `Some(false)`: refused (`403 sign-in-method-not-allowed`, naming what the open rules
    /// allow).
    pub method: Option<bool>,
    /// `Some(false)`: the workspace's email code is not asked for this sign-in (its own connection, whose identity
    /// provider owns the second step). `Some(true)`: asked even if the workspace does not require it. The user's own
    /// "ask me every sign-in" setting applies either way.
    pub email_code: Option<bool>,
}

/// What a policy vouches for about an identity it kept from linking by email ([`SignInPolicy::links_by_email`]
/// answered `false`), in one workspace. The default vouches for nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Admit {
    /// The identity signed in through the workspace's own connection and its address belongs there, so it may accept
    /// an invite to that address in the workspace: at its first sign-in on a self-hosted install, or with the link
    /// (`POST /v1/invites/accept`). Without it, an identity the policy kept from linking by email is never trusted
    /// with an invite sent to its address.
    pub invite: bool,
    /// The policy makes the identity a member of the workspace itself, at [`SignInPolicy::signed_in`] (just-in-time
    /// members, or a person the company's directory added), so an install that admits invited users only lets it in
    /// without an invite. Say so only when `signed_in` will add the membership: an identity let in here that ends up
    /// in no workspace is refused on its next request as not invited, with a user row of its own. With `invite` too
    /// and an open invite, the invite is accepted first (its membership, with the invited role, is in before
    /// `signed_in` runs), so `signed_in` must leave a membership that already exists as it is
    /// (`ON CONFLICT (org_id, user_id) DO NOTHING`).
    pub member: bool,
}

/// Where paid sign-in rules come from.
pub trait SignInPolicy: Send + Sync {
    /// Whether a **new** identity may join the account of an existing user with the same verified email.
    /// Asked on every signed-in request (it only matters the first time an identity is seen), so answer from the
    /// token where possible: an identity no connection vouched for keeps the open answer, `true`.
    fn links_by_email<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(true) })
    }

    /// Whether the policy vouches for the email of an identity its issuer did not mark verified. A brokering issuer
    /// passes on what the company's identity provider says, and some never say it (SAML, some OIDC providers), so a
    /// paid build may vouch for an address on a domain the connection's workspace proved. Asked on every signed-in
    /// request whose identity has an unverified email, before the user is resolved, so answer from the token
    /// where possible. A vouched identity is treated as verified from then on (linking, invites, the user row). The
    /// open build vouches for none: `false`.
    fn vouches_email<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Whether this sign-in only tries a connection that is not in use yet. It then signs nobody in: it is refused
    /// (`403` sign-in-test) before anyone looks for a user, makes none, joins nothing, and starts no session. The policy
    /// writes down what came back while it answers. Asked first, on every signed-in request, so answer from the token
    /// where possible. `false` in the open build.
    fn only_tests<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// The issuer sent a browser back without a sign-in, from `provider` (the issuer's name for it, as the console asked for
    /// it), saying `why`: its own text, or nothing. Whether that was a test of a connection that is not in use yet; the
    /// policy writes the reason down for whoever is testing it. Nobody is signed in here, so the policy believes neither
    /// argument: only the browser that started the sign-in gets this far, and it chose the provider. `false` in the open
    /// build.
    fn test_failed<'a>(
        &'a self,
        _db: &'a Database,
        _provider: &'a str,
        _why: Option<&'a str>,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// Runs once the user is resolved, before a workspace is chosen (just-in-time members, linking a member the
    /// directory added).
    fn signed_in<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
        _user: &'a ResolvedUser,
    ) -> PolicyFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// Told of a sign-in that was refused (`why`, a `4xx`) while its user was looked for, such as an address nobody
    /// verified or full seats, which [`SignInPolicy::signed_in`] never hears of. The identity may have a user all the same:
    /// one whose token says the address is not verified any more is refused before they are looked up. A suspended
    /// account is not told of: that is between the account and us. Every request of that sign-in comes here again. The
    /// refusal stands whatever this answers.
    fn refused<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
        _why: &'a ApiError,
    ) -> PolicyFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    /// The policy's say over this sign-in to `org_id`, asked before the workspace's open rules.
    fn verdict<'a>(
        &'a self,
        _db: &'a Database,
        _identity: &'a HumanIdentity,
        _user: &'a ResolvedUser,
        _org_id: Uuid,
    ) -> PolicyFuture<'a, SignInVerdict> {
        Box::pin(async { Ok(SignInVerdict::default()) })
    }

    /// Whether `user_id` may act in `org_id` from `ip`, the address the request came from (`None` when nothing names
    /// it): a workspace's IP allowlist. Asked on every request of a signed-in user bound to a workspace and every call
    /// of an app they authorized, after their membership and the sign-in rules, whatever the request does: it is the
    /// workspace's own rule about where it opens, not a plan's. Never asked for agents, which have an allow-list of
    /// their own on their access key, nor for service tokens. `true` in the open build.
    fn network_allowed<'a>(
        &'a self,
        _db: &'a Database,
        _org_id: Uuid,
        _user_id: Uuid,
        _ip: Option<IpAddr>,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(true) })
    }

    /// Why an invite to `email` (lower case) may not be made or accepted in `org_id`, or `None` to allow it. Asked
    /// inside the transaction, bound to `org_id`, after the open checks, both when the invite is made and when
    /// `POST /v1/invites/accept` takes it, so an invite made before the address became managed is refused too. A
    /// refusal is a `409` with this text. A self-hosted install also accepts an invite at its person's first sign-in,
    /// which does not ask: a paid build that starts managing an address revokes its open invites.
    fn invite_refusal<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _org_id: Uuid,
        _email: &'a str,
    ) -> PolicyFuture<'a, Option<String>> {
        Box::pin(async { Ok(None) })
    }

    /// Whether the person an invite to `email` (lower case) in `org_id` is for may only sign in with the workspace's
    /// single sign-on, so the invite page offers only that and no account by password or email code
    /// (`POST /v1/invites/preview`, `sign_in`). Asked inside a transaction bound to `org_id`. `false` in the open
    /// build. A hint for the page only: sign-in itself is still decided by [`SignInPolicy::verdict`].
    fn invite_needs_single_sign_on<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _org_id: Uuid,
        _email: &'a str,
    ) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// What the policy vouches for about `identity` in `org_id` ([`Admit`]). Asked only for an identity
    /// [`SignInPolicy::links_by_email`] refused, so never in the open build, inside a transaction bound to `org_id`:
    /// - on a self-hosted install, at a new identity's first sign-in, for the install's workspace (`invite` and
    ///   `member`), after its user row is written and before the transaction commits;
    /// - on any install, by `POST /v1/invites/accept` for the invite's workspace (only `invite` is read).
    fn admits<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _identity: &'a HumanIdentity,
        _org_id: Uuid,
    ) -> PolicyFuture<'a, Admit> {
        Box::pin(async { Ok(Admit::default()) })
    }

    /// Whether a company manages this user's account (its directory added them, or they sign in only through its single
    /// sign-on), so the company removes it and the user cannot delete it themselves (`/v1/me/deletion`). `false` in the
    /// open build.
    fn manages_account<'a>(&'a self, _db: &'a Database, _user_id: Uuid) -> PolicyFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    /// The workspace whose own single sign-on connection this sign-in came through (`provider` is how the person
    /// signed in for this token), or `None`. `GET /v1/me` reports it (`single_sign_on_workspace`), and a console then
    /// opens that workspace first (owner, 2026-12-19; every workspace shows since slice W4). Display only: it
    /// grants nothing. Asked on `GET /v1/me`, so answer with one indexed query. `None` in the open build.
    fn connection_workspace<'a>(
        &'a self,
        _db: &'a Database,
        _provider: &'a LoginProvider,
    ) -> PolicyFuture<'a, Option<Uuid>> {
        Box::pin(async { Ok(None) })
    }
}

/// The open build: no connections, the workspace's own rules decide.
#[derive(Debug, Default)]
pub struct OpenSignIn;

impl SignInPolicy for OpenSignIn {}

/// `identity` as the sign-in policy sees it: with its email marked verified when the issuer did not, but the policy
/// vouches for it ([`SignInPolicy::vouches_email`]). Every path that hands a signed-in identity to the policy goes
/// through this ([`resolve`], `POST /v1/invites/accept`).
pub async fn vouched<'a>(
    state: &AppState,
    identity: &'a HumanIdentity,
) -> Result<Cow<'a, HumanIdentity>, ApiError> {
    if identity.email_verified
        || identity.email.is_none()
        || !state
            .sign_in_policy()
            .vouches_email(state.db(), identity)
            .await?
    {
        return Ok(Cow::Borrowed(identity));
    }
    Ok(Cow::Owned(HumanIdentity {
        email_verified: true,
        ..identity.clone()
    }))
}

/// Find or create the user for `identity` as [`users::resolve_with`] does, asking the installed policy whether a new
/// identity may link by email and what it vouches for, then letting it act on the sign-in.
///
/// A user who asked to delete their account is refused (`403` account-deletion-pending) here, where every sign-in
/// passes; only undoing it uses [`resolve_leaving`].
pub async fn resolve(
    state: &AppState,
    identity: &HumanIdentity,
    admission: Admission,
) -> Result<ResolvedUser, ApiError> {
    let user = resolve_leaving(state, identity, admission).await?;
    if user.erase_after.is_some() {
        return Err(ApiError::account_deletion_pending());
    }
    Ok(user)
}

/// [`resolve`], letting in a user whose account waits to be deleted (`erase_after` is set). A suspended account is
/// refused here (`403` account-suspended), so its user cannot undo its deletion either.
pub async fn resolve_leaving(
    state: &AppState,
    identity: &HumanIdentity,
    admission: Admission,
) -> Result<ResolvedUser, ApiError> {
    let policy: Arc<dyn SignInPolicy> = state.sign_in_policy();
    if policy.only_tests(state.db(), identity).await? {
        return Err(ApiError::sign_in_test());
    }
    let vouched = vouched(state, identity).await?;
    let identity = vouched.as_ref();
    let user = match users::resolve_linking(
        state.db(),
        identity,
        admission,
        policy.clone(),
        state.project_access(),
    )
    .await
    {
        Ok(user) => user,
        Err(why) => {
            if why.kind.status().is_client_error()
                && why.kind != Kind::AccountSuspended
                && let Err(e) = policy.refused(state.db(), identity, &why).await
            {
                tracing::warn!(error.type = e.error_type(), error.source = e.source_line(), "refused sign-in not recorded");
            }
            return Err(why);
        }
    };
    if user.suspended {
        return Err(ApiError::account_suspended());
    }
    // Someone on their way out joins nothing.
    if user.erase_after.is_none() {
        policy.signed_in(state.db(), identity, &user).await?;
    }
    // Someone who signed up on their own, and not one who was invited, hears how to start.
    if user.org_created
        && state.welcomes()
        && let Some(to) = identity.email.as_deref()
    {
        let mail = told::welcome_mail(state.emailed_console_url());
        told::send(state, mail.to(to, format!("welcome-{}", user.user_id))).await;
    }
    // A new way into the account must not go unnoticed: tell the person at the address it was linked by.
    if user.linked
        && let (Some(mailer), Some(to)) = (state.mailer(), identity.email.as_deref())
        && let Err(e) = mailer
            .send(&linked_mail(&identity.login_provider).to(
                to,
                format!("identity-linked-{}-{}", user.user_id, Uuid::now_v7()),
            ))
            .await
    {
        tracing::warn!(user_id = %user.user_id, error.type = e.code.as_str(), "sign-in method added email not sent");
    }
    Ok(user)
}

const LINKED_FOOTER: &str = "Locksmith sent this because a new way to sign in was added to the account of this address. \
                             If it was not you, change the password of that sign-in service and tell your workspace \
                             admin.";

/// The email that tells a user a new way to sign in was added to their account.
pub(crate) fn linked_mail(
    provider: &crate::auth::human::LoginProvider,
) -> crate::notify::email::Message {
    use crate::auth::SignInMethod;
    let how = match SignInMethod::of(provider) {
        SignInMethod::Password => "email and password",
        SignInMethod::Google => "Google",
        SignInMethod::Github => "GitHub",
        SignInMethod::Other => "another sign-in service",
    };
    crate::notify::email::Message::account(
        "Sign-in method added",
        &format!("You can now sign in to Locksmith with {how}"),
        &format!(
            "Someone signed in with {how} using this email address, so it was added as a way into your Locksmith \
             account. Your workspaces, settings and two-factor authentication (2FA) stay as they are."
        ),
        LINKED_FOOTER,
    )
}
