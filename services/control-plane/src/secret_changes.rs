//! Changes to secrets that wait for approval (roadmap `docs/design/secret-change-approvals.md`,
//! migration 0146).
//!
//! An environment with `require_approval` on keeps a new value, a restore of an older version, a rename and a delete
//! here instead of applying it. The caller gets `403 approval-required` with the change's id, so a client that knows
//! nothing of approvals stops instead of believing that its value is live. Who decides, and whether a user may decide a
//! change of their own, is for the caller of [`approve`] and [`close_open`] to check. Approving applies the change in the
//! asker's name, and only while the asker may still make it.
//!
//! This build reads the setting, holds the changes and lets a workspace owner or admin turn the setting off
//! ([`turn_off`]), on any plan. Turning it on, who may decide, the list and the routes are a private build's: it checks
//! the caller and then calls [`set`], [`approve`] or [`close_open`].
//!
//! A held value stays sealed the way the browser sealed it, for the version number it was sealed for: nobody who
//! decides sees it, and a secret has one open change at most. A change whose secret moved on since it was asked for
//! ([`overtaken`]) is `outdated` and has to be asked for again. The sealed value is dropped as soon as the change is decided (a database trigger).

use ls_audit::{Actor, Code};
use serde::Serialize;
use uuid::Uuid;

use crate::api::{gateway_bindings, secrets, versions};
use crate::app::AppState;
use crate::audit;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::authz::roles::Held as HeldPermissions;
use crate::db::sql::{self, PgConnection, Row};
use crate::policy;
use crate::problem::{ApiError, Kind as Problem};
use crate::project_access::{Access, ProjectRole};
use crate::service_catalog;
use crate::version_restore::ResealError;

/// The secret a change is about.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Uuid,
}

/// A change to hold.
// No `Debug`: a value's sealed bytes have no place in a log.
pub(crate) enum Ask {
    Value {
        version: i32,
        ciphertext: Vec<u8>,
        wrapped_dek: Vec<u8>,
        key_id: String,
        service: Option<&'static str>,
        client_ref: Option<String>,
    },
    Restore {
        from: i32,
        to: i32,
    },
    Rename {
        name: String,
        description: Option<String>,
    },
    Delete,
}

impl Ask {
    fn kind(&self) -> ChangeKind {
        match self {
            Ask::Value { .. } => ChangeKind::Value,
            Ask::Restore { .. } => ChangeKind::Restore,
            Ask::Rename { .. } => ChangeKind::Rename,
            Ask::Delete => ChangeKind::Delete,
        }
    }
}

/// What became of a write: done, or held. A held one must be committed, so it leaves the transaction as an `Ok` and
/// becomes the caller's `403` after it ([`Self::or_refuse`]).
pub(crate) enum Written<T> {
    Done(T),
    /// The open change's public id.
    Held(String),
}

impl<T> Written<T> {
    #[track_caller]
    pub(crate) fn or_refuse(self) -> Result<T, ApiError> {
        match self {
            Written::Done(v) => Ok(v),
            Written::Held(id) => Err(ApiError::approval_required(id)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// A new value (the first one too).
    Value,
    /// An older version's value, brought back as the newest version.
    Restore,
    Rename,
    Delete,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Restore => "restore",
            Self::Rename => "rename",
            Self::Delete => "delete",
        }
    }

    pub fn parse(s: &str) -> Result<Self, sql::Error> {
        [Self::Value, Self::Restore, Self::Rename, Self::Delete]
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| sql::Error::Decode("unknown kind of secret change".into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeState {
    Open,
    /// Approved and applied.
    Approved,
    Denied,
    /// The user who asked took it back, or replaced it with a newer one.
    Withdrawn,
    /// Nobody decided it within a week.
    Expired,
    /// The secret changed meanwhile, or is gone: it has to be saved again.
    Outdated,
}

impl ChangeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Withdrawn => "withdrawn",
            Self::Expired => "expired",
            Self::Outdated => "outdated",
        }
    }

    pub fn parse(s: &str) -> Result<Self, sql::Error> {
        [
            Self::Open,
            Self::Approved,
            Self::Denied,
            Self::Withdrawn,
            Self::Expired,
            Self::Outdated,
        ]
        .into_iter()
        .find(|k| k.as_str() == s)
        .ok_or_else(|| sql::Error::Decode("unknown state of a secret change".into()))
    }
}

/// Whether changes to the environment's secrets wait for approval.
pub(crate) async fn required(c: &mut PgConnection, environment_id: Uuid) -> Result<bool, ApiError> {
    let on: Option<bool> =
        sql::query_scalar("SELECT require_approval FROM environments WHERE id = $1")
            .bind(environment_id)
            .fetch_optional(c)
            .await?;
    Ok(on.unwrap_or(false))
}

/// `409` while any environment of the project (or the one named) asks for approval: what would change or remove its
/// secrets in bulk needs the setting turned off first, which the ledger records.
pub(crate) async fn refuse_in_bulk(
    c: &mut PgConnection,
    project_id: Uuid,
    environment_id: Option<Uuid>,
    what: &'static str,
) -> Result<(), ApiError> {
    let on: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environments WHERE project_id = $1 AND ($2::uuid IS NULL OR id = $2) \
         AND require_approval)",
    )
    .bind(project_id)
    .bind(environment_id)
    .fetch_one(c)
    .await?;
    if on {
        return Err(ApiError::conflict(what));
    }
    Ok(())
}

/// The version number the secret's next version gets. The caller holds the secret's row lock.
async fn next_version(c: &mut PgConnection, secret_id: Uuid) -> Result<i32, ApiError> {
    Ok(sql::query_scalar(
        "SELECT COALESCE(max(version), 0) + 1 FROM secret_versions WHERE secret_id = $1",
    )
    .bind(secret_id)
    .fetch_one(c)
    .await?)
}

/// Close an open change and write what became of it to the ledger.
async fn close(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Actor,
    change_id: Uuid,
    state: ChangeState,
    note: &str,
) -> Result<(), ApiError> {
    let decided_by = match (state, by) {
        (ChangeState::Approved | ChangeState::Denied, Actor::User(user)) => Some(user),
        _ => None,
    };
    let row: Option<(Uuid, String)> = sql::query_as(
        "UPDATE secret_changes SET state = $2, decided_by = $3, decided_at = now(), decision_note = $4 \
         WHERE id = $1 AND state = 'open' RETURNING secret_id, kind",
    )
    .bind(change_id)
    .bind(state.as_str())
    .bind(decided_by)
    .bind(note)
    .fetch_optional(&mut *c)
    .await?;
    let Some((secret_id, kind)) = row else {
        return Err(already_decided());
    };
    let kind = ChangeKind::parse(&kind)?;
    let event = audit::secret_change_decided(
        by,
        secret_id,
        change_id,
        Code::new(kind.as_str()),
        Code::new(state.as_str()),
    );
    audit::append(c, org_id, &event).await?;
    Ok(())
}

/// Take back every open change `user` asked for in the bound workspace: they are leaving it.
pub(crate) async fn withdraw_all_of(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
) -> Result<(), ApiError> {
    let open: Vec<Uuid> = sql::query_scalar(
        "SELECT id FROM secret_changes WHERE org_id = $1 AND requested_by = $2 AND state = 'open' \
         ORDER BY id FOR UPDATE",
    )
    .bind(org_id)
    .bind(user)
    .fetch_all(&mut *c)
    .await?;
    for id in open {
        close(c, org_id, Actor::User(user), id, ChangeState::Withdrawn, "").await?;
    }
    Ok(())
}

/// Close the secret's open change, if it has one: the secret is being deleted.
pub(crate) async fn close_for_deleted(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Actor,
    secret_id: Uuid,
) -> Result<(), ApiError> {
    let open: Option<Uuid> = sql::query_scalar(
        "SELECT id FROM secret_changes WHERE secret_id = $1 AND state = 'open' FOR UPDATE",
    )
    .bind(secret_id)
    .fetch_optional(&mut *c)
    .await?;
    match open {
        Some(id) => close(c, org_id, by, id, ChangeState::Outdated, "").await,
        None => Ok(()),
    }
}

/// Who asked for a change. Their rights are checked again when it is approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker {
    User(Uuid),
    ServiceAccount(Uuid),
    /// The dev-only service (dev auth on, no user).
    Dev,
}

impl Asker {
    fn new(user: Option<Uuid>, account: Option<Uuid>) -> Self {
        match (user, account) {
            (Some(user), _) => Self::User(user),
            (None, Some(account)) => Self::ServiceAccount(account),
            (None, None) => Self::Dev,
        }
    }

    pub(crate) fn of(org: &OrgBinding) -> Self {
        Self::new(org.user, org.held.service_account())
    }

    /// From `requested_by` and `requested_by_account`.
    pub(crate) fn from_row(row: &sql::PgRow) -> Result<Self, sql::Error> {
        Ok(Self::new(
            row.try_get("requested_by")?,
            row.try_get("requested_by_account")?,
        ))
    }

    pub(crate) fn user(self) -> Option<Uuid> {
        match self {
            Self::User(id) => Some(id),
            _ => None,
        }
    }

    pub(crate) fn account(self) -> Option<Uuid> {
        match self {
            Self::ServiceAccount(id) => Some(id),
            _ => None,
        }
    }

    pub(crate) fn actor(self) -> Actor {
        match self {
            Self::User(id) => Actor::User(id),
            Self::ServiceAccount(id) => Actor::ServiceAccount(id),
            Self::Dev => audit::DEV_AUTH_ACTOR,
        }
    }
}

/// Keep a change for approval instead of applying it, and answer its public id. The caller has checked that `org` may
/// make the change. A user's newer change replaces their open one; another user's open change is a `409` naming them.
pub(crate) async fn hold(
    c: &mut PgConnection,
    org: OrgBinding,
    at: Place,
    ask: Ask,
) -> Result<String, ApiError> {
    let asker = Asker::of(&org);
    // The secret's lock comes before its change's, here and wherever a change is decided.
    let name: String = sql::query_scalar(
        "SELECT name FROM secrets WHERE id = $1 AND project_id = $2 AND environment_id = $3 FOR UPDATE",
    )
    .bind(at.secret_id)
    .bind(at.project_id)
    .bind(at.environment_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if let Ask::Rename { name: wanted, .. } = &ask {
        let taken: bool = sql::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM secrets WHERE environment_id = $1 AND name = $2 AND id <> $3)",
        )
        .bind(at.environment_id)
        .bind(wanted)
        .bind(at.secret_id)
        .fetch_one(&mut *c)
        .await?;
        if taken {
            return Err(ApiError::conflict(
                "a secret with that name already exists in this environment",
            ));
        }
    }
    let open = sql::query(
        "SELECT x.id, x.requested_by, x.requested_by_account, x.secret_id, x.secret_name, x.kind, x.next_version, \
             x.expires_at <= now() AS expired, u.email \
         FROM secret_changes x LEFT JOIN users u ON u.id = x.requested_by \
         WHERE x.secret_id = $1 AND x.state = 'open' FOR UPDATE OF x",
    )
    .bind(at.secret_id)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(open) = open {
        let id: Uuid = open.try_get("id")?;
        let state = if open.try_get("expired")? {
            ChangeState::Expired
        } else if overtaken(c, &open, &name).await? {
            ChangeState::Outdated
        } else if Asker::from_row(&open)? == asker {
            ChangeState::Withdrawn
        } else {
            let who: Option<String> = open.try_get("email")?;
            return Err(ApiError::conflict(format!(
                "A change to this secret by {} already waits for approval. It has to be decided or withdrawn first.",
                who.as_deref().unwrap_or("a service account")
            )));
        };
        close(c, org.org_id, org.actor(), id, state, "").await?;
    }

    let kind = ask.kind();
    let next = next_version(c, at.secret_id).await?;
    let (mut version, mut from, mut service) = (None, None, None);
    let (mut ciphertext, mut wrapped_dek, mut key_id) = (None, None, None);
    let (mut new_name, mut new_description, mut client_ref) = (None, None, None);
    match ask {
        Ask::Value {
            version: v,
            ciphertext: ct,
            wrapped_dek: dek,
            key_id: key,
            service: s,
            client_ref: r,
        } => {
            version = Some(v);
            ciphertext = Some(ct);
            wrapped_dek = Some(dek);
            key_id = Some(key);
            service = s;
            client_ref = r;
        }
        Ask::Restore { from: f, to } => {
            version = Some(to);
            from = Some(f);
        }
        Ask::Rename { name, description } => {
            new_name = Some(name);
            new_description = description;
        }
        Ask::Delete => {}
    }
    let (id, public_id): (Uuid, String) = sql::query_as(
        "INSERT INTO secret_changes (org_id, project_id, environment_id, secret_id, secret_name, kind, version, \
             from_version, ciphertext, wrapped_dek, key_id, service, new_name, new_description, requested_by, \
             next_version, client_ref, requested_by_account) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18) RETURNING id, public_id",
    )
    .bind(org.org_id)
    .bind(at.project_id)
    .bind(at.environment_id)
    .bind(at.secret_id)
    .bind(name)
    .bind(kind.as_str())
    .bind(version)
    .bind(from)
    .bind(ciphertext)
    .bind(wrapped_dek)
    .bind(key_id)
    .bind(service)
    .bind(new_name)
    .bind(new_description)
    .bind(asker.user())
    .bind(next)
    .bind(client_ref)
    .bind(asker.account())
    .fetch_one(&mut *c)
    .await?;
    let event =
        audit::secret_change_requested(org.actor(), at.secret_id, id, Code::new(kind.as_str()));
    audit::append(c, org.org_id, &event).await?;
    tracing::info!(secret_id = %at.secret_id, change = kind.as_str(), "secret change waits for approval");
    Ok(public_id)
}

/// The public id of the caller's own open value change that a client named `client_ref`, while it can still be approved
/// and the environment still asks for that: once approval is turned off, a repeat is saved like any other write.
/// The caller holds the secret's lock.
pub(crate) async fn waiting(
    c: &mut PgConnection,
    org: &OrgBinding,
    secret_id: Uuid,
    client_ref: &str,
) -> Result<Option<String>, ApiError> {
    let next = next_version(c, secret_id).await?;
    Ok(sql::query_scalar(
        "SELECT public_id FROM secret_changes WHERE secret_id = $1 AND client_ref = $2 AND state = 'open' \
         AND expires_at > now() AND next_version = $3 AND requested_by IS NOT DISTINCT FROM $4 \
         AND requested_by_account IS NOT DISTINCT FROM $5 \
         AND (SELECT e.require_approval FROM environments e WHERE e.id = environment_id)",
    )
    .bind(secret_id)
    .bind(client_ref)
    .bind(next)
    .bind(org.user)
    .bind(org.held.service_account())
    .fetch_optional(c)
    .await?)
}

/// The newest value change a client named `client_ref`, by its public id, and whether a repeat would find it waiting
/// ([`waiting`]) instead of being saved.
pub(crate) async fn last_named(
    c: &mut PgConnection,
    secret_id: Uuid,
    client_ref: &str,
) -> Result<Option<(String, bool)>, ApiError> {
    let next = next_version(c, secret_id).await?;
    Ok(sql::query_as(
        "SELECT public_id, state = 'open' AND expires_at > now() AND next_version = $3 \
             AND (SELECT e.require_approval FROM environments e WHERE e.id = environment_id) FROM secret_changes \
         WHERE secret_id = $1 AND client_ref = $2 ORDER BY id DESC LIMIT 1",
    )
    .bind(secret_id)
    .bind(client_ref)
    .bind(next)
    .fetch_optional(c)
    .await?)
}

/// Closes the bound org's changes nobody decided in time, so the user who asked hears it. Run by the fan-out.
pub(crate) async fn expire_due(c: &mut PgConnection) -> Result<(), sql::Error> {
    let due: Vec<(Uuid, Uuid, Uuid, String)> = sql::query_as(
        "UPDATE secret_changes SET state = 'expired', decided_at = now() \
         WHERE state = 'open' AND expires_at <= now() RETURNING id, org_id, secret_id, kind",
    )
    .fetch_all(&mut *c)
    .await?;
    for (id, org_id, secret_id, kind) in due {
        let event = audit::secret_change_decided(
            Actor::Service(ls_audit::service::CONTROL_PLANE),
            secret_id,
            id,
            Code::new(ChangeKind::parse(&kind)?.as_str()),
            Code::new(ChangeState::Expired.as_str()),
        );
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// Turn approval off for an environment: a workspace owner or admin, on any plan. Open changes stay open and can still
/// be decided. Answers whether it was on.
pub async fn turn_off(
    c: &mut PgConnection,
    org: &OrgBinding,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<bool, ApiError> {
    set(c, org, project_id, environment_id, false).await
}

/// Set whether an environment's secret changes wait for approval, for a workspace owner or admin. Answers whether that
/// changed anything. A private build turns it on through here, after its own checks.
pub async fn set(
    c: &mut PgConnection,
    org: &OrgBinding,
    project_id: Uuid,
    environment_id: Uuid,
    on: bool,
) -> Result<bool, ApiError> {
    org.require(Permission::ProjectsAll)?;
    let was: bool = sql::query_scalar(
        "SELECT require_approval FROM environments WHERE id = $1 AND project_id = $2 FOR UPDATE",
    )
    .bind(environment_id)
    .bind(project_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(ApiError::not_found)?;
    if was == on {
        return Ok(false);
    }
    sql::query("UPDATE environments SET require_approval = $2, updated_at = now() WHERE id = $1")
        .bind(environment_id)
        .bind(on)
        .execute(&mut *c)
        .await?;
    let event =
        audit::environment_approval_set(org.actor(), org.org_id, project_id, environment_id, on);
    audit::append(c, org.org_id, &event).await?;
    Ok(true)
}

fn already_decided() -> ApiError {
    ApiError::conflict("This change was already decided, withdrawn or closed.")
}

fn outdated() -> ApiError {
    ApiError::conflict(
        "The secret changed after this was asked for, so nothing was applied. It has to be asked for again.",
    )
}

/// Whether the secret (locked, called `name` now) moved on since the change in `row` was asked for: another name for a
/// rename, another newest version for a value or a restore, either for a delete, so an old delete never removes what
/// its asker did not see.
async fn overtaken(c: &mut PgConnection, row: &sql::PgRow, name: &str) -> Result<bool, ApiError> {
    let kind = ChangeKind::parse(row.try_get("kind")?)?;
    let renamed = name != row.try_get::<&str, _>("secret_name")?;
    if kind == ChangeKind::Rename || (kind == ChangeKind::Delete && renamed) {
        return Ok(renamed);
    }
    let next: i32 = row.try_get("next_version")?;
    Ok(next != next_version(c, row.try_get("secret_id")?).await?)
}

/// The open change, not past its week, and its secret's name now (none when the secret is gone), both locked, the
/// secret first.
async fn lock_open(
    c: &mut PgConnection,
    change_id: Uuid,
) -> Result<(sql::PgRow, Option<String>), ApiError> {
    let secret_id: Uuid = sql::query_scalar("SELECT secret_id FROM secret_changes WHERE id = $1")
        .bind(change_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let name = sql::query_scalar("SELECT name FROM secrets WHERE id = $1 FOR UPDATE")
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?;
    let row = sql::query(
        "SELECT project_id, environment_id, secret_id, secret_name, next_version, kind, version, from_version, \
             ciphertext, wrapped_dek, key_id, \
             service, new_name, new_description, requested_by, requested_by_account, client_ref FROM secret_changes \
         WHERE id = $1 AND state = 'open' AND expires_at > now() FOR UPDATE",
    )
    .bind(change_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(already_decided)?;
    Ok((row, name))
}

/// How an open change is closed without being applied.
#[derive(Debug, Clone, Copy)]
pub enum Closing<'a> {
    /// `note` is what the user who asked reads, at most 500 characters.
    Denied { note: &'a str },
    /// By the user who asked.
    Withdrawn,
}

/// What an approval leaves to do after its transaction.
enum Next {
    Applied,
    Outdated,
    /// The gateway stores the restored version, and the approval with it ([`approve_restored`]).
    Restore(Uuid),
}

/// Apply an open change in the asker's name, approved by the caller with a note of at most 500 characters. The caller of
/// this function has checked that this user may decide the change, a change of their own included.
pub async fn approve(
    state: &AppState,
    org: OrgBinding,
    change_id: Uuid,
    note: &str,
) -> Result<(), ApiError> {
    let note = note.to_owned();
    let source = state.project_access();
    let reseal = state.version_reseal().cloned();
    let can_restore = reseal.is_some();
    let next = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (row, name) = lock_open(c, change_id).await?;
                let at = Place {
                    project_id: row.try_get("project_id")?,
                    environment_id: row.try_get("environment_id")?,
                    secret_id: row.try_get("secret_id")?,
                };
                let kind = ChangeKind::parse(row.try_get("kind")?)?;
                let version: Option<i32> = row.try_get("version")?;
                let outdated = match name {
                    Some(name) => overtaken(c, &row, &name).await?,
                    None => true,
                };
                if outdated {
                    close(c, org.org_id, org.actor(), change_id, ChangeState::Outdated, "").await?;
                    return Ok(Next::Outdated);
                }
                let asker = Asker::from_row(&row)?;
                asker_still_may(c, source, org.org_id, asker, at, kind).await?;
                if kind == ChangeKind::Restore {
                    if !can_restore {
                        return Err(ApiError::new(
                            Problem::Unavailable,
                            "Restoring a version needs the gateway, and this server is not connected to one.",
                        ));
                    }
                    sql::query("UPDATE secret_changes SET decision_note = $2 WHERE id = $1")
                        .bind(change_id)
                        .bind(&note)
                        .execute(&mut *c)
                        .await?;
                    let id: Uuid = sql::query_scalar(
                        "INSERT INTO version_restores (org_id, project_id, environment_id, secret_id, \
                             from_version, to_version, requested_by, change_id, approved_by, requested_by_account) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
                    )
                    .bind(org.org_id)
                    .bind(at.project_id)
                    .bind(at.environment_id)
                    .bind(at.secret_id)
                    .bind(row.try_get::<Option<i32>, _>("from_version")?)
                    .bind(version)
                    .bind(asker.user())
                    .bind(change_id)
                    .bind(org.user)
                    .bind(asker.account())
                    .fetch_one(&mut *c)
                    .await?;
                    return Ok(Next::Restore(id));
                }
                close(c, org.org_id, org.actor(), change_id, ChangeState::Approved, &note).await?;
                apply(c, org.org_id, asker, at, kind, &row).await?;
                Ok::<_, ApiError>(Next::Applied)
            })
        })
        .await?;
    match next {
        Next::Applied => {}
        Next::Outdated => return Err(outdated()),
        Next::Restore(restore_id) => {
            let Some(reseal) = reseal else {
                return Err(ApiError::bare(Problem::Internal));
            };
            if let Err(e) = reseal.reseal(org.org_id, restore_id).await {
                tracing::warn!(reason = e.reason(), "approved version restore failed");
                return Err(match e {
                    ResealError::Conflict => ApiError::conflict(
                        "The secret or the change moved on while this version was restored. Nothing was restored.",
                    ),
                    ResealError::Setup | ResealError::Unavailable => ApiError::new(
                        Problem::Unavailable,
                        "Locksmith could not restore this version. The change still waits; try again.",
                    ),
                });
            }
        }
    }
    tracing::info!("secret change approved and applied");
    Ok(())
}

/// `409` unless the user who asked could still make the change on their own: approving gives nobody access they lost.
async fn asker_still_may(
    c: &mut PgConnection,
    source: std::sync::Arc<dyn crate::project_access::ProjectAccessSource>,
    org_id: Uuid,
    asker: Asker,
    at: Place,
    kind: ChangeKind,
) -> Result<(), ApiError> {
    let lost = || {
        ApiError::conflict(
            "The one who asked for this change may no longer make it. Deny it, or give them access first.",
        )
    };
    let caller = match asker {
        Asker::User(user) => policy::person_caller(c, org_id, user).await?,
        Asker::ServiceAccount(account) => {
            crate::api_keys::account_changing_secrets(c, org_id, account).await?
        }
        Asker::Dev => return Ok(()),
    }
    .ok_or_else(lost)?;
    let access = Access::for_caller(source, caller);
    let checked = async {
        if kind == ChangeKind::Delete {
            access.require(c, at.project_id, ProjectRole::Admin).await?;
        }
        access
            .require_secret_write(c, at.project_id, at.environment_id, at.secret_id)
            .await
    }
    .await;
    checked.map_err(|e| if e.is_refusal() { lost() } else { e })
}

/// Make the change, in the asker's name. The caller holds the secret's lock and has checked the version.
async fn apply(
    c: &mut PgConnection,
    org_id: Uuid,
    asker: Asker,
    at: Place,
    kind: ChangeKind,
    row: &sql::PgRow,
) -> Result<(), ApiError> {
    let actor = asker.actor();
    match kind {
        ChangeKind::Value => {
            versions::refuse_valueless(c, at.secret_id).await?;
            versions::store(
                c,
                org_id,
                actor,
                at.secret_id,
                versions::Sealed {
                    version: row.try_get("version")?,
                    ciphertext: row.try_get("ciphertext")?,
                    wrapped_dek: row.try_get("wrapped_dek")?,
                    key_id: row.try_get("key_id")?,
                    client_ref: row.try_get("client_ref")?,
                },
            )
            .await?;
            let service: Option<String> = row.try_get("service")?;
            if let Some(service) = service.as_deref().and_then(service_catalog::by_id) {
                // Only names who made the binding: it holds no role and passes no check.
                let made_by = OrgBinding {
                    org_id,
                    role: None,
                    member: asker.user(),
                    user: asker.user(),
                    dev: false,
                    held: HeldPermissions::NONE,
                };
                gateway_bindings::bind_catalog(c, made_by, at.secret_id, service).await?;
            }
        }
        ChangeKind::Rename => {
            sql::query(
                "UPDATE secrets SET name = $2, description = COALESCE($3, description), updated_at = now() \
                 WHERE id = $1",
            )
            .bind(at.secret_id)
            .bind(row.try_get::<Option<String>, _>("new_name")?)
            .bind(row.try_get::<Option<String>, _>("new_description")?)
            .execute(&mut *c)
            .await?;
            crate::live::note_syncs_due(org_id);
        }
        ChangeKind::Delete => {
            secrets::remove(c, org_id, actor, at).await?;
        }
        // The gateway makes it: see `decide`.
        ChangeKind::Restore => return Err(ApiError::bare(Problem::Internal)),
    }
    Ok(())
}

/// The approval of a held restore, in the transaction that stores the restored version: a value is never brought back
/// without it. The caller holds the secret's lock.
pub(crate) async fn approve_restored(
    c: &mut PgConnection,
    org_id: Uuid,
    change_id: Uuid,
    approved_by: Option<Uuid>,
) -> Result<(), ApiError> {
    let note: String = sql::query_scalar(
        "SELECT decision_note FROM secret_changes WHERE id = $1 AND state = 'open' FOR UPDATE",
    )
    .bind(change_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(already_decided)?;
    let by = approved_by.map_or(audit::DEV_AUTH_ACTOR, Actor::User);
    close(c, org_id, by, change_id, ChangeState::Approved, &note).await
}

/// Close an open change without applying it: denied by the caller, or taken back. The caller has been checked.
pub async fn close_open(
    c: &mut PgConnection,
    org: &OrgBinding,
    change_id: Uuid,
    closing: Closing<'_>,
) -> Result<(), ApiError> {
    lock_open(c, change_id).await?;
    let (state, note) = match closing {
        Closing::Denied { note } => (ChangeState::Denied, note),
        Closing::Withdrawn => (ChangeState::Withdrawn, ""),
    };
    close(c, org.org_id, org.actor(), change_id, state, note).await
}
