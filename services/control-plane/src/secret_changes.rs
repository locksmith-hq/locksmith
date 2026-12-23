//! Changes to secrets that wait for another user's approval (roadmap `docs/design/secret-change-approvals.md`,
//! migration 0146).
//!
//! An environment with `require_approval` on keeps a new value, a restore of an older version, a rename and a delete
//! here instead of applying it. The caller gets `403 approval-required` with the change's id, so a client that knows
//! nothing of approvals stops instead of believing that its value is live. Another user who manages production in the
//! project decides ([`decide`]), never the one who asked. Approving applies the change in the asker's name, and only
//! while the asker may still make it.
//!
//! This build reads the setting, holds the changes and lets a workspace owner or admin turn the setting off
//! ([`turn_off`]), on any plan. Turning it on, and the routes that call [`list`], [`decide`] and [`withdraw`], are a
//! private build's.
//!
//! A held value stays sealed the way the browser sealed it, for the version number it was sealed for: nobody who
//! decides sees it, and a secret has one open change at most. A change overtaken by another version is `outdated` and
//! has to be saved again. The sealed value is dropped as soon as the change is decided (a database trigger).

use ls_audit::{Actor, Code};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::api::{gateway_bindings, secrets, utc, utc_opt, versions};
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

/// The most characters of a decision's note.
pub const MAX_NOTE: usize = 500;
/// The most changes a list returns: the newest ones.
const MAX_LISTED: i64 = 200;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SecretChangeKind)]
pub enum ChangeKind {
    /// A new value (the first one too).
    Value,
    /// An older version's value, brought back as the newest version.
    Restore,
    Rename,
    Delete,
}

impl ChangeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Restore => "restore",
            Self::Rename => "rename",
            Self::Delete => "delete",
        }
    }

    fn parse(s: &str) -> Result<Self, sql::Error> {
        [Self::Value, Self::Restore, Self::Rename, Self::Delete]
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| sql::Error::Decode("unknown kind of secret change".into()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SecretChangeState)]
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
    fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Withdrawn => "withdrawn",
            Self::Expired => "expired",
            Self::Outdated => "outdated",
        }
    }

    fn parse(s: &str) -> Result<Self, sql::Error> {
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

/// Keep a change for approval instead of applying it, and answer its public id. The caller has checked that `org` may
/// make the change. A user's newer change replaces their open one; another user's open change is a `409` naming them.
pub(crate) async fn hold(
    c: &mut PgConnection,
    org: OrgBinding,
    at: Place,
    ask: Ask,
) -> Result<String, ApiError> {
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
        "SELECT x.id, x.requested_by, x.version, x.expires_at <= now() AS expired, u.email \
         FROM secret_changes x LEFT JOIN users u ON u.id = x.requested_by \
         WHERE x.secret_id = $1 AND x.state = 'open' FOR UPDATE OF x",
    )
    .bind(at.secret_id)
    .fetch_optional(&mut *c)
    .await?;
    if let Some(open) = open {
        let id: Uuid = open.try_get("id")?;
        let version: Option<i32> = open.try_get("version")?;
        let overtaken = match version {
            Some(v) => v != next_version(c, at.secret_id).await?,
            None => false,
        };
        let state = if open.try_get("expired")? {
            ChangeState::Expired
        } else if overtaken {
            ChangeState::Outdated
        } else if open.try_get::<Option<Uuid>, _>("requested_by")? == org.user {
            ChangeState::Withdrawn
        } else {
            let who: Option<String> = open.try_get("email")?;
            return Err(ApiError::conflict(format!(
                "A change to this secret by {} already waits for approval. It has to be decided or withdrawn first.",
                who.as_deref().unwrap_or("another user")
            )));
        };
        close(c, org.org_id, org.actor(), id, state, "").await?;
    }

    let kind = ask.kind();
    let (mut version, mut from, mut service) = (None, None, None);
    let (mut ciphertext, mut wrapped_dek, mut key_id) = (None, None, None);
    let (mut new_name, mut new_description) = (None, None);
    match ask {
        Ask::Value {
            version: v,
            ciphertext: ct,
            wrapped_dek: dek,
            key_id: key,
            service: s,
        } => {
            version = Some(v);
            ciphertext = Some(ct);
            wrapped_dek = Some(dek);
            key_id = Some(key);
            service = s;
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
             from_version, ciphertext, wrapped_dek, key_id, service, new_name, new_description, requested_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id, public_id",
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
    .bind(org.user)
    .fetch_one(&mut *c)
    .await?;
    let event =
        audit::secret_change_requested(org.actor(), at.secret_id, id, Code::new(kind.as_str()));
    audit::append(c, org.org_id, &event).await?;
    tracing::info!(secret_id = %at.secret_id, change = kind.as_str(), "secret change waits for approval");
    Ok(public_id)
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

/// One change, as those who decide and the one who asked see it. Never the value, not even sealed.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretChange {
    /// The change (`chg_...` in the API).
    pub id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's name when the change was asked for.
    pub secret_name: String,
    pub kind: ChangeKind,
    /// The version a new value or a restore becomes.
    #[schema(required = true)]
    pub version: Option<i32>,
    /// The version a restore brings back.
    #[schema(required = true)]
    pub from_version: Option<i32>,
    #[schema(required = true)]
    pub new_name: Option<String>,
    pub state: ChangeState,
    #[schema(required = true)]
    pub requested_by: Option<Uuid>,
    #[schema(required = true)]
    pub requested_by_email: Option<String>,
    #[schema(required = true)]
    pub decided_by: Option<Uuid>,
    #[schema(required = true)]
    pub decided_by_email: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime, required = true)]
    pub decided_at: Option<OffsetDateTime>,
    pub decision_note: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub expires_at: OffsetDateTime,
    /// The caller may approve or deny it now.
    pub can_decide: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecretChangeList {
    pub items: Vec<SecretChange>,
}

macro_rules! view_select {
    () => {
        "SELECT x.id, x.project_id, x.environment_id, x.secret_id, x.secret_name, x.kind, x.version, \
           x.from_version, x.new_name, \
           CASE WHEN x.state = 'open' AND x.expires_at <= now() THEN 'expired' ELSE x.state END AS state, \
           x.requested_by, asker.email AS requested_by_email, x.decided_by, decider.email AS decided_by_email, \
           x.decided_at, x.decision_note, x.created_at, x.expires_at \
         FROM secret_changes x LEFT JOIN users asker ON asker.id = x.requested_by \
           LEFT JOIN users decider ON decider.id = x.decided_by "
    };
}

/// `manages`: the caller manages production in the change's project.
fn view_of(r: &sql::PgRow, org: &OrgBinding, manages: bool) -> Result<SecretChange, ApiError> {
    let state = ChangeState::parse(r.try_get("state")?)?;
    let requested_by: Option<Uuid> = r.try_get("requested_by")?;
    Ok(SecretChange {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        secret_id: r.try_get("secret_id")?,
        secret_name: r.try_get("secret_name")?,
        kind: ChangeKind::parse(r.try_get("kind")?)?,
        version: r.try_get("version")?,
        from_version: r.try_get("from_version")?,
        new_name: r.try_get("new_name")?,
        state,
        requested_by,
        requested_by_email: r.try_get("requested_by_email")?,
        decided_by: r.try_get("decided_by")?,
        decided_by_email: r.try_get("decided_by_email")?,
        decided_at: utc_opt(r, "decided_at")?,
        decision_note: r.try_get("decision_note")?,
        created_at: utc(r, "created_at")?,
        expires_at: utc(r, "expires_at")?,
        can_decide: state == ChangeState::Open && manages && requested_by != org.user,
    })
}

async fn view(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    change_id: Uuid,
) -> Result<SecretChange, ApiError> {
    let row = sql::query(concat!(view_select!(), "WHERE x.id = $1"))
        .bind(change_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let scope = access.scope(c).await?;
    let manages = policy::manages_production(&access.caller(), &scope, row.try_get("project_id")?);
    view_of(&row, org, manages)
}

/// The changes the caller asked for and those of the projects where they may decide, newest first (the last 90 days,
/// at most 200). `project` narrows them to one project.
pub async fn list(
    state: &AppState,
    org: OrgBinding,
    project: Option<Uuid>,
) -> Result<SecretChangeList, ApiError> {
    let access = state.access(org);
    let items = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let scope = access.scope(c).await?;
                let caller = access.caller();
                let everywhere = org.has(Permission::ProjectsAll);
                let managed: Vec<Uuid> = scope
                    .projects
                    .keys()
                    .copied()
                    .filter(|p| policy::manages_production(&caller, &scope, *p))
                    .collect();
                let rows = sql::query(concat!(
                    view_select!(),
                    "WHERE ($1 OR x.project_id = ANY($2) OR x.requested_by = $3) \
                       AND ($4::uuid IS NULL OR x.project_id = $4) \
                       AND x.created_at > now() - interval '90 days' \
                     ORDER BY x.created_at DESC LIMIT $5"
                ))
                .bind(everywhere)
                .bind(managed)
                .bind(org.user)
                .bind(project)
                .bind(MAX_LISTED)
                .fetch_all(&mut *c)
                .await?;
                rows.iter()
                    .map(|r| {
                        let manages =
                            policy::manages_production(&caller, &scope, r.try_get("project_id")?);
                        view_of(r, &org, manages)
                    })
                    .collect::<Result<Vec<_>, ApiError>>()
            })
        })
        .await?;
    Ok(SecretChangeList { items })
}

fn already_decided() -> ApiError {
    ApiError::conflict("This change was already decided, withdrawn or closed.")
}

fn outdated() -> ApiError {
    ApiError::conflict(
        "The secret changed after this was asked for, so nothing was applied. The change has to be saved again.",
    )
}

/// The change with its secret and itself locked, in that order, while it is open and not past its week.
async fn lock_open(c: &mut PgConnection, change_id: Uuid) -> Result<(sql::PgRow, bool), ApiError> {
    let secret_id: Uuid = sql::query_scalar("SELECT secret_id FROM secret_changes WHERE id = $1")
        .bind(change_id)
        .fetch_optional(&mut *c)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let exists: Option<i32> = sql::query_scalar("SELECT 1 FROM secrets WHERE id = $1 FOR UPDATE")
        .bind(secret_id)
        .fetch_optional(&mut *c)
        .await?;
    let row = sql::query(
        "SELECT project_id, environment_id, secret_id, kind, version, from_version, ciphertext, wrapped_dek, key_id, \
             service, new_name, new_description, requested_by FROM secret_changes \
         WHERE id = $1 AND state = 'open' AND expires_at > now() FOR UPDATE",
    )
    .bind(change_id)
    .fetch_optional(&mut *c)
    .await?
    .ok_or_else(already_decided)?;
    Ok((row, exists.is_some()))
}

/// What a decision leaves to do after its transaction.
enum Next {
    Decided,
    Outdated,
    /// The gateway stores the restored version, and the approval with it ([`approve_restored`]).
    Restore(Uuid),
}

/// Approve or deny an open change, as a user who manages production in its project and did not ask for it. Approving
/// applies it in the asker's name.
pub async fn decide(
    state: &AppState,
    org: OrgBinding,
    change_id: Uuid,
    approve: bool,
    note: &str,
) -> Result<SecretChange, ApiError> {
    if note.chars().count() > MAX_NOTE {
        return Err(ApiError::validation("`note` is too long"));
    }
    let note = note.trim().to_owned();
    let access = state.access(org);
    let source = state.project_access();
    let reseal = state.version_reseal().cloned();
    let can_restore = reseal.is_some();
    let next = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                may_decide(c, &org, &access, change_id).await?;
                let (row, exists) = lock_open(c, change_id).await?;
                if !approve {
                    close(c, org.org_id, org.actor(), change_id, ChangeState::Denied, &note).await?;
                    return Ok(Next::Decided);
                }
                let at = Place {
                    project_id: row.try_get("project_id")?,
                    environment_id: row.try_get("environment_id")?,
                    secret_id: row.try_get("secret_id")?,
                };
                let kind = ChangeKind::parse(row.try_get("kind")?)?;
                let version: Option<i32> = row.try_get("version")?;
                let overtaken = match version {
                    Some(v) if exists => v != next_version(c, at.secret_id).await?,
                    _ => false,
                };
                if !exists || overtaken {
                    close(c, org.org_id, org.actor(), change_id, ChangeState::Outdated, "").await?;
                    return Ok(Next::Outdated);
                }
                let asker: Option<Uuid> = row.try_get("requested_by")?;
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
                             from_version, to_version, requested_by, change_id, approved_by) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
                    )
                    .bind(org.org_id)
                    .bind(at.project_id)
                    .bind(at.environment_id)
                    .bind(at.secret_id)
                    .bind(row.try_get::<Option<i32>, _>("from_version")?)
                    .bind(version)
                    .bind(asker)
                    .bind(change_id)
                    .bind(org.user)
                    .fetch_one(&mut *c)
                    .await?;
                    return Ok(Next::Restore(id));
                }
                close(c, org.org_id, org.actor(), change_id, ChangeState::Approved, &note).await?;
                apply(c, org.org_id, asker, at, kind, &row).await?;
                Ok::<_, ApiError>(Next::Decided)
            })
        })
        .await?;
    match next {
        Next::Decided => {}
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
                        "The gateway could not restore this version. The change still waits; try again.",
                    ),
                });
            }
        }
    }
    tracing::info!(approve, "secret change decided");
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move { view(c, &org, &access, change_id).await })
        })
        .await
}

/// `404` unless the caller can open the change's project; `403` unless they manage production there and are not the
/// one who asked.
async fn may_decide(
    c: &mut PgConnection,
    org: &OrgBinding,
    access: &Access,
    change_id: Uuid,
) -> Result<(), ApiError> {
    let (project_id, asker): (Uuid, Option<Uuid>) =
        sql::query_as("SELECT project_id, requested_by FROM secret_changes WHERE id = $1")
            .bind(change_id)
            .fetch_optional(&mut *c)
            .await?
            .ok_or_else(ApiError::not_found)?;
    policy::require_project_manager(c, access, project_id, |scope| {
        policy::not_a_project_manager(scope, project_id, "approve or deny a change to its secrets")
    })
    .await?;
    if asker == org.user {
        return Err(ApiError::new(
            Problem::PolicyDenied,
            "Another user has to decide a change you asked for. You can withdraw it.",
        ));
    }
    Ok(())
}

/// `409` unless the user who asked could still make the change on their own: approving gives nobody access they lost.
async fn asker_still_may(
    c: &mut PgConnection,
    source: std::sync::Arc<dyn crate::project_access::ProjectAccessSource>,
    org_id: Uuid,
    asker: Option<Uuid>,
    at: Place,
    kind: ChangeKind,
) -> Result<(), ApiError> {
    let lost = || {
        ApiError::conflict(
            "The user who asked for this change may no longer make it. Deny it, or give them access first.",
        )
    };
    // The dev-only service asked (dev auth on, no user).
    let Some(user) = asker else {
        return Ok(());
    };
    let caller = policy::person_caller(c, org_id, user)
        .await?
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
    asker: Option<Uuid>,
    at: Place,
    kind: ChangeKind,
    row: &sql::PgRow,
) -> Result<(), ApiError> {
    let actor = asker.map_or(audit::DEV_AUTH_ACTOR, Actor::User);
    match kind {
        ChangeKind::Value => {
            versions::refuse_dynamic(c, at.secret_id).await?;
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
                },
            )
            .await?;
            let service: Option<String> = row.try_get("service")?;
            if let Some(service) = service.as_deref().and_then(service_catalog::by_id) {
                // Only names who made the binding: it holds no role and passes no check.
                let made_by = OrgBinding {
                    org_id,
                    role: None,
                    member: asker,
                    user: asker,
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

/// Take back an open change: only the user who asked.
pub async fn withdraw(
    state: &AppState,
    org: OrgBinding,
    change_id: Uuid,
) -> Result<SecretChange, ApiError> {
    let access = state.access(org);
    state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let (row, _) = lock_open(c, change_id).await?;
                if row.try_get::<Option<Uuid>, _>("requested_by")? != org.user {
                    return Err(ApiError::not_found());
                }
                close(
                    c,
                    org.org_id,
                    org.actor(),
                    change_id,
                    ChangeState::Withdrawn,
                    "",
                )
                .await?;
                view(c, &org, &access, change_id).await
            })
        })
        .await
}
