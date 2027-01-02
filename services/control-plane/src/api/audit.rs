//! The audit ledger, read side (S5 task 6.1): `GET /v1/audit/events` pages the bound org's
//! events newest first, `GET /v1/audit/status` reports its latest signed checkpoint (with the
//! signature, the signed message and the key that signs) and latest verify run, and
//! `GET /v1/audit/ledger` gives owners and admins a copy of the chain in the export format, which
//! `locksmith-audit pull` checks against the signed checkpoints on the reader's own machine.
//!
//! Reads only, through [`crate::db::Database::with_org`], so row-level security shows an org
//! nothing but its own ledger. Responses carry the identifier-only columns the ledger stores
//! (kind, actor, target, outcome, identifier attributes) and the public chain digests and
//! signature metadata; there is no secret value anywhere in the ledger to expose.

use axum::Json;
use axum::extract::State;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::extract::ApiQuery;
use super::responses::{ListErrors, ReadErrors};
use super::{DEFAULT_PAGE_LIMIT, WHOLE_PAGE, all, utc};
use crate::agent_rights;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::authz::Permission;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::ApiError;
use crate::public_id::Kind as PublicKind;

/// One audit event.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditEvent {
    /// Position in the org's chain, starting at 1 with no gaps.
    pub seq: i64,
    /// The event's public id (`evt_` and 14 characters).
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub at: OffsetDateTime,
    /// Static event code, e.g. `relay.attempt` or `agent.created`.
    pub kind: String,
    /// The area of the console the event belongs to: `secrets`, `gateway` or `workspace` (the
    /// `category` filter's values).
    pub category: &'static str,
    /// `agent:<id>`, `user:<id>`, `serviceaccount:<id>` or `service:<code>`. A user is named by public id, as is every id of a kind the API
    /// names by public id (an id of a row that is gone, or no longer visible, reads `unknown`).
    pub actor: String,
    /// `secret:<id>`, `agent:<id>`, `grant:<id>`, ...; absent when the event has no target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub outcome: String,
    /// Identifier-typed attributes (ids, hosts, codes, integers) only.
    #[schema(value_type = Object)]
    pub attrs: serde_json::Value,
    /// SHA-256 chain digest of the previous event, lowercase hex (64 zeros for `seq` 1).
    pub prev_digest: String,
    /// This event's SHA-256 chain digest, lowercase hex.
    pub digest: String,
}

/// One page of events, newest first. `next` is absent on the last page.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditEventPage {
    pub items: Vec<AuditEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AuditEventParams {
    /// Page size, 1 to 1000 (default 50).
    limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    cursor: Option<String>,
    /// Event codes, comma-separated. `relay.*` matches every code that starts with `relay.`.
    kind: Option<String>,
    /// Actors, comma-separated: `agent:<id>`, `user:<id>`, `serviceaccount:<id>` or `service:<code>`.
    actor: Option<String>,
    /// Kinds of actor, comma-separated: `agent`, `user`, `serviceaccount` or `service`.
    actor_type: Option<String>,
    /// Targets, comma-separated: `secret:<id>`, `agent:<id>`, `grant:<id>`, ...
    target: Option<String>,
    /// Results, comma-separated: `ok`, `pending`, or `failed` (any other outcome).
    result: Option<String>,
    /// Project ids, comma-separated: only events about their secrets (the secret is the target or is
    /// named in the attributes).
    project: Option<String>,
    /// Environment ids, comma-separated: only events about their secrets, like `project`.
    environment: Option<String>,
    /// Agent session ids, comma-separated: only the gateway events tagged with one of them (what
    /// the agent did in that session).
    session: Option<String>,
    /// Areas of the console, comma-separated: `secrets` (secret values and versions, and who may
    /// read them), `gateway` (agents, sessions, grants, bindings and every call the gateway made)
    /// or `workspace` (sign-ins, users, groups, roles and workspace settings). Every code is in
    /// exactly one area; a code no area names is in `workspace`.
    category: Option<String>,
    /// RFC 3339; events at or after it.
    from: Option<String>,
    /// RFC 3339; events before it.
    to: Option<String>,
    /// Text to find, case-insensitive, in the code, actor, target or attributes, or in the name of the
    /// agent or secret, or the email of the member, that the event is about. At most 100 characters.
    q: Option<String>,
}

/// Most values one list filter takes.
const MAX_FILTER_VALUES: usize = 50;
/// Longest search text.
const MAX_Q: usize = 100;

/// The filters of a list query, checked. Empty lists filter nothing.
#[derive(Debug, Default, PartialEq)]
struct Filters {
    kinds: Vec<String>,
    kind_prefixes: Vec<String>,
    actors: Vec<String>,
    actor_types: Vec<String>,
    targets: Vec<String>,
    results: Vec<String>,
    projects: Vec<Uuid>,
    environments: Vec<Uuid>,
    sessions: Vec<String>,
    categories: Vec<String>,
    from: Option<OffsetDateTime>,
    to: Option<OffsetDateTime>,
    q: Option<String>,
}

/// The codes of the `secrets` area. An entry ending in `.` is a prefix, any other a whole code.
const SECRETS_CODES: &[&str] = &[
    "secret.",
    "dynamic_secret.",
    "rotation.",
    "access_grant.",
    "restriction.",
    "share.",
    "integration.",
    "kubernetes.",
    "scan.",
    "kms.",
];

/// The codes of the `gateway` area, the same way. `member.agents_blocked` is a block on one user's
/// agents, so it is here while the rest of `member.` is in `workspace`.
const GATEWAY_CODES: &[&str] = &[
    "relay.",
    "credential.",
    "git.",
    "aws.",
    "gcp.",
    "ssh.",
    "db.",
    "lease.",
    "mcp.",
    "agent.",
    "agents.",
    "session.",
    "grant.",
    "binding.",
    "policy.",
    "production_access.",
    "workload_identity.",
    "service_account.",
    "workload.",
    "recorder.",
    "recorder_key.",
    "recording.",
    "member.agents_blocked",
    "member.agents_unblocked",
];

/// The area a code belongs to, the same rule the list query applies in SQL.
fn category_of(kind: &str) -> &'static str {
    let is_in = |codes: &[&str]| {
        codes
            .iter()
            .any(|c| kind == *c || (c.ends_with('.') && kind.starts_with(c)))
    };
    if is_in(SECRETS_CODES) {
        "secrets"
    } else if is_in(GATEWAY_CODES) {
        "gateway"
    } else {
        "workspace"
    }
}

/// A ledger code: `relay.attempt`, `ok`, `agent` (the shape the ledger's CHECK allows).
fn is_code(v: &str) -> bool {
    let mut c = v.chars();
    c.next().is_some_and(|f| f.is_ascii_lowercase())
        && v.len() <= 64
        && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_' || x == '.')
}

/// A reference as a filter takes it: `agent:<id>`, `user:<public id>`, `service:<code>`.
fn is_ref(v: &str) -> bool {
    v.split_once(':').is_some_and(|(t, id)| {
        !t.is_empty()
            && t.chars().all(|x| x.is_ascii_lowercase())
            && (1..=64).contains(&id.len())
            && id
                .chars()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, '_' | '.' | '-'))
    })
}

/// A comma-separated list whose values all pass `ok`; a bad value names only the field.
pub(super) fn list(
    field: &str,
    raw: Option<&str>,
    ok: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ApiError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let vals: Vec<String> = raw.split(',').map(str::to_owned).collect();
    if vals.len() > MAX_FILTER_VALUES || vals.iter().any(|v| !ok(v)) {
        return Err(ApiError::validation(format!("`{field}` is not valid")));
    }
    Ok(vals)
}

fn uuids(field: &str, raw: Option<&str>) -> Result<Vec<Uuid>, ApiError> {
    list(field, raw, |v| Uuid::parse_str(v).is_ok()).map(|vals| {
        vals.iter()
            .filter_map(|v| Uuid::parse_str(v).ok())
            .collect()
    })
}

fn instant(field: &str, raw: Option<&str>) -> Result<Option<OffsetDateTime>, ApiError> {
    raw.map(|v| {
        OffsetDateTime::parse(v, &time::format_description::well_known::Rfc3339)
            .map_err(|_| ApiError::validation(format!("`{field}` is not an RFC 3339 time")))
    })
    .transpose()
}

impl AuditEventParams {
    fn filters(&self) -> Result<Filters, ApiError> {
        let mut kinds = Vec::new();
        let mut kind_prefixes = Vec::new();
        for k in list("kind", self.kind.as_deref(), |v| {
            is_code(v.strip_suffix(".*").unwrap_or(v))
        })? {
            match k.strip_suffix('*') {
                Some(prefix) => kind_prefixes.push(prefix.to_owned()),
                None => kinds.push(k),
            }
        }
        let q = match self.q.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(q) if q.chars().count() > MAX_Q => {
                return Err(ApiError::validation(format!(
                    "`q` is longer than {MAX_Q} characters"
                )));
            }
            Some(q) => Some(q.to_lowercase()),
        };
        Ok(Filters {
            kinds,
            kind_prefixes,
            actors: list("actor", self.actor.as_deref(), is_ref)?,
            actor_types: list("actor_type", self.actor_type.as_deref(), |v| {
                matches!(v, "agent" | "user" | "serviceaccount" | "service")
            })?,
            targets: list("target", self.target.as_deref(), is_ref)?,
            results: list("result", self.result.as_deref(), |v| {
                matches!(v, "ok" | "pending" | "failed")
            })?,
            projects: uuids("project", self.project.as_deref())?,
            environments: uuids("environment", self.environment.as_deref())?,
            sessions: list("session", self.session.as_deref(), |v| {
                PublicKind::Session.is(v)
            })?,
            categories: list("category", self.category.as_deref(), |v| {
                matches!(v, "secrets" | "gateway" | "workspace")
            })?,
            from: instant("from", self.from.as_deref())?,
            to: instant("to", self.to.as_deref())?,
            q,
        })
    }
}

/// The list query. Every filter is a bound parameter; an empty list or `NULL` filters nothing.
/// Project and environment match an event whose target is one of their secrets, or whose
/// attributes name one (a grant's `secret_id`). A secret deleted since is no longer matched.
const LIST_SQL: &str = "\
    SELECT seq, id, public_id, at, kind, actor, target, outcome, attrs::text AS attrs, prev_hash, hash \
    FROM audit_events e \
    WHERE ($1::bigint IS NULL OR seq < $1) \
      AND ((cardinality($3::text[]) = 0 AND cardinality($4::text[]) = 0) \
           OR kind = ANY($3) OR EXISTS (SELECT 1 FROM unnest($4::text[]) p WHERE starts_with(kind, p))) \
      AND (cardinality($5::text[]) = 0 OR actor = ANY($5)) \
      AND (cardinality($6::text[]) = 0 OR split_part(actor, ':', 1) = ANY($6)) \
      AND (cardinality($7::text[]) = 0 OR target = ANY($7)) \
      AND (cardinality($8::text[]) = 0 OR \
           (CASE outcome WHEN 'ok' THEN 'ok' WHEN 'pending' THEN 'pending' ELSE 'failed' END) = ANY($8)) \
      AND (cardinality($9::uuid[]) = 0 OR EXISTS (SELECT 1 FROM secrets s WHERE s.project_id = ANY($9) \
           AND (e.target = 'secret:' || s.id OR strpos(e.attrs::text, s.id::text) > 0))) \
      AND (cardinality($10::uuid[]) = 0 OR EXISTS (SELECT 1 FROM secrets s WHERE s.environment_id = ANY($10) \
           AND (e.target = 'secret:' || s.id OR strpos(e.attrs::text, s.id::text) > 0))) \
      AND ($11::timestamptz IS NULL OR at >= $11) \
      AND ($12::timestamptz IS NULL OR at < $12) \
      AND ($13::text IS NULL \
           OR strpos(lower(kind || ' ' || actor || ' ' || coalesce(target, '') || ' ' || attrs::text), $13) > 0 \
           OR actor IN (SELECT 'agent:' || a.id FROM agents a WHERE strpos(lower(a.name), $13) > 0) \
           OR target IN (SELECT 'agent:' || a.id FROM agents a WHERE strpos(lower(a.name), $13) > 0) \
           OR target IN (SELECT 'secret:' || s.id FROM secrets s WHERE strpos(lower(s.name), $13) > 0) \
           OR actor IN (SELECT 'user:' || u.id FROM memberships m JOIN users u ON u.id = m.user_id \
                        WHERE strpos(lower(u.email), $13) > 0)) \
      AND (NOT $14 \
           OR actor = 'user:' || $15::uuid OR target = 'user:' || $15::uuid \
           OR strpos(attrs::text, $15::uuid::text) > 0 \
           OR actor = ANY($17::text[]) OR target = ANY($17::text[]) \
           OR EXISTS (SELECT 1 FROM secrets s WHERE ($16::uuid[] IS NULL OR s.project_id = ANY($16)) \
                AND (e.target = 'secret:' || s.id OR strpos(e.attrs::text, s.id::text) > 0)) \
           OR EXISTS (SELECT 1 FROM projects p WHERE ($16::uuid[] IS NULL OR p.id = ANY($16)) \
                AND strpos(e.attrs::text, p.id::text) > 0) \
           OR EXISTS (SELECT 1 FROM environments v WHERE ($16::uuid[] IS NULL OR v.project_id = ANY($16)) \
                AND strpos(e.attrs::text, v.id::text) > 0)) \
      AND (cardinality($18::uuid[]) = 0 OR session_id = ANY($18)) \
      AND (cardinality($19::text[]) = 0 OR (CASE \
           WHEN EXISTS (SELECT 1 FROM unnest($20::text[]) c WHERE kind = c OR (right(c, 1) = '.' AND starts_with(kind, c))) \
             THEN 'secrets' \
           WHEN EXISTS (SELECT 1 FROM unnest($21::text[]) c WHERE kind = c OR (right(c, 1) = '.' AND starts_with(kind, c))) \
             THEN 'gateway' \
           ELSE 'workspace' END) = ANY($19)) \
    ORDER BY seq DESC LIMIT $2";

/// The cursor is the last `seq` returned, so paging stays stable while new events are appended.
fn encode_cursor(seq: i64) -> String {
    URL_SAFE_NO_PAD.encode(seq.to_be_bytes())
}

fn decode_cursor(cursor: &str) -> Option<i64> {
    let bytes: [u8; 8] = URL_SAFE_NO_PAD.decode(cursor).ok()?.try_into().ok()?;
    Some(i64::from_be_bytes(bytes)).filter(|seq| *seq >= 1)
}

fn event_from_row(r: &sql::PgRow) -> sql::Result<AuditEvent> {
    let hex_of = |c: &str| r.try_get::<Vec<u8>, _>(c).map(hex::encode);
    let kind: String = r.try_get("kind")?;
    Ok(AuditEvent {
        seq: r.try_get("seq")?,
        id: r.try_get("public_id")?,
        at: utc(r, "at")?,
        category: category_of(&kind),
        kind,
        actor: r.try_get("actor")?,
        target: r.try_get("target")?,
        outcome: r.try_get("outcome")?,
        attrs: serde_json::from_str(&r.try_get::<String, _>("attrs")?)
            .map_err(|e| sql::Error::Decode(Box::new(e)))?,
        prev_digest: hex_of("prev_hash")?,
        digest: hex_of("hash")?,
    })
}

/// The ledger form of reference filters: `user:<public id>` becomes `user:<uuid>`. A public id that names no row
/// stays as it is, so it matches nothing.
async fn to_ledger_refs(c: &mut PgConnection, refs: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::with_capacity(refs.len());
    for r in refs {
        let resolved = match r.split_once(':') {
            Some((t, id)) => match PublicKind::of_ref_type(t).filter(|k| k.is(id)) {
                Some(k) => match k.resolve(c, id).await {
                    Ok(uuid) => Some(format!("{t}:{}", uuid.hyphenated())),
                    Err(e) if e.kind == crate::problem::Kind::NotFound => None,
                    Err(e) => return Err(e),
                },
                None => None,
            },
            None => None,
        };
        out.push(resolved.unwrap_or(r));
    }
    Ok(out)
}

/// The ledger form of public ids of one kind (hyphenated uuids), for an attribute filter. An id that names no row
/// stays as it is, so it matches nothing.
async fn to_ledger_ids(
    c: &mut PgConnection,
    kind: PublicKind,
    ids: Vec<String>,
) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        match kind.resolve(c, &id).await {
            Ok(uuid) => out.push(uuid.hyphenated().to_string()),
            Err(e) if e.kind == crate::problem::Kind::NotFound => out.push(id),
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Rewrites the uuids in events' actors, targets and attributes to public ids. A uuid the org can no longer see (a
/// user who left) or that names no row reads `unknown`, so no internal id leaves. The digests still cover the
/// ledger's own form (the export has it).
async fn to_public(c: &mut PgConnection, events: &mut [AuditEvent]) -> Result<(), ApiError> {
    let ref_id = |r: &str| -> Option<Uuid> {
        r.split_once(':')
            .and_then(|(_, id)| Uuid::try_parse(id).ok())
    };
    let mut ids: Vec<Uuid> = Vec::new();
    for e in events.iter() {
        ids.extend(ref_id(&e.actor));
        ids.extend(e.target.as_deref().and_then(ref_id));
        if let Some(attrs) = e.attrs.as_object() {
            for v in attrs.values() {
                ids.extend(attr_uuid(v));
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    let map = crate::public_id::lookup(c, &ids, &PublicKind::ALL).await?;
    let rewrite_ref = |r: &str| -> Option<String> {
        let (t, id) = r.split_once(':')?;
        PublicKind::of_ref_type(t)?;
        let uuid = Uuid::try_parse(id).ok()?;
        Some(match map.get(&uuid) {
            Some(public) => format!("{t}:{public}"),
            None => format!("{t}:unknown"),
        })
    };
    for e in events.iter_mut() {
        if let Some(r) = rewrite_ref(&e.actor) {
            e.actor = r;
        }
        if let Some(r) = e.target.as_deref().and_then(rewrite_ref) {
            e.target = Some(r);
        }
        if let Some(attrs) = e.attrs.as_object_mut() {
            for (key, v) in attrs.iter_mut() {
                let Some(uuid) = attr_uuid(v) else { continue };
                let public = match (map.get(&uuid), PublicKind::of_attr(key)) {
                    (Some(public), _) => public.clone(),
                    (None, Some(_)) => "unknown".to_owned(),
                    _ => continue,
                };
                *v = serde_json::json!({ "id": public });
            }
        }
    }
    Ok(())
}

/// The uuid in an identifier attribute (`{"id": "<uuid>"}`).
pub(crate) fn attr_uuid(v: &serde_json::Value) -> Option<Uuid> {
    v.get("id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::try_parse(s).ok())
}

/// `GET /v1/audit/events`: the org's events, newest first.
#[utoipa::path(
    get,
    path = "/v1/audit/events",
    operation_id = "list_audit_events",
    tag = "audit",
    summary = "List audit events, newest first",
    params(AuditEventParams),
    responses(
        (status = 200, description = "A page of audit events", body = AuditEventPage),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn list_events(
    State(state): State<AppState>,
    org: OrgBinding,
    ApiQuery(params): ApiQuery<AuditEventParams>,
) -> Result<Json<AuditEventPage>, ApiError> {
    let ask = Ask::of(&params)?;
    let access = state.access(org);
    let page = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                // Owners and admins read every event. A member reads the events of the projects
                // they may open, the events about themselves and those about their own agents.
                let reader = if org.has(Permission::AuditView) {
                    Reader::default()
                } else {
                    let me = org.user.ok_or_else(ApiError::forbidden)?;
                    Reader {
                        restricted: true,
                        user: Some(me),
                        visible: agent_rights::visible_projects(
                            c,
                            &org,
                            &access,
                            Permission::AuditView,
                        )
                        .await?,
                        own_agents: agent_rights::own_agent_refs(c, me).await?,
                    }
                };
                read_page(c, ask, reader).await
            })
        })
        .await?;
    Ok(Json(page))
}

/// One page of the log of the workspace `c` is bound to, every event of it: the whole answer of
/// [`list_events`] to someone with `audit.view`. The caller has checked that its user may read this log.
pub async fn whole_page(
    c: &mut PgConnection,
    params: &AuditEventParams,
) -> Result<AuditEventPage, ApiError> {
    read_page(c, Ask::of(params)?, Reader::default()).await
}

/// What a caller asked for, checked.
struct Ask {
    limit: u32,
    before: Option<i64>,
    filters: Filters,
}

impl Ask {
    fn of(params: &AuditEventParams) -> Result<Self, ApiError> {
        let limit = params.limit.unwrap_or(DEFAULT_PAGE_LIMIT);
        if limit == 0 || limit > WHOLE_PAGE {
            return Err(ApiError::validation(format!(
                "`limit` must be between 1 and {WHOLE_PAGE}"
            )));
        }
        let before = params
            .cursor
            .as_deref()
            .map(|c| decode_cursor(c).ok_or_else(|| ApiError::validation("`cursor` is not valid")))
            .transpose()?;
        Ok(Self {
            limit,
            before,
            filters: params.filters()?,
        })
    }
}

/// Which events the reader may see. The default is all of them.
#[derive(Default)]
struct Reader {
    restricted: bool,
    user: Option<Uuid>,
    visible: Option<Vec<Uuid>>,
    own_agents: Vec<String>,
}

async fn read_page(
    c: &mut PgConnection,
    ask: Ask,
    reader: Reader,
) -> Result<AuditEventPage, ApiError> {
    let Ask {
        limit,
        before,
        filters: f,
    } = ask;
    // Filters name rows by public id; the ledger holds uuids.
    let actors = to_ledger_refs(c, f.actors).await?;
    let targets = to_ledger_refs(c, f.targets).await?;
    // A session that names no row matches no event.
    let sessions: Vec<Uuid> = to_ledger_ids(c, PublicKind::Session, f.sessions)
        .await?
        .iter()
        .map(|id| Uuid::try_parse(id).unwrap_or(Uuid::nil()))
        .collect();
    let rows = sql::query(LIST_SQL)
        .bind(before)
        .bind(i64::from(limit) + 1)
        .bind(f.kinds)
        .bind(f.kind_prefixes)
        .bind(actors)
        .bind(f.actor_types)
        .bind(targets)
        .bind(f.results)
        .bind(f.projects)
        .bind(f.environments)
        .bind(f.from)
        .bind(f.to)
        .bind(f.q)
        .bind(reader.restricted)
        .bind(reader.user)
        .bind(reader.visible)
        .bind(reader.own_agents)
        .bind(sessions)
        .bind(f.categories)
        .bind(SECRETS_CODES)
        .bind(GATEWAY_CODES)
        .fetch_all(&mut *c)
        .await?;
    let mut items = all(&rows, event_from_row)?;
    to_public(c, &mut items).await?;
    let next = if items.len() > limit as usize {
        items.truncate(limit as usize);
        items.last().map(|e| encode_cursor(e.seq))
    } else {
        None
    };
    Ok(AuditEventPage { items, next })
}

/// The newest signed checkpoint of the org's chain.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditCheckpoint {
    /// The signature over `signed_message`, lowercase hex: Ed25519 (64 bytes), or Ed25519 then
    /// ML-DSA-65 (3373 bytes) for a post-quantum key.
    pub signature: String,
    /// The bytes that were signed, standard base64 (`locksmith-checkpoint-v1`: the workspace, `seq`,
    /// `digest` and the time, as `ls_audit::CheckpointBody::message` encodes them).
    pub signed_message: String,
    /// Chain position the checkpoint covers.
    pub seq: i64,
    /// The chain digest at `seq`, lowercase hex.
    pub digest: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub at: OffsetDateTime,
    /// Signing key name and version, e.g. `audit-checkpoint:1`.
    pub key_id: String,
}

/// The newest `locksmith-audit verify` run recorded for the org.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditVerifyRun {
    /// The run's public id (`avr_` and 14 characters).
    pub id: String,
    /// `db` or `dir`.
    pub mode: String,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub finished_at: OffsetDateTime,
    pub ok: bool,
    /// Events and checkpoints the run walked.
    pub events: i64,
    pub checkpoints: i64,
    /// The first broken seq, when the run failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broken_seq: Option<i64>,
    /// `sequence`, `link`, `hash` or `checkpoint`, when the run failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub break_kind: Option<String>,
    /// Set when the chain ends before the latest checkpoint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_at: Option<i64>,
}

/// The key this install signs checkpoints with.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditCheckpointKey {
    /// The id checkpoints signed with it carry in `key_id`.
    pub key_id: String,
    /// Standard base64: Ed25519 (32 bytes), or Ed25519 then ML-DSA-65 (1984 bytes).
    pub public_key: String,
    /// SHA-256 of the public key, lowercase hex: compare it with the one your operator publishes.
    pub fingerprint: String,
}

/// Chain status of the bound org.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditStatus {
    /// The key checkpoints are signed with now. Absent when the install signs through a key
    /// service that does not give it out (the operator publishes it instead), or signs none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_key: Option<AuditCheckpointKey>,
    /// Seq of the newest event (0 when the org has none).
    pub head_seq: i64,
    /// Absent until the first checkpoint is signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_checkpoint: Option<AuditCheckpoint>,
    /// Absent until a verify run has been recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_verify: Option<AuditVerifyRun>,
}

/// `GET /v1/audit/status`: head, latest checkpoint and latest verify run.
#[utoipa::path(
    get,
    path = "/v1/audit/status",
    operation_id = "get_audit_status",
    tag = "audit",
    summary = "Get the audit chain status",
    responses(
        (status = 200, description = "OK", body = AuditStatus),
        ReadErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn status(
    State(state): State<AppState>,
    org: OrgBinding,
) -> Result<Json<AuditStatus>, ApiError> {
    let checkpoint_key = state.checkpoint_key().map(|k| AuditCheckpointKey {
        key_id: k.key_id.clone(),
        public_key: STANDARD.encode(&k.public_key),
        fingerprint: hex::encode(sha2::Sha256::digest(&k.public_key)),
    });
    let status = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let head_seq: Option<i64> = sql::query_scalar("SELECT seq FROM audit_heads")
                    .fetch_optional(&mut *c)
                    .await?;
                let checkpoint = sql::query(
                    "SELECT org_id, seq, hash, at, (extract(epoch FROM at) * 1000000)::bigint \
                     AS at_micros, key_id, signature FROM audit_checkpoints \
                     ORDER BY seq DESC LIMIT 1",
                )
                .fetch_optional(&mut *c)
                .await?
                .map(|r| -> sql::Result<AuditCheckpoint> {
                    let hash: Vec<u8> = r.try_get("hash")?;
                    let seq: i64 = r.try_get("seq")?;
                    let body = ls_audit::CheckpointBody {
                        org_id: r.try_get("org_id")?,
                        seq: u64::try_from(seq).unwrap_or_default(),
                        hash: ls_audit::Hash::try_from(hash.as_slice()).unwrap_or_default(),
                        at_micros: r.try_get("at_micros")?,
                    };
                    Ok(AuditCheckpoint {
                        signature: hex::encode(r.try_get::<Vec<u8>, _>("signature")?),
                        signed_message: STANDARD.encode(body.message()),
                        seq,
                        digest: hex::encode(hash),
                        at: utc(&r, "at")?,
                        key_id: r.try_get("key_id")?,
                    })
                })
                .transpose()?;
                let verify = sql::query(
                    "SELECT id, public_id, mode, started_at, finished_at, ok, events, checkpoints, \
                     broken_seq, break_kind, truncated_at FROM audit_verify_runs \
                     ORDER BY finished_at DESC, id DESC LIMIT 1",
                )
                .fetch_optional(&mut *c)
                .await?
                .map(|r| -> sql::Result<AuditVerifyRun> {
                    Ok(AuditVerifyRun {
                        id: r.try_get("public_id")?,
                        mode: r.try_get("mode")?,
                        started_at: utc(&r, "started_at")?,
                        finished_at: utc(&r, "finished_at")?,
                        ok: r.try_get("ok")?,
                        events: r.try_get("events")?,
                        checkpoints: r.try_get("checkpoints")?,
                        broken_seq: r.try_get("broken_seq")?,
                        break_kind: r.try_get("break_kind")?,
                        truncated_at: r.try_get("truncated_at")?,
                    })
                })
                .transpose()?;
                Ok::<_, ApiError>(AuditStatus {
                    checkpoint_key,
                    head_seq: head_seq.unwrap_or(0),
                    latest_checkpoint: checkpoint,
                    latest_verify: verify,
                })
            })
        })
        .await?;
    Ok(Json(status))
}

/// Most events in one page of the ledger copy.
pub const MAX_LEDGER_PAGE: u32 = 1000;

#[derive(Debug, Default, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AuditLedgerParams {
    /// Events after this `seq` (default 0: from the first). Pass the previous page's `next_after`.
    after: Option<u64>,
    /// Events per page, 1 to 1000 (default 1000).
    limit: Option<u32>,
}

/// One page of the ledger in the export format (`ls_audit::export`): each event line holds every
/// column the chain digest covers, so the copy is checked offline, and the checkpoints are those
/// signed within the page. The lines name rows by the ledger's own ids, which the digests cover.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLedgerPage {
    /// Event lines, in `seq` order.
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<serde_json::Value>,
    /// Signed checkpoint lines with `after < seq <=` the page's last event, in `seq` order.
    #[schema(value_type = Vec<Object>)]
    pub checkpoints: Vec<serde_json::Value>,
    /// The `after` of the next page; absent on the last one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_after: Option<u64>,
}

/// `GET /v1/audit/ledger`: the whole chain, oldest first, for an offline check.
#[utoipa::path(
    get,
    path = "/v1/audit/ledger",
    operation_id = "get_audit_ledger",
    tag = "audit",
    summary = "Copy the audit ledger to check it against its signed checkpoints. Workspace owners and admins.",
    description = "Oldest first, in the export format `locksmith-audit verify --dir` reads; `locksmith-audit pull` pages through it and checks the copy. The lines keep the ids the chain digests cover.",
    params(AuditLedgerParams),
    responses(
        (status = 200, description = "A page of the ledger", body = AuditLedgerPage),
        ListErrors,
    ),
    security(("bearer" = []), ("dev_org" = []))
)]
pub async fn ledger(
    State(state): State<AppState>,
    org: OrgBinding,
    params: Result<ApiQuery<AuditLedgerParams>, ApiError>,
) -> Result<Json<AuditLedgerPage>, ApiError> {
    org.require(Permission::AuditView)?;
    let ApiQuery(params) = params?;
    let limit = params.limit.unwrap_or(MAX_LEDGER_PAGE);
    if limit == 0 || limit > MAX_LEDGER_PAGE {
        return Err(ApiError::validation(format!(
            "`limit` must be between 1 and {MAX_LEDGER_PAGE}"
        )));
    }
    let after = params.after.unwrap_or(0);
    let page = state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                let internal = |_| ApiError::bare(crate::problem::Kind::Internal);
                let events =
                    ls_audit::pg::records_after_in_tx(c, org.org_id, after, Some(u64::from(limit)))
                        .await
                        .map_err(internal)?;
                let up_to = events.last().map_or(after, |r| r.seq);
                let checkpoints =
                    ls_audit::pg::signed_checkpoints_between_in_tx(c, org.org_id, after, up_to)
                        .await
                        .map_err(internal)?;
                Ok::<_, ApiError>(AuditLedgerPage {
                    next_after: (events.len() == limit as usize).then_some(up_to),
                    events: events.iter().map(ls_audit::export::event_line).collect(),
                    checkpoints: checkpoints
                        .iter()
                        .map(ls_audit::export::checkpoint_line)
                        .collect(),
                })
            })
        })
        .await?;
    Ok(Json(page))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(f: impl FnOnce(&mut AuditEventParams)) -> AuditEventParams {
        let mut p = AuditEventParams::default();
        f(&mut p);
        p
    }

    #[test]
    fn no_filters_filter_nothing() {
        assert_eq!(
            AuditEventParams::default().filters().unwrap(),
            Filters::default()
        );
    }

    #[test]
    fn kinds_split_into_codes_and_prefixes() {
        let f = params(|p| p.kind = Some("relay.*,agent.created,mcp.*".into()))
            .filters()
            .unwrap();
        assert_eq!(f.kinds, ["agent.created"]);
        assert_eq!(f.kind_prefixes, ["relay.", "mcp."]);
    }

    #[test]
    fn lists_and_values_are_checked() {
        for bad in [
            params(|p| p.kind = Some("Relay".into())),
            params(|p| p.kind = Some("relay*".into())),
            params(|p| p.kind = Some("relay.,".into())),
            params(|p| p.actor = Some("agent".into())),
            params(|p| p.actor = Some("agent:x y".into())),
            params(|p| p.target = Some("secret:".into())),
            params(|p| p.actor_type = Some("robot".into())),
            params(|p| p.category = Some("agents".into())),
            params(|p| p.result = Some("denied".into())),
            params(|p| p.from = Some("yesterday".into())),
            params(|p| p.project = Some("not-a-uuid".into())),
            params(|p| p.q = Some("x".repeat(101))),
            params(|p| p.actor = Some(vec!["user:a"; 51].join(","))),
        ] {
            assert!(bad.filters().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_code_is_in_one_area() {
        for (kind, area) in [
            ("secret.version_created", "secrets"),
            ("secret.renamed", "secrets"),
            ("access_grant.given", "secrets"),
            ("restriction.changed", "secrets"),
            ("share.opened", "secrets"),
            ("dynamic_secret.created", "secrets"),
            ("lease.started", "gateway"),
            ("rotation.succeeded", "secrets"),
            ("integration.sync_ran", "secrets"),
            ("kubernetes.delivered", "secrets"),
            ("scan.finding_decided", "secrets"),
            ("scan.stored_secret_found", "secrets"),
            ("kms.used", "secrets"),
            ("kms.key_created", "secrets"),
            ("relay.attempt", "gateway"),
            ("aws.credentials.issued", "gateway"),
            ("gcp.credentials.issued", "gateway"),
            ("ssh.login.signed", "gateway"),
            ("binding.pinned", "gateway"),
            ("grant.created", "gateway"),
            ("agents.paused", "gateway"),
            ("member.agents_blocked", "gateway"),
            ("session.revoked", "gateway"),
            ("recorder.added", "gateway"),
            ("recording.secret_read", "gateway"),
            ("member.invited", "workspace"),
            ("auth.sign_in", "workspace"),
            ("project_role.set", "workspace"),
            ("org.renamed", "workspace"),
            ("project.renamed", "workspace"),
            ("project.deleted", "workspace"),
            ("audit_stream.sent", "workspace"),
            ("audit_stream.failing", "workspace"),
            ("something.new", "workspace"),
        ] {
            assert_eq!(category_of(kind), area, "{kind}");
        }
        let f = params(|p| p.category = Some("secrets,workspace".into()))
            .filters()
            .unwrap();
        assert_eq!(f.categories, ["secrets", "workspace"]);
    }

    #[test]
    fn search_is_trimmed_and_lowercased_and_times_parse() {
        let f = params(|p| {
            p.q = Some("  Stripe ".into());
            p.from = Some("2026-12-01T00:00:00Z".into());
            p.result = Some("failed,ok".into());
            p.actor_type = Some("user".into());
        })
        .filters()
        .unwrap();
        assert_eq!(f.q.as_deref(), Some("stripe"));
        assert_eq!(f.from.unwrap().unix_timestamp(), 1_796_083_200);
        assert_eq!(f.results, ["failed", "ok"]);
        assert_eq!(
            params(|p| p.q = Some("  ".into())).filters().unwrap().q,
            None
        );
    }
}
