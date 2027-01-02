//! `POST /v1/service-account-reads`: a CI job or a server gets the values it was given, sealed to its own key
//! (ci-and-terminal-secrets.md, "How a value is read").
//!
//! - Only a service account token opens it, made for the first use of an identity token and for the public key the
//!   request sends. A stolen token gets nothing its thief can open.
//! - The answer is each value as stored and its data key sealed to that public key by the gateway
//!   ([`crate::read_rewrap`]). This API sees no value, and neither does anything between it and the job.
//! - It is all or nothing. Every secret read is in the audit log before the answer leaves: when that cannot be written,
//!   nothing is returned.
//! - A decoy asked for by name raises the usual alert and gets the answer of a secret that was not given.
//! - No workspace hold stops a read, as it stops no other reading.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::{Actor, Code};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::agents::no_store;
use super::extract::ApiJson;
use super::responses::InternalWriteErrors;
use crate::agent_token::key_fingerprint;
use crate::api_keys::Through;
use crate::app::AppState;
use crate::audit;
use crate::auth::ServiceOrgBinding;
use crate::db::sql::{self, PgConnection, Row};
use crate::problem::{ApiError, Kind, Problem};
use crate::public_id::to_ref;
use crate::read_rewrap::{MAX_READ, ReadAsk, ReadVersion};
use crate::security::decoy;
use crate::service_auth::{ServiceCaller, Standing, standing};
use crate::share_rewrap::LINK_PUBLIC_KEY_LEN;

/// Longest project, environment or secret name taken.
const MAX_NAME_CHARS: usize = 200;
/// Most names one refusal spells out.
const MAX_NAMED: usize = 10;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountRead {
    /// The project's name or its id (`prj_...`).
    pub project: String,
    /// The environment's name or its id (`env_...`).
    pub environment: String,
    /// The names of the secrets, at most 100. Omit for every secret of the environment the account may read.
    #[serde(default)]
    pub secrets: Option<Vec<String>>,
    /// The X-Wing public key, in base64, that the token was made for.
    pub public_key: String,
}

/// One secret's newest value. Only the holder of the private key can open it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReadSecret {
    pub name: String,
    /// What the value is bound to, for the envelope. Not a public id.
    pub bind_ref: String,
    pub version: u32,
    pub ciphertext: String,
    /// The value's data key, sealed to the job's public key.
    pub wrapped_dek: String,
}

/// A secret the account may read but which has nothing to give.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretLeftOut {
    pub name: String,
    pub reason: LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeftOut {
    /// It has no value yet.
    NoValue,
    /// A cloud role: it stands for a sign-in, and no value is stored.
    CloudRole,
    /// A dynamic secret: a value is made for each use, and none is stored.
    Dynamic,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ServiceAccountSecrets {
    /// What the values are bound to, for the envelope. Not a public id.
    pub org_ref: String,
    pub items: Vec<ReadSecret>,
    /// Only for a whole environment: a secret asked for by name that has no value to give refuses the read.
    pub left_out: Vec<SecretLeftOut>,
}

/// Which versions the gateway is about to seal, for whom.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadConfirmation {
    pub service_account_id: Uuid,
    /// What it signed in with, as its token says: a trust, or an API key.
    pub trust_id: Uuid,
    pub items: Vec<ReadVersion>,
}

/// A secret `s` in its environment `e` which the account `$1` was given: by name, or with its environment, and then a
/// restricted one only where the grant says so.
macro_rules! granted {
    () => {
        "EXISTS (SELECT 1 FROM service_account_grants g \
           WHERE g.org_id = s.org_id AND g.service_account_id = $1 AND g.environment_id = s.environment_id \
             AND g.expires_at > now() AND (g.secret_id = s.id OR (g.secret_id IS NULL \
             AND (g.includes_restricted OR NOT (s.restricted OR e.restricted)))))"
    };
}

/// Who asks, for what.
#[derive(Clone)]
struct Ask {
    org_id: Uuid,
    account: Uuid,
    /// The trust or the API key it signed in with.
    signed_in_with: Uuid,
    run: Option<ls_audit::Text>,
    project: String,
    environment: String,
    secrets: Option<Vec<String>>,
}

/// One version to give, by name.
#[derive(Debug, PartialEq, Eq)]
struct Item {
    name: String,
    at: ReadVersion,
}

struct Found {
    items: Vec<Item>,
    left_out: Vec<SecretLeftOut>,
}

/// Why a read was refused: `reason` for the audit log, `error` for the caller.
struct Refused {
    reason: Code,
    error: Box<ApiError>,
}

fn refused(reason: &'static str, kind: Kind, detail: String) -> Refused {
    Refused {
        reason: Code::new(reason),
        error: Box::new(ApiError::new(kind, detail)),
    }
}

/// The names in the order they came, cut after [`MAX_NAMED`].
fn listed(names: &[&str]) -> String {
    let shown = names[..names.len().min(MAX_NAMED)].join(", ");
    match names.len().saturating_sub(MAX_NAMED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

#[utoipa::path(
    post,
    path = "/v1/service-account-reads",
    operation_id = "read_service_account_secrets",
    tag = "service-accounts",
    summary = "The values a service account may read, sealed to its job's key",
    description = "Takes a service account token from `POST /v1/service-account-tokens`: one for the first use of the identity token, or for an API key, made with the same `public_key`. All or nothing. Each value is as it is stored, with its data key sealed to that key, so only the job can open it. Every secret read is in the audit log.",
    request_body = ServiceAccountRead,
    responses(
        (status = 200, description = "The secrets, sealed", body = ServiceAccountSecrets,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "Invalid request", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "No valid token, or the account is paused or its trust or API key is gone",
            body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The token cannot read, or the account was not given one of the secrets",
            body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A named secret has no value to give, or the environment has more than 100",
            body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The secrets could not be prepared; try again",
            body = Problem, content_type = "application/problem+json"),
    ),
    security(("service_account" = []))
)]
pub async fn read(
    State(state): State<AppState>,
    caller: ServiceCaller,
    ApiJson(input): ApiJson<ServiceAccountRead>,
) -> Result<Response, ApiError> {
    let claims = &caller.claims;
    check_key(claims.first, claims.key.as_deref(), &input.public_key)?;
    let ask = Ask {
        org_id: claims.org,
        account: claims.sub,
        signed_in_with: claims.trust,
        run: claims
            .run
            .as_deref()
            .and_then(|r| ls_audit::Text::parse(r).ok()),
        project: input.project,
        environment: input.environment,
        secrets: names(input.secrets)?,
    };
    let found = look(&state, &ask).await?;
    let keys = if found.items.is_empty() {
        Vec::new()
    } else {
        let rewrap = state.read_rewrap().ok_or_else(try_again)?;
        let asked = ReadAsk {
            org_id: ask.org_id,
            token: caller.token,
            public_key: input.public_key,
            items: found.items.iter().map(|i| i.at).collect(),
        };
        rewrap.rewrap(asked).await.map_err(|e| {
            tracing::warn!(reason = e.reason(), org_id = %ask.org_id, "secrets could not be sealed for a service account");
            try_again()
        })?
    };
    let count = found.items.len();
    let (org_id, account) = (ask.org_id, ask.account);
    let answer = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move { hand_out(c, &ask, found, keys).await })
        })
        .await?;
    tracing::info!(org_id = %org_id, service_account_id = %account, count, "secrets read by a service account");
    Ok(no_store(Json(answer).into_response()))
}

/// Refuses a token that may not read, or that was made for another key.
fn check_key(first: bool, made_for: Option<&str>, public_key: &str) -> Result<(), ApiError> {
    let no = |detail: &'static str| Err(ApiError::new(Kind::Forbidden, detail));
    if !first {
        return no(
            "This token can't read secrets: its identity token was used before. Sign in again with a new identity token.",
        );
    }
    let Some(made_for) = made_for else {
        return no(
            "This token can't read secrets: it was made without a public key. Sign in again with one.",
        );
    };
    let key = B64
        .decode(public_key.as_bytes())
        .ok()
        .filter(|k| k.len() == LINK_PUBLIC_KEY_LEN)
        .ok_or_else(|| ApiError::validation("`public_key` is not an X-Wing public key"))?;
    if key_fingerprint(&key) != made_for {
        return no("This token was made for another public key.");
    }
    Ok(())
}

/// The names asked for, each once.
fn names(asked: Option<Vec<String>>) -> Result<Option<Vec<String>>, ApiError> {
    let Some(mut asked) = asked else {
        return Ok(None);
    };
    if asked.is_empty() || asked.len() > MAX_READ {
        return Err(ApiError::validation(
            "`secrets` takes 1 to 100 names; omit it for the whole environment",
        ));
    }
    if asked
        .iter()
        .any(|n| n.is_empty() || n.chars().count() > MAX_NAME_CHARS)
    {
        return Err(ApiError::validation("`secrets` has an invalid name"));
    }
    let mut seen = std::collections::HashSet::new();
    asked.retain(|n| seen.insert(n.clone()));
    Ok(Some(asked))
}

pub(super) fn try_again() -> ApiError {
    ApiError::new(
        Kind::Unavailable,
        "Locksmith could not prepare these secrets. Try again.",
    )
}

/// What the account may read of what it asked for. A refusal is recorded, so its transaction commits.
async fn look(state: &AppState, ask: &Ask) -> Result<Found, ApiError> {
    let ask = ask.clone();
    state
        .db()
        .with_org(ask.org_id, move |c| {
            Box::pin(async move {
                let standing = standing(c, ask.account, ask.signed_in_with).await?;
                let found = resolve(c, &ask, standing, true).await?;
                if let Err(r) = &found {
                    let event = audit::service_account_read_refused(
                        ask.account,
                        standing.through,
                        r.reason,
                        ask.run.clone(),
                    );
                    audit::append(c, ask.org_id, &event).await?;
                }
                Ok::<_, ApiError>(found)
            })
        })
        .await?
        .map_err(|r| *r.error)
}

/// The secrets to give, by the grants of this moment. With `alert`, a decoy asked for by name raises the alarm.
async fn resolve(
    c: &mut PgConnection,
    ask: &Ask,
    standing: Standing,
    alert: bool,
) -> Result<Result<Found, Refused>, ApiError> {
    let rows = sql::query(concat!(
        "SELECT s.id, s.name, s.kind, e.production, v.version, ",
        granted!(),
        " AS granted \
         FROM projects p \
         JOIN environments e ON e.org_id = p.org_id AND e.project_id = p.id AND (e.name = $4 OR e.public_id = $4) \
         JOIN secrets s ON s.org_id = e.org_id AND s.environment_id = e.id \
              AND ($5::text[] IS NULL OR s.name = ANY($5)) \
         LEFT JOIN LATERAL (SELECT version FROM secret_versions \
              WHERE org_id = s.org_id AND secret_id = s.id ORDER BY version DESC LIMIT 1) v ON true \
         WHERE p.org_id = $2 AND (p.name = $3 OR p.public_id = $3) ORDER BY s.name, s.id",
    ))
    .bind(ask.account)
    .bind(ask.org_id)
    .bind(&ask.project)
    .bind(&ask.environment)
    .bind(ask.secrets.as_deref())
    .fetch_all(&mut *c)
    .await?;

    let mut found = Found {
        items: Vec::new(),
        left_out: Vec::new(),
    };
    let mut production = false;
    for r in &rows {
        let (id, kind): (Uuid, &str) = (r.try_get("id")?, r.try_get("kind")?);
        if kind == "honey" {
            if alert && ask.secrets.is_some() {
                let via = Code::new("service_account_read");
                let actor = Actor::ServiceAccount(ask.account);
                decoy::trip(c, ask.org_id, actor, id, via, decoy::Touch::Direct).await?;
            }
            continue;
        }
        if !r.try_get::<bool, _>("granted")? {
            continue;
        }
        production |= r.try_get::<bool, _>("production")?;
        let name: String = r.try_get("name")?;
        let version = r
            .try_get::<Option<i32>, _>("version")?
            .and_then(|v| u32::try_from(v).ok());
        let reason = match (kind, version) {
            ("standard", Some(version)) => {
                let at = ReadVersion {
                    secret_id: id,
                    version,
                };
                found.items.push(Item { name, at });
                continue;
            }
            ("cloud_role", _) => LeftOut::CloudRole,
            ("dynamic", _) => LeftOut::Dynamic,
            _ => LeftOut::NoValue,
        };
        found.left_out.push(SecretLeftOut { name, reason });
    }
    let unfit = (production && !standing.production).then_some(standing.through);
    Ok(checked(ask, found, unfit))
}

/// Refuses a read that would be given in part, or of production by a sign-in that is `unfit` for it.
fn checked(ask: &Ask, found: Found, unfit: Option<Through>) -> Result<Found, Refused> {
    let has = |n: &str| {
        found.items.iter().any(|i| i.name == n) || found.left_out.iter().any(|l| l.name == n)
    };
    if let Some(asked) = &ask.secrets {
        let missing: Vec<&str> = asked
            .iter()
            .map(String::as_str)
            .filter(|n| !has(n))
            .collect();
        if !missing.is_empty() {
            return Err(refused(
                "not_granted",
                Kind::Forbidden,
                format!(
                    "This service account can't read these secrets, or they don't exist: {}",
                    listed(&missing)
                ),
            ));
        }
    } else if found.items.is_empty() && found.left_out.is_empty() {
        return Err(refused(
            "not_granted",
            Kind::Forbidden,
            "This service account can't read anything in this environment, or it doesn't exist."
                .to_owned(),
        ));
    }
    if let Some(through) = unfit {
        let (reason, detail) = match through {
            Through::Trust(_) => (
                "production_needs_environment",
                "A GitHub job reads production secrets only through a GitHub environment. Name one in this service account's sign-in and in the job.",
            ),
            Through::Key(_) => (
                "key_not_for_production",
                "This API key can't read production secrets. An owner or admin can make one that can, or add an OIDC trust to the service account.",
            ),
        };
        return Err(refused(reason, Kind::Forbidden, detail.to_owned()));
    }
    if ask.secrets.is_some() && !found.left_out.is_empty() {
        let of = |reason: LeftOut| -> Vec<&str> {
            found
                .left_out
                .iter()
                .filter(|l| l.reason == reason)
                .map(|l| l.name.as_str())
                .collect()
        };
        let parts: Vec<String> = [
            (LeftOut::NoValue, "No value was saved yet for"),
            (
                LeftOut::CloudRole,
                "A cloud role has no stored value; use the cloud's own sign-in for CI instead of",
            ),
            (LeftOut::Dynamic, "A dynamic secret has no stored value"),
        ]
        .into_iter()
        .filter_map(|(reason, text)| {
            let names = of(reason);
            (!names.is_empty()).then(|| format!("{text}: {}.", listed(&names)))
        })
        .collect();
        return Err(refused("no_value", Kind::Unprocessable, parts.join(" ")));
    }
    if found.items.len() > MAX_READ {
        return Err(refused(
            "too_many",
            Kind::Unprocessable,
            "This environment has more than 100 secrets to read. Name the ones this job needs."
                .to_owned(),
        ));
    }
    Ok(found)
}

/// Writes every read to the audit log and gives the sealed values, once nothing changed while they were sealed.
async fn hand_out(
    c: &mut PgConnection,
    ask: &Ask,
    found: Found,
    keys: Vec<Vec<u8>>,
) -> Result<ServiceAccountSecrets, ApiError> {
    let standing = standing(c, ask.account, ask.signed_in_with).await?;
    let now = resolve(c, ask, standing, false)
        .await?
        .map_err(|r| *r.error)?;
    if now.items != found.items || keys.len() != found.items.len() {
        return Err(try_again());
    }
    let ids: Vec<Uuid> = found.items.iter().map(|i| i.at.secret_id).collect();
    let versions: Vec<i64> = found.items.iter().map(|i| i.at.version.into()).collect();
    let sealed: Vec<Vec<u8>> = sql::query_scalar(
        "SELECT v.ciphertext FROM unnest($2::uuid[], $3::bigint[]) WITH ORDINALITY x (secret_id, version, n) \
         JOIN secret_versions v ON v.org_id = $1 AND v.secret_id = x.secret_id AND v.version = x.version \
         ORDER BY x.n",
    )
    .bind(ask.org_id)
    .bind(&ids)
    .bind(&versions)
    .fetch_all(&mut *c)
    .await?;
    if sealed.len() != ids.len() {
        return Err(try_again());
    }
    for i in &found.items {
        let event = audit::secret_read(
            ask.account,
            standing.through,
            i.at.secret_id,
            i.at.version,
            ask.run.clone(),
        );
        audit::append(c, ask.org_id, &event).await?;
    }
    // A row another write holds is skipped rather than waited for.
    sql::query(
        "UPDATE secrets SET last_used_at = now() WHERE id IN (SELECT id FROM secrets WHERE id = ANY($1) \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') \
           ORDER BY id FOR UPDATE SKIP LOCKED)",
    )
    .bind(&ids)
    .execute(&mut *c)
    .await?;
    let items = found
        .items
        .into_iter()
        .zip(sealed)
        .zip(keys)
        .map(|((i, ciphertext), key)| ReadSecret {
            name: i.name,
            bind_ref: to_ref(i.at.secret_id),
            version: i.at.version,
            ciphertext: B64.encode(ciphertext),
            wrapped_dek: B64.encode(key),
        })
        .collect();
    Ok(ServiceAccountSecrets {
        org_ref: to_ref(ask.org_id),
        items,
        left_out: found.left_out,
    })
}

#[utoipa::path(
    post,
    path = "/internal/v1/service-account-reads/confirm",
    operation_id = "confirm_service_account_read",
    tag = "internal",
    summary = "Whether a service account may read these versions, before the gateway seals them to it (gateway only)",
    params(("X-Locksmith-Org" = Uuid, Header, description = "The org the gateway acts for")),
    request_body = ReadConfirmation,
    responses(
        (status = 204, description = "It may read every one of them"),
        (status = 404, description = "It may not read one of them, or it is paused or gone",
            body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn confirm(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<ReadConfirmation>,
) -> Result<StatusCode, ApiError> {
    if input.items.is_empty() || input.items.len() > MAX_READ {
        return Err(ApiError::validation("`items` takes 1 to 100 versions"));
    }
    let org_id = org.org_id;
    let may = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                let standing = standing(c, input.service_account_id, input.trust_id)
                    .await
                    .map_err(|e| match e.kind {
                        Kind::Unauthenticated => ApiError::not_found(),
                        _ => e,
                    })?;
                let ids: Vec<Uuid> = input.items.iter().map(|i| i.secret_id).collect();
                let versions: Vec<i64> = input.items.iter().map(|i| i.version.into()).collect();
                let given: i64 = sql::query_scalar(concat!(
                    "SELECT count(*) FROM unnest($3::uuid[], $4::bigint[]) AS x (secret_id, version) \
                     JOIN secrets s ON s.org_id = $2 AND s.id = x.secret_id AND s.kind = 'standard' \
                     JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
                     JOIN secret_versions v ON v.org_id = s.org_id AND v.secret_id = s.id AND v.version = x.version \
                     WHERE ($5 OR NOT e.production) AND ",
                    granted!()
                ))
                .bind(input.service_account_id)
                .bind(org_id)
                .bind(&ids)
                .bind(&versions)
                .bind(standing.production)
                .fetch_one(c)
                .await?;
                Ok::<_, ApiError>(usize::try_from(given).is_ok_and(|n| n == ids.len()))
            })
        })
        .await?;
    if may {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}
