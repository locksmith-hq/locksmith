//! The API shows only public ids (owner, 2026-12-08). Handlers work with uuids; this layer, at the edge of every `/v1`
//! route a person's client calls, swaps them:
//!
//! - in a request, a public id in the path, the query or a JSON body becomes its row's uuid (kinds a handler already
//!   takes by public id, [`public_id::IN_API`], are left for the handler);
//! - in a response, every uuid in a JSON body (values, object keys, uuids inside text) and in `Location` becomes its
//!   row's public id.
//!
//! Both look ids up in `public_ids` (migration 0057), which holds every row's pair, deleted rows included. A public id
//! with no row becomes a fresh uuid that names nothing, so the handler answers as it does for an unknown id. A request
//! without a credential that holds (a token that verifies, the service token, the dev org header) is not looked up:
//! its ids become such uuids too, and the handler refuses it before reading anything, so an attempt from outside never
//! touches the database.
//!
//! A uuid with no public id that is still in a response is a leak. A debug build (local runs and tests) panics naming
//! where it was, so a test that reaches it fails; a release build logs where it was and sends it.
//!
//! Left alone: `/internal` (service calls name rows by uuid), the OAuth flows and the token endpoints machines call
//! (`/v1/oauth`, `/v1/agent-tokens`, `/v1/workload-tokens`, `/v1/service-account-tokens` and `/v1/service-account-tokens/api-key`,
//! `/v1/service-account-reads`), the `/mcp` endpoint, the ledger copy
//! (`/v1/audit/ledger`, owners and admins only), whose chain digests cover the ids the ledger holds, and the
//! diagnostics logs (`/v1/admin/diagnostics/`, owners and admins of a self-hosted install), which are operational text. The uuids sealing binds a value
//! to travel as base64 (`*_ref` fields), which this layer neither reads nor changes.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use moka::sync::Cache;
use serde_json::Value;
use uuid::Uuid;

use crate::app::{AppState, BODY_LIMIT_BYTES};
use crate::db::sql;
use crate::problem::{ApiError, Kind as ProblemKind};
use crate::public_id::Kind;

/// Whether the layer handles `path`.
pub fn applies(path: &str) -> bool {
    path.starts_with("/v1/")
        && !path.starts_with("/v1/oauth")
        && path != "/v1/agent-tokens"
        && path != "/v1/workload-tokens"
        && path != "/v1/service-account-tokens"
        && path != "/v1/service-account-tokens/api-key"
        && path != "/v1/scan/jobs"
        && path != "/v1/scan/reports"
        && path != "/v1/service-account-reads"
        // The ledger copy: its digests cover the ledger's own ids, so they stay as they are.
        && path != "/v1/audit/ledger"
        // Diagnostics logs: operational text, with the install's own ids in it, and exports far
        // larger than any JSON body this layer reads.
        && !path.starts_with(crate::api::diagnostics::PATH_PREFIX)
}

/// Whether a request carries a credential that holds: a human bearer token that verifies against the issuer's keys,
/// the gateway's service token, a live API key, a service account token this server signed, or the dev-only org header where dev auth is on. Only a well-formed API
/// key is looked up in the database, by its hash; none of the other checks reads it, so a stranger's request, with or
/// without a made-up token, does not reach it here. The `/v1` routes that take no credential (an invite preview, a share
/// link, a password reset, the setup claim) name nothing by public id.
async fn credentialed(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let service = state.service_token().is_some_and(|expected| {
            ls_service::auth::bearer(value.as_bytes()).is_some_and(|t| expected.matches(t))
        });
        return service
            || crate::service_auth::sent(state, value.as_bytes()).is_some()
            || crate::api_keys::holds(state, headers).await
            || crate::auth::human_identity(state, value.as_bytes())
                .await
                .is_ok();
    }
    state.dev_auth() && headers.contains_key(crate::auth::DEV_ORG_HEADER)
}

/// The middleware (`axum::middleware::from_fn_with_state`).
pub async fn translate(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !applies(req.uri().path()) {
        return next.run(req).await;
    }
    let req = match to_internal(&state, req).await {
        Ok(req) => req,
        Err(e) => return e.into_response(),
    };
    let path = req.uri().path().to_owned();
    let resp = next.run(req).await;
    match to_public(&state, &path, resp).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

// ---- requests ----

/// A public id the layer takes from a request: one whose kind's handler takes uuids.
fn requested(s: &str) -> bool {
    Kind::of_public(s).is_some_and(|k| !k.in_api())
}

async fn to_internal(state: &AppState, req: Request) -> Result<Request, ApiError> {
    let (mut parts, body) = req.into_parts();
    let json = is_json(parts.headers.get(header::CONTENT_TYPE));
    let bytes = if json {
        Some(
            to_bytes(body, BODY_LIMIT_BYTES)
                .await
                .map_err(|_| ApiError::bare(ProblemKind::PayloadTooLarge))?,
        )
    } else {
        None
    };
    let mut body_value: Option<Value> = bytes.as_ref().and_then(|b| serde_json::from_slice(b).ok());

    let mut wanted = BTreeSet::new();
    let path = parts.uri.path().to_owned();
    for seg in path.split('/') {
        if requested(seg) {
            wanted.insert(seg.to_owned());
        }
    }
    let query = parts.uri.query().map(str::to_owned);
    let pairs: Vec<(String, String)> = query
        .as_deref()
        .map(|q| {
            url::form_urlencoded::parse(q.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    for (_, v) in &pairs {
        for part in v.split(',') {
            if requested(part) {
                wanted.insert(part.to_owned());
            }
        }
    }
    if let Some(v) = &body_value {
        collect_public(v, &mut wanted);
    }
    if wanted.is_empty() {
        let body = bytes.map(Body::from).unwrap_or(Body::empty());
        return Ok(Request::from_parts(parts, body));
    }

    // A request without a credential that holds is refused before it reads anything, so its ids are not looked up
    // either: they become uuids that name nothing, as unknown ids do. An attempt from outside never reaches the database.
    let found = if credentialed(state, &parts.headers).await {
        uuids_of(state, wanted.into_iter().collect()).await?
    } else {
        HashMap::new()
    };
    // A public id that names no row becomes a uuid that names none either.
    let swap = |s: &str| -> Option<String> {
        requested(s).then(|| {
            found
                .get(s)
                .copied()
                .unwrap_or_else(Uuid::now_v7)
                .to_string()
        })
    };

    let new_path: Vec<String> = path
        .split('/')
        .map(|seg| swap(seg).unwrap_or_else(|| seg.to_owned()))
        .collect();
    let mut uri = new_path.join("/");
    if query.is_some() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &pairs {
            let v: Vec<String> = v
                .split(',')
                .map(|p| swap(p).unwrap_or_else(|| p.to_owned()))
                .collect();
            ser.append_pair(k, &v.join(","));
        }
        uri.push('?');
        uri.push_str(&ser.finish());
    }
    parts.uri = uri
        .parse::<Uri>()
        .map_err(|_| ApiError::bare(ProblemKind::Internal))?;

    let body = match body_value.as_mut() {
        Some(v) => {
            swap_public(v, &swap);
            let out = serde_json::to_vec(v).map_err(|_| ApiError::bare(ProblemKind::Internal))?;
            parts.headers.remove(header::CONTENT_LENGTH);
            Body::from(out)
        }
        None => bytes.map(Body::from).unwrap_or(Body::empty()),
    };
    Ok(Request::from_parts(parts, body))
}

fn collect_public(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::String(s) if requested(s) => {
            out.insert(s.clone());
        }
        Value::Array(items) => items.iter().for_each(|i| collect_public(i, out)),
        Value::Object(map) => map.values().for_each(|i| collect_public(i, out)),
        _ => {}
    }
}

fn swap_public(v: &mut Value, swap: &impl Fn(&str) -> Option<String>) {
    match v {
        Value::String(s) => {
            if let Some(id) = swap(s) {
                *s = id;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| swap_public(i, swap)),
        Value::Object(map) => map.values_mut().for_each(|i| swap_public(i, swap)),
        _ => {}
    }
}

/// The pairs of uuid and public id this process has read. A pair never changes: `public_ids` takes inserts only and
/// keeps deleted rows' pairs, and it says nothing about who may see the row, which the handler decides. An id with no
/// pair is never kept, since its row may be created a moment later.
#[derive(Clone)]
pub struct PublicIds {
    by_uuid: Cache<Uuid, Arc<str>>,
    by_public: Cache<Arc<str>, Uuid>,
}

/// The most pairs kept, in each direction (roughly 10 MB when full).
const PAIRS_KEPT: u64 = 50_000;

impl Default for PublicIds {
    fn default() -> Self {
        Self {
            by_uuid: Cache::new(PAIRS_KEPT),
            by_public: Cache::new(PAIRS_KEPT),
        }
    }
}

impl PublicIds {
    fn keep(&self, id: Uuid, public: &str) {
        let public: Arc<str> = public.into();
        self.by_uuid.insert(id, public.clone());
        self.by_public.insert(public, id);
    }
}

async fn uuids_of(
    state: &AppState,
    mut publics: Vec<String>,
) -> Result<HashMap<String, Uuid>, ApiError> {
    let cache = state.public_ids();
    let mut found = HashMap::new();
    publics.retain(|p| match cache.by_public.get(p.as_str()) {
        Some(id) => {
            found.insert(p.clone(), id);
            false
        }
        None => true,
    });
    if publics.is_empty() {
        return Ok(found);
    }
    let rows: Vec<(String, Uuid)> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_as("SELECT public_id, id FROM public_ids WHERE public_id = ANY($1)")
                    .bind(publics)
                    .fetch_all(c)
                    .await
            })
        })
        .await?;
    for (public, id) in rows {
        cache.keep(id, &public);
        found.insert(public, id);
    }
    Ok(found)
}

/// The arguments of a hub MCP tool call, with the public id in each `*_id` argument turned into its row's uuid; a uuid
/// stays as it is. Runs before anything reads the arguments (the scope, limit and approval checks included). A public
/// id that names no row is a `404`, as another org's is; one of the wrong kind stays, and the tool refuses it.
pub async fn arguments_to_uuids(
    state: &AppState,
    args: &mut serde_json::Map<String, Value>,
) -> Result<(), ApiError> {
    let named = |key: &str, v: &Value| -> Option<String> {
        let s = v.as_str()?;
        Kind::of_attr(key)
            // A grant on a whole environment or project keeps its own prefix.
            .is_some_and(|k| k.is(s) || (k == Kind::Grant && Kind::ScopeGrant.is(s)))
            .then(|| s.to_owned())
    };
    let wanted: Vec<String> = args.iter().filter_map(|(k, v)| named(k, v)).collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let found = uuids_of(state, wanted).await?;
    for (k, v) in args.iter_mut() {
        if let Some(s) = named(k, v) {
            let id = found.get(&s).ok_or_else(ApiError::not_found)?;
            *v = Value::String(id.to_string());
        }
    }
    Ok(())
}

/// A hub MCP tool's answer with every row named by its public id. A uuid without one stays.
pub async fn answer_to_public(state: &AppState, v: &mut Value) -> Result<(), ApiError> {
    let kept = kept("");
    let mut ids = BTreeSet::new();
    collect_uuids(v, &kept, &mut ids);
    if !ids.is_empty() {
        let found = publics_of(state, ids.into_iter().collect()).await?;
        swap_uuids(v, &kept, &found, &mut Vec::new(), "$".to_owned());
    }
    Ok(())
}

// ---- responses ----

async fn to_public(state: &AppState, path: &str, resp: Response) -> Result<Response, ApiError> {
    let (mut parts, body) = resp.into_parts();
    let location = parts
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let json = is_json(parts.headers.get(header::CONTENT_TYPE));
    if !json && location.as_deref().is_none_or(|l| uuids_in(l).is_empty()) {
        return Ok(Response::from_parts(parts, body));
    }
    let bytes: Bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| ApiError::bare(ProblemKind::Internal))?;
    let mut value: Option<Value> = if json {
        serde_json::from_slice(&bytes).ok()
    } else {
        None
    };

    let mut ids = BTreeSet::new();
    if let Some(l) = &location {
        ids.extend(uuids_in(l));
    }
    if let Some(v) = &value {
        collect_uuids(v, &kept(path), &mut ids);
    }
    if ids.is_empty() {
        return Ok(Response::from_parts(parts, Body::from(bytes)));
    }
    let found = publics_of(state, ids.into_iter().collect()).await?;

    let mut leaks = Vec::new();
    if let Some(l) = &location {
        let new = replace_uuids(l, &found, &mut leaks, "Location");
        if let Ok(h) = HeaderValue::from_str(&new) {
            parts.headers.insert(header::LOCATION, h);
        }
    }
    let body = match value.as_mut() {
        Some(v) => {
            swap_uuids(v, &kept(path), &found, &mut leaks, "$".to_owned());
            parts.headers.remove(header::CONTENT_LENGTH);
            Body::from(serde_json::to_vec(v).map_err(|_| ApiError::bare(ProblemKind::Internal))?)
        }
        None => Body::from(bytes),
    };
    if !leaks.is_empty() {
        tracing::error!(path, at = ?leaks, "a response names a row by uuid: it has no public id");
        // Debug builds (local runs and every test) stop here, so a test that reaches a leak fails.
        debug_assert!(
            leaks.is_empty(),
            "{path}: internal id in the response at {}",
            leaks.join(", ")
        );
    }
    Ok(Response::from_parts(parts, body))
}

async fn publics_of(
    state: &AppState,
    mut ids: Vec<Uuid>,
) -> Result<HashMap<Uuid, String>, ApiError> {
    let cache = state.public_ids();
    let mut found = HashMap::new();
    ids.retain(|id| match cache.by_uuid.get(id) {
        Some(public) => {
            found.insert(*id, public.to_string());
            false
        }
        None => true,
    });
    if ids.is_empty() {
        return Ok(found);
    }
    let rows: Vec<(Uuid, String)> = state
        .db()
        .without_org(move |c| {
            Box::pin(async move {
                sql::query_as("SELECT id, public_id FROM public_ids WHERE id = ANY($1)")
                    .bind(ids)
                    .fetch_all(c)
                    .await
            })
        })
        .await?;
    for (id, public) in rows {
        cache.keep(id, &public);
        found.insert(id, public);
    }
    Ok(found)
}

/// Keys whose values are text a person wrote: a uuid typed into a name is not an id, so it is left as written.
const FREE_TEXT: &[&str] = &[
    "name",
    "description",
    "reason",
    "note",
    "title",
    "body",
    "label",
    "email",
];

/// Keys whose values are another system's own: where a sync writes on the provider's side, and the provider's examples.
/// A provider may name its things by uuid (a Netlify site), which is not a row of ours. `install_url` is the provider's
/// page that adds our app to a company's account, and names both by the provider's ids.
const PROVIDER_TEXT: &[&str] = &["scope", "example", "install_url"];

/// Keys whose values an agent gives: the id it has for a conversation is a uuid for most of them.
const AGENT_TEXT: &[&str] = &["conversation"];

/// The keys left as written in the answer to `path`: free text, what a provider or an agent names itself, and the choices a provider
/// lists for a picker (`/v1/connections/{id}/options/{field}`, whose `value` is the provider's id).
fn kept(path: &str) -> Vec<&'static str> {
    let mut keys = [FREE_TEXT, PROVIDER_TEXT, AGENT_TEXT].concat();
    if path.starts_with("/v1/connections/") && path.contains("/options/") {
        keys.push("value");
    }
    keys
}

fn collect_uuids(v: &Value, kept: &[&str], out: &mut BTreeSet<Uuid>) {
    match v {
        Value::String(s) => out.extend(uuids_in(s)),
        Value::Array(items) => items.iter().for_each(|i| collect_uuids(i, kept, out)),
        Value::Object(map) => {
            for (k, v) in map {
                out.extend(uuids_in(k));
                if !kept.contains(&k.as_str()) {
                    collect_uuids(v, kept, out);
                }
            }
        }
        _ => {}
    }
}

fn swap_uuids(
    v: &mut Value,
    kept: &[&str],
    found: &HashMap<Uuid, String>,
    leaks: &mut Vec<String>,
    at: String,
) {
    match v {
        Value::String(s) => {
            if !uuids_in(s).is_empty() {
                *s = replace_uuids(s, found, leaks, &at);
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                swap_uuids(item, kept, found, leaks, format!("{at}[{i}]"));
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut item) in old {
                let key = if uuids_in(&k).is_empty() {
                    k
                } else {
                    replace_uuids(&k, found, leaks, &format!("{at} (a key)"))
                };
                if !kept.contains(&key.as_str()) {
                    swap_uuids(&mut item, kept, found, leaks, format!("{at}.{key}"));
                }
                map.insert(key, item);
            }
        }
        _ => {}
    }
}

/// `s` with each uuid in it replaced by its public id. A uuid with none stays, and `at` is noted as a leak.
fn replace_uuids(
    s: &str,
    found: &HashMap<Uuid, String>,
    leaks: &mut Vec<String>,
    at: &str,
) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for (start, id) in uuid_spans(s) {
        out.push_str(&s[last..start]);
        match found.get(&id) {
            Some(public) => out.push_str(public),
            None => {
                leaks.push(at.to_owned());
                out.push_str(&s[start..start + 36]);
            }
        }
        last = start + 36;
    }
    out.push_str(&s[last..]);
    out
}

/// The uuids written in `s` (hyphenated, either case), each standing alone: no hex digit or hyphen right before or
/// after it.
fn uuids_in(s: &str) -> Vec<Uuid> {
    uuid_spans(s).into_iter().map(|(_, id)| id).collect()
}

fn uuid_spans(s: &str) -> Vec<(usize, Uuid)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    if b.len() < 36 {
        return out;
    }
    let mut i = 0;
    while i + 36 <= b.len() {
        let alone_before = i == 0 || !(b[i - 1].is_ascii_hexdigit() || b[i - 1] == b'-');
        let alone_after =
            i + 36 == b.len() || !(b[i + 36].is_ascii_hexdigit() || b[i + 36] == b'-');
        if alone_before
            && alone_after
            && shaped(&b[i..i + 36])
            && let Ok(id) = Uuid::try_parse_ascii(&b[i..i + 36])
        {
            out.push((i, id));
            i += 36;
            continue;
        }
        i += 1;
    }
    out
}

fn shaped(b: &[u8]) -> bool {
    b.iter().enumerate().all(|(i, c)| match i {
        8 | 13 | 18 | 23 => *c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}

fn is_json(v: Option<&HeaderValue>) -> bool {
    v.and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_whole_uuids() {
        let a = "0198c0de-0000-7000-8000-000000000001";
        assert_eq!(uuids_in(a).len(), 1);
        assert_eq!(uuids_in(&format!("/v1/projects/{a}/environments")).len(), 1);
        assert_eq!(uuids_in(&format!("agent:{a}")).len(), 1);
        assert!(uuids_in(&format!("{a}0")).is_empty());
        assert!(uuids_in(&format!("f{a}")).is_empty());
        assert!(uuids_in("0198c0de00007000800000000000000100000").is_empty());
        assert_eq!(uuids_in(&a.to_uppercase()).len(), 1);
    }

    #[test]
    fn replaces_and_notes_leaks() {
        let a: Uuid = "0198c0de-0000-7000-8000-000000000001".parse().unwrap();
        let b: Uuid = "0198c0de-0000-7000-8000-000000000002".parse().unwrap();
        let found = HashMap::from([(a, "prj_AAAAAAAAAAAAAA".to_owned())]);
        let mut leaks = Vec::new();
        let mut v =
            serde_json::json!({ "id": a, "list": [format!("agent:{a}")], (b.to_string()): 1 });
        swap_uuids(&mut v, FREE_TEXT, &found, &mut leaks, "$".into());
        assert_eq!(v["id"], "prj_AAAAAAAAAAAAAA");
        assert_eq!(v["list"][0], "agent:prj_AAAAAAAAAAAAAA");
        assert_eq!(leaks, ["$ (a key)"]);
    }

    #[test]
    fn leaves_a_provider_s_own_ids_as_they_are() {
        let site = "3b4c1a2d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
        let ours: Uuid = "0198c0de-0000-7000-8000-000000000001".parse().unwrap();
        let found = HashMap::from([(ours, "cnx_AAAAAAAAAAAAAA".to_owned())]);
        let mut v = serde_json::json!({ "connection_id": ours, "scope": { "site_id": site } });
        v["install_url"] = format!("https://provider.example/install?tenant={site}").into();
        let mut ids = BTreeSet::new();
        collect_uuids(&v, &kept("/v1/syncs"), &mut ids);
        assert_eq!(ids, BTreeSet::from([ours]));
        let mut leaks = Vec::new();
        swap_uuids(&mut v, &kept("/v1/syncs"), &found, &mut leaks, "$".into());
        assert!(leaks.is_empty());
        assert_eq!(v["scope"]["site_id"], site);
        assert!(v["install_url"].as_str().unwrap().ends_with(site));
        assert_eq!(v["connection_id"], "cnx_AAAAAAAAAAAAAA");
        // A picker's choices keep the provider's ids; elsewhere a `value` is still checked.
        let choices = serde_json::json!({ "items": [{ "value": site, "label": "web" }] });
        let mut ids = BTreeSet::new();
        collect_uuids(
            &choices,
            &kept("/v1/connections/x/options/site_id"),
            &mut ids,
        );
        assert!(ids.is_empty());
        collect_uuids(&choices, &kept("/v1/settings"), &mut ids);
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn scope() {
        assert!(applies("/v1/projects"));
        assert!(!applies("/internal/v1/agent-access"));
        assert!(!applies("/v1/oauth/token"));
        assert!(!applies("/v1/agent-tokens"));
        assert!(!applies("/mcp/x"));
        assert!(requested("prj_AAAAAAAAAAAAAA"));
        assert!(!requested("org_AAAAAAAAAAAAAA"), "orgs are a handler's own");
    }
}

// ---- tests written against uuids ----

/// For this crate's own integration tests only (feature `test-uuid-responses`, which only its dev-dependency on itself
/// turns on): most of them were written when responses carried uuids, so this outer layer turns the public ids of
/// kinds no handler names by public id back into uuids before a test reads them. [`translate`] runs inside it, so its
/// leak check still sees every response. A request with `x-test-public-ids` gets the public response.
#[cfg(feature = "test-uuid-responses")]
pub async fn back_to_uuids(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let keep = req.headers().contains_key("x-test-public-ids") || !applies(req.uri().path());
    let resp = next.run(req).await;
    if keep {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let location = parts
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if let Some(l) = location {
        let mut wanted = BTreeSet::new();
        test_compat::collect(&Value::String(l.clone()), &mut wanted);
        if let Ok(found) = uuids_of(&state, wanted.into_iter().collect()).await {
            let mut v = Value::String(l);
            test_compat::swap(&mut v, &found);
            if let Some(h) = v.as_str().and_then(|s| HeaderValue::from_str(s).ok()) {
                parts.headers.insert(header::LOCATION, h);
            }
        }
    }
    if !is_json(parts.headers.get(header::CONTENT_TYPE)) {
        return Response::from_parts(parts, body);
    }
    let Ok(bytes) = to_bytes(body, usize::MAX).await else {
        return ApiError::bare(ProblemKind::Internal).into_response();
    };
    let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) else {
        return Response::from_parts(parts, Body::from(bytes));
    };
    let mut wanted = BTreeSet::new();
    test_compat::collect(&v, &mut wanted);
    if wanted.is_empty() {
        return Response::from_parts(parts, Body::from(bytes));
    }
    let Ok(found) = uuids_of(&state, wanted.into_iter().collect()).await else {
        return ApiError::bare(ProblemKind::Internal).into_response();
    };
    test_compat::swap(&mut v, &found);
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(
        parts,
        Body::from(serde_json::to_vec(&v).unwrap_or_default()),
    )
}

#[cfg(feature = "test-uuid-responses")]
mod test_compat {
    use super::*;

    /// The public ids written in `s` whose kind's handler takes uuids, with where each starts.
    fn spans(s: &str) -> Vec<(usize, usize)> {
        let b = s.as_bytes();
        let mut out = Vec::new();
        for (i, c) in b.iter().enumerate() {
            if *c != b'_' {
                continue;
            }
            for plen in [2usize, 3] {
                if i < plen || i + 1 + crate::public_id::RANDOM_CHARS > b.len() {
                    continue;
                }
                let start = i - plen;
                let end = i + 1 + crate::public_id::RANDOM_CHARS;
                let before_ok = start == 0 || !b[start - 1].is_ascii_alphanumeric();
                let after_ok = end == b.len() || !b[end].is_ascii_alphanumeric();
                if before_ok && after_ok && requested(&s[start..end]) {
                    out.push((start, end));
                }
            }
        }
        out
    }

    pub(super) fn collect(v: &Value, out: &mut BTreeSet<String>) {
        match v {
            Value::String(s) => {
                for (a, b) in spans(s) {
                    out.insert(s[a..b].to_owned());
                }
            }
            Value::Array(items) => items.iter().for_each(|i| collect(i, out)),
            Value::Object(map) => {
                for (k, v) in map {
                    for (a, b) in spans(k) {
                        out.insert(k[a..b].to_owned());
                    }
                    collect(v, out);
                }
            }
            _ => {}
        }
    }

    fn replace(s: &str, found: &HashMap<String, Uuid>) -> String {
        let mut out = String::with_capacity(s.len());
        let mut last = 0;
        for (a, b) in spans(s) {
            out.push_str(&s[last..a]);
            match found.get(&s[a..b]) {
                Some(id) => out.push_str(&id.to_string()),
                None => out.push_str(&s[a..b]),
            }
            last = b;
        }
        out.push_str(&s[last..]);
        out
    }

    pub(super) fn swap(v: &mut Value, found: &HashMap<String, Uuid>) {
        match v {
            Value::String(s) => *s = replace(s, found),
            Value::Array(items) => items.iter_mut().for_each(|i| swap(i, found)),
            Value::Object(map) => {
                let old = std::mem::take(map);
                for (k, mut item) in old {
                    swap(&mut item, found);
                    map.insert(replace(&k, found), item);
                }
            }
            _ => {}
        }
    }
}
