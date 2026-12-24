//! AWS calls an agent makes through `/v1/relay`: the gateway signs each one, and the agent gets no AWS credential.
//!
//! The secret is an AWS key or a cloud role with an AWS binding. After the relay's own checks (grant, limits, approval,
//! address, attempt event), the gateway assumes the binding's role for that agent and signs the call (SigV4) for the
//! service and region of its host, which must be one of AWS's own service addresses
//! ([`ls_proxy::aws::model::signing_scope`]).
//!
//! The assumed session can do what the role can, but it can never make further AWS credentials
//! ([`crate::aws_policy::relayed_session_policy`]). It is kept in this process's memory only, for one workspace, agent
//! and binding, until shortly before it ends. The grant is checked again for every call, so a paused agent or an ended
//! grant stops at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use ls_proxy::aws::{Credentials, model};
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::aws::Failure;
use crate::aws_policy::{AwsBinding, relayed_session_policy};
use crate::relay::Relay;

/// A session is not used in its last two minutes, so a call signed with it ends before it does.
const MARGIN_SECS: i64 = 120;
/// Most sessions kept at once.
const MAX_SESSIONS: usize = 4096;

/// Headers that say who signed a request. The gateway writes them; an agent's are dropped.
const SIGNING_HEADERS: [&str; 4] = [
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
];

/// The service and region a call is signed for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    service: String,
    region: String,
}

/// What a call to `url` is signed for; `None` when it is not an `https` address of an AWS service in the partition of
/// the binding's role.
pub(crate) fn scope(binding: &AwsBinding, url: &Url) -> Option<Scope> {
    if url.scheme() != "https" || url.port().is_some() {
        return None;
    }
    let (service, region) = model::signing_scope(url.host_str()?)?;
    let partition = if region.starts_with("cn-") {
        "arn:aws-cn:"
    } else if region.starts_with("us-gov-") {
        "arn:aws-us-gov:"
    } else {
        "arn:aws:"
    };
    binding
        .role_arn
        .starts_with(partition)
        .then_some(Scope { service, region })
}

/// Drops the agent's own signing headers.
pub(crate) fn drop_signing_headers(headers: &mut HeaderMap) {
    for name in SIGNING_HEADERS {
        headers.remove(name);
    }
}

/// Whether a call that reads by its method names an AWS action somewhere else. Many AWS services run the `Action` of a
/// query or body, or the `X-Amz-Target` header, whatever the method, so limits that allow `GET` would let through a
/// delete.
pub(crate) fn hides_an_action(
    method: &Method,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && (!body.is_empty()
            || headers.contains_key("x-amz-target")
            || url
                .query_pairs()
                .any(|(name, _)| name.eq_ignore_ascii_case("action")))
}

/// One agent's use of one binding of a workspace. Every part of the binding a session depends on is in it, so a changed
/// binding or a new version of the key starts a new session.
#[derive(Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    org_id: Uuid,
    agent_id: Uuid,
    secret_id: Uuid,
    version: u32,
    by_role: bool,
    role_arn: String,
    region: String,
    external_id: Option<String>,
}

/// The sessions of this process. No `Debug`: it holds credentials.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<SessionKey, (Arc<Credentials>, i64)>>);

impl Sessions {
    fn get(&self, key: &SessionKey, now: i64) -> Option<Arc<Credentials>> {
        let mut all = self.0.lock().ok()?;
        all.retain(|_, (_, ends)| *ends - MARGIN_SECS > now);
        all.get(key).map(|(creds, _)| creds.clone())
    }

    fn put(&self, key: SessionKey, creds: Arc<Credentials>, ends: i64) {
        if let Ok(mut all) = self.0.lock() {
            if all.len() >= MAX_SESSIONS {
                all.clear();
            }
            all.insert(key, (creds, ends));
        }
    }
}

/// The credentials that sign `agent_id`'s calls through `binding`: the ones in memory, or a new session of its role.
pub(crate) async fn session(
    relay: &Relay,
    agent_id: Uuid,
    binding: &AwsBinding,
) -> Result<Arc<Credentials>, Failure> {
    let key = SessionKey {
        org_id: relay.bindings().org_id,
        agent_id,
        secret_id: binding.secret_id,
        version: binding.version,
        by_role: binding.sign_in == crate::aws_policy::AwsSignIn::Role,
        role_arn: binding.role_arn.clone(),
        region: binding.region.clone(),
        external_id: binding.external_id.clone(),
    };
    let sessions = &relay.aws().sessions;
    if let Some(creds) = sessions.get(&key, OffsetDateTime::now_utc().unix_timestamp()) {
        return Ok(creds);
    }
    let (creds, ends) = crate::aws::assume(
        relay,
        binding,
        crate::aws::session_name(agent_id),
        relayed_session_policy(),
        binding.max_duration_secs,
    )
    .await?;
    let creds = Arc::new(creds);
    sessions.put(key, creds.clone(), ends);
    Ok(creds)
}

/// The headers that sign the call. `headers` must be the ones that are sent, without [`SIGNING_HEADERS`].
pub(crate) fn sign(
    creds: &Credentials,
    scope: &Scope,
    method: &Method,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
) -> Vec<(HeaderName, HeaderValue)> {
    let sent: Vec<(&str, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let sent: Vec<(&str, &str)> = sent.iter().map(|(n, v)| (*n, v.as_str())).collect();
    crate::aws_sign::sign(
        creds,
        &scope.region,
        &scope.service,
        method,
        url,
        &sent,
        body,
        SystemTime::now(),
    )
}

#[cfg(test)]
#[path = "aws_calls_tests.rs"]
mod tests;
