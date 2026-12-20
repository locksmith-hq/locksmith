//! Relay calls a limits rule holds for a person's yes (agent data model v2, slice V6).
//!
//! When a grant's limits answer `approve`, the relay asks the control plane what to do
//! (`POST /internal/v1/gateway/relay-approvals`, the service token and the org header): `pass` lets the call
//! through (a person approved this exact call, set aside there, or the rule), `waiting` and `denied` name the approval
//! (`apv_...`) so the agent can tell its person where to look, `busy` says the agent has too many open.
//!
//! Only hashes and a preview leave the gateway: the SHA-256 of the method, URL and body, the SHA-256 of the holding
//! rule, and the method, host and path (no query). Fail closed: no answer refuses the call as `approval_required`.
//!
//! A pass for one exact call is set aside when the gateway asks. If the call then fails before it is sent upstream
//! (the binding or origin refuses it, or the key can't be decrypted), the gateway gives the pass back
//! (`POST .../relay-approvals/release`), so the person needn't approve again. Once the call is sent, the pass is
//! used, whatever the upstream answers.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::decrypt::ControlPlane;

/// The longest wait for an answer.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// Largest answer read.
const MAX_RESPONSE: usize = 4096;
const PATH: &str = "internal/v1/gateway/relay-approvals";
const RELEASE_PATH: &str = "internal/v1/gateway/relay-approvals/release";
/// Longest host or path sent in a preview (the control plane's limit).
const MAX_PREVIEW_PART: usize = 512;

/// A held call, as the relay saw it.
pub struct HeldCall<'a> {
    pub agent_id: Uuid,
    pub token_jti: Option<Uuid>,
    pub secret_id: Uuid,
    pub rule_sha256: &'a str,
    pub method: &'a str,
    pub url: &'a url::Url,
    pub body: &'a [u8],
}

/// What the control plane answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// Let through; the approval when it was for this exact call, so the pass can be given back if the call fails
    /// before it is sent.
    Pass(Option<String>),
    /// Waiting for a person; the approval's id when the control plane named one.
    Waiting(Option<String>),
    Denied(Option<String>),
    Busy,
}

pub type HeldFuture<'a> = Pin<Box<dyn Future<Output = Option<Held>> + Send + 'a>>;

/// Where held calls are asked. `None` answers refuse the call (fail closed).
pub trait ApprovalSource: Send + Sync {
    fn held<'a>(&'a self, call: HeldCall<'a>) -> HeldFuture<'a>;

    /// Give back a one-call pass the call didn't use (it failed before it was sent). Best effort.
    fn release(
        &self,
        agent_id: Uuid,
        approval_id: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let _ = (agent_id, approval_id);
        Box::pin(async {})
    }
}

/// A one-call pass the relay holds until it sends the call: dropped before then, it gives the pass back.
pub struct PassGuard {
    armed: Option<(std::sync::Arc<dyn ApprovalSource>, Uuid, String)>,
}

impl PassGuard {
    pub fn none() -> Self {
        Self { armed: None }
    }

    pub fn new(
        source: std::sync::Arc<dyn ApprovalSource>,
        agent_id: Uuid,
        approval_id: Option<String>,
    ) -> Self {
        Self {
            armed: approval_id.map(|id| (source, agent_id, id)),
        }
    }

    /// The call is being sent: the pass is used.
    pub fn used(&mut self) {
        self.armed = None;
    }
}

impl Drop for PassGuard {
    fn drop(&mut self) {
        if let Some((source, agent, id)) = self.armed.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move { source.release(agent, id).await });
        }
    }
}

#[derive(Serialize)]
struct Preview<'a> {
    method: &'a str,
    host: &'a str,
    path: &'a str,
}

#[derive(Serialize)]
struct Request<'a> {
    agent_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_jti: Option<Uuid>,
    secret_id: Uuid,
    rule_sha256: &'a str,
    payload_sha256: String,
    preview: Preview<'a>,
}

#[derive(Serialize)]
struct Release {
    agent_id: Uuid,
    approval_id: String,
}

#[derive(Deserialize)]
struct Reply {
    outcome: String,
    #[serde(default)]
    approval_id: Option<String>,
}

/// SHA-256 of the call: method, URL and body, each length-prefixed so no two calls share a hash.
pub fn payload_sha256(method: &str, url: &url::Url, body: &[u8]) -> String {
    let mut h = Sha256::new();
    for part in [method.as_bytes(), url.as_str().as_bytes(), body] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// An approval id as the control plane writes it (`apv_` and 14 letters or digits), else nothing: only that goes
/// back to the agent.
fn approval_ref(id: Option<String>) -> Option<String> {
    id.filter(|id| {
        id.len() == 18
            && id.starts_with("apv_")
            && id[4..].bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

fn cut(s: &str) -> &str {
    if s.len() <= MAX_PREVIEW_PART {
        return s;
    }
    let mut end = MAX_PREVIEW_PART;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl ApprovalSource for ControlPlane {
    fn held<'a>(&'a self, call: HeldCall<'a>) -> HeldFuture<'a> {
        Box::pin(async move {
            let body = serde_json::to_vec(&Request {
                agent_id: call.agent_id,
                token_jti: call.token_jti,
                secret_id: call.secret_id,
                rule_sha256: call.rule_sha256,
                payload_sha256: payload_sha256(call.method, call.url, call.body),
                preview: Preview {
                    method: call.method,
                    host: cut(call.url.host_str().unwrap_or("")),
                    path: cut(call.url.path()),
                },
            })
            .ok()?;
            let asked = self.internal_post_json(PATH, body, MAX_RESPONSE);
            let (status, resp) = match tokio::time::timeout(TIMEOUT, asked).await {
                Ok(Ok(answer)) => answer,
                Ok(Err(e)) => {
                    tracing::warn!(error = ?e, "held relay call could not be asked");
                    return None;
                }
                Err(_) => {
                    tracing::warn!("held relay call timed out");
                    return None;
                }
            };
            if status != 200 {
                tracing::warn!(status, "held relay call refused");
                return None;
            }
            let reply: Reply = serde_json::from_slice(&resp).ok()?;
            Some(match reply.outcome.as_str() {
                "pass" => Held::Pass(approval_ref(reply.approval_id)),
                "waiting" => Held::Waiting(approval_ref(reply.approval_id)),
                "denied" => Held::Denied(approval_ref(reply.approval_id)),
                "busy" => Held::Busy,
                _ => return None,
            })
        })
    }

    fn release(
        &self,
        agent_id: Uuid,
        approval_id: String,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let Ok(body) = serde_json::to_vec(&Release {
                agent_id,
                approval_id,
            }) else {
                return;
            };
            let asked = self.internal_post_json(RELEASE_PATH, body, MAX_RESPONSE);
            match tokio::time::timeout(TIMEOUT, asked).await {
                Ok(Ok((204 | 200, _))) => {}
                Ok(Ok((status, _))) => {
                    tracing::warn!(status, "an unused approval pass was not given back")
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = ?e, "an unused approval pass could not be given back")
                }
                Err(_) => tracing::warn!("giving back an unused approval pass timed out"),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_known_by_its_method_url_and_body() {
        let u = url::Url::parse("https://api.example.com/v1/x?a=1").unwrap();
        let a = payload_sha256("POST", &u, b"{}");
        assert_eq!(a.len(), 64);
        assert_eq!(a, payload_sha256("POST", &u, b"{}"));
        assert_ne!(a, payload_sha256("PUT", &u, b"{}"));
        assert_ne!(a, payload_sha256("POST", &u, b"{ }"));
        let other = url::Url::parse("https://api.example.com/v1/x?a=2").unwrap();
        assert_ne!(a, payload_sha256("POST", &other, b"{}"));
    }

    #[test]
    fn only_an_approval_id_goes_back() {
        assert_eq!(
            approval_ref(Some("apv_abcdefghij1234".into())).as_deref(),
            Some("apv_abcdefghij1234")
        );
        assert_eq!(approval_ref(Some("mrq_abcdefghij1234".into())), None);
        assert_eq!(approval_ref(Some("apv_abc".into())), None);
        assert_eq!(approval_ref(Some("apv_abcdefghij123!".into())), None);
    }

    #[test]
    fn a_long_preview_part_is_cut_on_a_character() {
        let s = "é".repeat(400);
        let c = cut(&s);
        assert!(c.len() <= MAX_PREVIEW_PART);
        assert!(s.starts_with(c));
    }
}
