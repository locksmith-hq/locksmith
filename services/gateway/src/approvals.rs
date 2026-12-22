//! Relay calls a limits rule holds for a person's yes (agent data model v2, slice V6).
//!
//! When a grant's limits answer `approve`, the relay asks the control plane what to do
//! (`POST /internal/v1/gateway/relay-approvals`, the service token and the org header): `pass` lets the call
//! through (a person approved this exact call, set aside there, or the rule), `waiting` and `denied` name the approval
//! (`apv_...`) so the agent can tell its person where to look, `busy` says the agent has too many open.
//!
//! Hashes and a preview leave the gateway: the SHA-256 of the method, URL and body, the SHA-256 of the holding rule, the
//! method, host and path (no query), and what the body says ([`body_preview`]), so the person deciding sees what they
//! let through. The body never has the relayed key in it (the gateway puts that in later), and anything in it that is
//! named or shaped like a credential is cut out here, before it leaves. Headers never leave. Fail closed: no answer refuses the call as `approval_required`.
//!
//! A pass for one exact call is set aside when the gateway asks. If the call then fails before it is sent upstream
//! (the binding or origin refuses it, or the key can't be decrypted), the gateway gives the pass back
//! (`POST .../relay-approvals/release`), so the person needn't approve again. Once the call is sent, the pass is
//! used, whatever the upstream answers.

use std::future::Future;
use std::pin::Pin;
use std::sync::LazyLock;
use std::time::Duration;

use ls_redact::shapes::{REDACTED, Redactor};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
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
/// Longest text of a body in a preview, in bytes (the control plane's limit).
const MAX_BODY_TEXT: usize = 4096;
/// The part of a longer body that is read for its preview.
const MAX_BODY_READ: usize = 256 * 1024;

/// A held call, as the relay saw it.
pub struct HeldCall<'a> {
    pub agent_id: Uuid,
    pub token_jti: Option<Uuid>,
    pub secret_id: Uuid,
    pub rule_sha256: &'a str,
    pub method: &'a str,
    pub url: &'a url::Url,
    /// The call's `Content-Type`, which says how to read the body.
    pub content_type: Option<&'a str>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<BodyPreview>,
}

/// What a person sees of a held call's body.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct BodyPreview {
    /// The body as text, credentials cut out; absent when it is not text.
    #[serde(skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    /// The whole body's size in bytes.
    bytes: u64,
    /// The text is only the start of the body.
    truncated: bool,
    /// Something was cut out of the text.
    redacted: bool,
}

/// Emails and addresses stay: whom a call is about is what the person decides on.
static REDACT: LazyLock<Redactor> =
    LazyLock::new(|| Redactor::from_env().0.with_personal_data(true));

/// What `body` says, for the person deciding. A JSON or form body is read by field, so a field named for a credential
/// loses its whole value; any other text is scanned for credentials by their form. A body that is not text, a
/// multipart one (it holds files) or an XML one (a credential in it has no form to know it by) gives its size only.
pub fn body_preview(content_type: Option<&str>, body: &[u8]) -> Option<BodyPreview> {
    if body.is_empty() {
        return None;
    }
    let kind = content_type
        .and_then(|c| c.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let read = body.get(..MAX_BODY_READ).unwrap_or(body);
    let text = if kind.starts_with("multipart/") {
        None
    } else {
        text_of(read, read.len() < body.len())
            .filter(|t| !is_xml(&kind, t))
            .map(|t| readable(&kind, t))
    };
    let shown = text.map(|t| {
        let end = t.floor_char_boundary(MAX_BODY_TEXT);
        let cut = end < t.len();
        let mut t = t;
        t.truncate(end);
        (t, cut)
    });
    Some(BodyPreview {
        bytes: body.len() as u64,
        truncated: shown.as_ref().is_some_and(|(_, cut)| *cut) || read.len() < body.len(),
        redacted: shown.as_ref().is_some_and(|(t, _)| t.contains(REDACTED)),
        text: shown.map(|(t, _)| t),
    })
}

fn is_xml(kind: &str, text: &str) -> bool {
    kind.contains("xml")
        || text
            .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            .starts_with('<')
}

/// `bytes` as text without control characters, or nothing. When `cut`, a character split at the end is left out.
fn text_of(bytes: &[u8], cut: bool) -> Option<&str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) if cut && e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let odd = |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t');
    (!text.contains(odd)).then_some(text)
}

fn readable(kind: &str, text: &str) -> String {
    let shown = if let Some(json) = serde_json::from_str(text)
        .ok()
        .and_then(|r| shown_json(r, 0))
    {
        serde_json::to_string_pretty(&json).unwrap_or_default()
    } else if kind == "application/x-www-form-urlencoded" {
        let lines: Vec<String> = url::form_urlencoded::parse(text.as_bytes())
            .map(|(name, value)| {
                let shown = REDACT.redact_field(&name, &value);
                // A value over several lines must not read as another field.
                format!("{}={}", REDACT.scrub(&name), shown).replace(['\r', '\n'], " ")
            })
            .collect();
        lines.join("\n")
    } else {
        REDACT.scrub(text).into_owned()
    };
    visible(&shown)
}

/// `text` with every character that hides or reorders others written out (`\u{202e}`), so what a person reads is what
/// is sent. Decoding a JSON or form body can bring in such characters, and controls the control plane refuses.
fn visible(text: &str) -> String {
    let hidden = |c: char| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c,
                '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Deepest JSON read by field; a deeper body is shown as plain text, scanned for credentials.
const MAX_JSON_DEPTH: usize = 32;

/// A JSON body as it is shown: every field in its order, one given twice shown twice (which of the two the service
/// reads is its choice), and numbers digit for digit.
enum Shown<'a> {
    Object(Vec<(String, Shown<'a>)>),
    Array(Vec<Shown<'a>>),
    Text(String),
    Other(&'a RawValue),
}

impl Serialize for Shown<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Object(fields) => s.collect_map(fields.iter().map(|(name, value)| (name, value))),
            Self::Array(items) => s.collect_seq(items),
            Self::Text(t) => s.serialize_str(t),
            Self::Other(raw) => raw.serialize(s),
        }
    }
}

/// The fields of an object, in order and with their repeats.
struct Fields<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(Read)
    }
}

fn shown_json(raw: &RawValue, depth: usize) -> Option<Shown<'_>> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    let json = raw.get();
    Some(match json.as_bytes().first()? {
        b'{' => {
            let Fields(fields) = serde_json::from_str(json).ok()?;
            let shown = fields.into_iter().map(|(name, value)| {
                // `null` and `true` say nothing secret, and a person may need them (`"private": true`).
                let plain = matches!(value.get(), "null" | "true" | "false");
                let value = if !plain && REDACT.is_denied_name(&name) {
                    Shown::Text(REDACTED.into())
                } else {
                    shown_json(value, depth + 1)?
                };
                // A credential can be a name too (`{"<token>": {...}}`).
                Some((REDACT.scrub(&name).into_owned(), value))
            });
            Shown::Object(shown.collect::<Option<_>>()?)
        }
        b'[' => {
            let items: Vec<&RawValue> = serde_json::from_str(json).ok()?;
            let shown = items.into_iter().map(|v| shown_json(v, depth + 1));
            Shown::Array(shown.collect::<Option<_>>()?)
        }
        b'"' => {
            let text: String = serde_json::from_str(json).ok()?;
            Shown::Text(REDACT.scrub(&text).into_owned())
        }
        _ => Shown::Other(raw),
    })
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
                    body: body_preview(call.content_type, call.body),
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

    const JSON: Option<&str> = Some("application/json; charset=utf-8");

    #[test]
    fn a_json_body_is_shown_without_its_credentials() {
        let key = format!("sk_live_{}", "a1".repeat(12));
        let body = serde_json::json!({
            "amount": 4200,
            "to": "dana@acme.test",
            "private": true,
            "customer_id": "cus_12",
            "password": "canary-pass-1",
            "nested": [{ "api_key": { "a": "canary-key-2" }, "note": format!("use {key}") }],
        });
        let p = body_preview(JSON, body.to_string().as_bytes()).unwrap();
        let text = p.text.unwrap();
        for shown in ["4200", "dana@acme.test", "\"private\": true", "cus_12"] {
            assert!(text.contains(shown), "{shown} in {text}");
        }
        for hidden in ["canary-pass-1", "canary-key-2", key.as_str()] {
            assert!(!text.contains(hidden), "{text}");
        }
        assert!(p.redacted && !p.truncated);
        assert_eq!(p.bytes, body.to_string().len() as u64);
    }

    #[test]
    fn a_form_and_a_plain_text_are_shown_without_their_credentials() {
        let form = b"amount=20&client_secret=canary%20form&memo=a%0Ab";
        let p = body_preview(Some("application/x-www-form-urlencoded"), form).unwrap();
        assert_eq!(
            p.text.as_deref(),
            Some("amount=20\nclient_secret=[REDACTED]\nmemo=a b")
        );
        let p = body_preview(None, b"deploy now, token: canary-plain-3").unwrap();
        let text = p.text.unwrap();
        assert!(
            text.starts_with("deploy now") && !text.contains("canary"),
            "{text}"
        );
    }

    #[test]
    fn a_long_body_is_cut_after_its_credentials_are_out_and_a_binary_one_gives_its_size() {
        // The credential starts before the cut and ends after it.
        let lead = "x ".repeat(MAX_BODY_TEXT / 2 - 5);
        let long = format!("{lead}Bearer {}", "c9".repeat(40));
        let p = body_preview(Some("text/plain"), long.as_bytes()).unwrap();
        let text = p.text.unwrap();
        assert!(p.truncated && text.len() <= MAX_BODY_TEXT && !text.contains("c9"));

        let huge = "é".repeat(MAX_BODY_READ);
        let p = body_preview(None, huge.as_bytes()).unwrap();
        assert!(p.truncated && p.text.is_some());
        assert_eq!(p.bytes, huge.len() as u64);

        for (kind, body) in [
            (None, &[0xff, 0xfe, 0x00][..]),
            (None, &b"a\0b"[..]),
            (Some("multipart/form-data; boundary=x"), &b"--x\r\n"[..]),
        ] {
            let p = body_preview(kind, body).unwrap();
            assert_eq!((p.text, p.bytes), (None, body.len() as u64));
        }
        assert_eq!(body_preview(JSON, b""), None);
    }

    fn text(kind: Option<&str>, body: &str) -> String {
        body_preview(kind, body.as_bytes()).unwrap().text.unwrap()
    }

    /// The agent writes the body, so nothing in it may read as something else.
    #[test]
    fn a_body_cannot_hide_or_disguise_what_it_sends() {
        let t = text(
            JSON,
            r#"{"amount":1000000,"amount":1,"to":12345678901234567891}"#,
        );
        assert_eq!(
            t,
            "{\n  \"amount\": 1000000,\n  \"amount\": 1,\n  \"to\": 12345678901234567891\n}"
        );
        for body in ["{\"to\":\"a\u{202e}b\"}", r#"{"to":"a\u202eb"}"#] {
            assert!(text(JSON, body).contains(r"a\u{202e}b"));
        }
        assert_eq!(text(None, "pay\u{200b}ment"), r"pay\u{200b}ment");
        // Decoded controls, which the control plane refuses, are written out too, or the call could never be approved.
        let form = Some("application/x-www-form-urlencoded");
        assert_eq!(text(form, "memo=a%00b%1b"), r"memo=a\u{0}b\u{1b}");
        for (escaped, shown) in [(r"\u007f", r"\u{7f}"), (r"\u0085", r"\u{85}")] {
            assert!(text(JSON, &format!("{{\"m\":\"{escaped}\"}}")).contains(shown));
        }
    }

    #[test]
    fn a_credential_in_a_field_name_or_in_xml_is_not_shown() {
        let [a, b] = ["a1", "b2"].map(|x| format!("sk_live_{}", x.repeat(12)));
        let t = text(JSON, &format!(r#"{{"{a}":{{"n":1}},"{b}":{{"n":2}}}}"#));
        assert!(!t.contains("sk_live_"), "{t}");
        assert!(t.contains("\"n\": 1") && t.contains("\"n\": 2"), "{t}");
        let xml = "<Login><Password>canary-xml</Password></Login>";
        for kind in [
            Some("application/soap+xml"),
            Some("text/xml"),
            Some("text/plain"),
            None,
        ] {
            assert_eq!(body_preview(kind, xml.as_bytes()).unwrap().text, None);
        }
    }

    #[test]
    fn a_very_deep_body_is_shown_as_plain_text() {
        let deep = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        assert!(text(JSON, &deep).starts_with("[[["));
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
