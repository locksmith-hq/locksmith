//! Elicitation through Smith MCP (design `smith-mcp-elicitation-and-skills`, phase 1).
//!
//! An upstream server on MCP 2026-07-28 may answer a `tools/call` with `input_required`: questions for the user
//! (a form, or a link to a web page) and an opaque `requestState`. The agent's client asks its user and calls the
//! tool again with the answers and that state. Smith MCP relays both ways, one stateless round at a time:
//!
//! * The upstream is told the client takes forms or links only when the agent's own client declared it **and** the
//!   server's settings allow it ([`Modes`]). Links are off by default and need a domain allowlist (ES-2).
//! * What goes to the agent is screened ([`screen`]): sampling and roots are refused (deprecated), a form field that
//!   asks for a secret is refused (the spec says secrets go through a link), links must be `https` to an allowed host
//!   with no user info, no `xn--` label and at most 8 KiB, and Anthropic's limits hold (4 requests a result, 10 a
//!   call, 9 rounds, 64 fields, 4,000 characters a message, 32 KiB a result).
//! * The upstream's `requestState` travels inside the gateway's own state ([`State`]), sealed with AES-256-GCM
//!   ([`Sealer`]): it binds the round to the workspace, agent, server, tool and the arguments' SHA-256, records
//!   whether an approval already covered the call, and expires after 5 minutes. The agent only sees an opaque blob.
//! * The answers are checked against the fields asked ([`check_answers`]) before they go upstream.
//!
//! Smith MCP also asks by itself ([`own_link`]): a link to the request when a call waits for an approval, and a link
//! to the server's page when its credential is missing. An answer is never an approval.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_crypto::SecretKey32;
use ls_crypto::aead::{Aad, Sealed};
use rmcp::model::{
    ClientCapabilities, InputRequest, InputRequests, InputRequiredResult, InputResponses,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use url::Url;

use crate::config::McpUserInput;

/// Most input requests in one result (Anthropic's limit).
pub const MAX_REQUESTS_PER_RESULT: usize = 4;
/// Most input requests over all rounds of one call.
pub const MAX_REQUESTS_PER_CALL: u32 = 10;
/// Most rounds of one call.
pub const MAX_ROUNDS: u32 = 9;
/// Largest `input_required` result the agent gets, the state included.
pub const MAX_RESULT_BYTES: usize = 32 * 1024;
/// Most fields over the forms of one result.
pub const MAX_FIELDS: usize = 64;
/// Longest message, in characters.
pub const MAX_MESSAGE_CHARS: usize = 4000;
/// Longest link, in bytes.
pub const MAX_LINK_BYTES: usize = 8 * 1024;
/// How long a round's state is accepted: above the 4 minutes Anthropic's clients may take.
pub const STATE_TTL: Duration = Duration::from_secs(5 * 60);
/// Longest upstream `requestState` carried, in bytes.
pub const MAX_UPSTREAM_STATE: usize = 16 * 1024;

/// Prefix of the gateway's sealed state (version 1).
const STATE_PREFIX: &str = "lsg1.";
/// HKDF label of the sealing key.
const KEY_LABEL: &str = "locksmith gateway mcp request state v1";

/// Which kinds of question may reach the user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Modes {
    pub form: bool,
    pub url: bool,
}

impl Modes {
    /// What the agent's client declared. An `elicitation` object naming neither mode is form mode (the spec's rule
    /// for clients written before URL mode).
    pub fn of_client(caps: Option<&ClientCapabilities>) -> Self {
        let Some(e) = caps.and_then(|c| c.elicitation.as_ref()) else {
            return Self::default();
        };
        let neither = e.form.is_none() && e.url.is_none();
        Self {
            form: e.form.is_some() || neither,
            url: e.url.is_some(),
        }
    }

    /// What the server's settings let through: forms when allowed, links only when allowed and some host is listed.
    pub fn narrowed(self, input: &McpUserInput) -> Self {
        Self {
            form: self.form && input.forms,
            url: self.url && input.links && !input.link_domains.is_empty(),
        }
    }

    pub fn any(self) -> bool {
        self.form || self.url
    }

    /// The capabilities the gateway declares to the upstream.
    pub fn capabilities(self) -> ClientCapabilities {
        if !self.any() {
            return ClientCapabilities::default();
        }
        let mut elicitation = serde_json::Map::new();
        if self.form {
            elicitation.insert("form".into(), json!({}));
        }
        if self.url {
            elicitation.insert("url".into(), json!({}));
        }
        serde_json::from_value(json!({ "elicitation": elicitation })).unwrap_or_default()
    }
}

/// Why a round was refused. Each is a fixed slug; nothing from the upstream or the user is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElicitError {
    /// The upstream asked for something other than elicitation (sampling, roots).
    UnsupportedRequest,
    /// The upstream asked for a kind the client or the settings do not allow.
    ModeNotAllowed,
    /// A form field asks for a secret.
    SecretField,
    /// A link breaks the link rules or points to a host not on the list.
    LinkRefused,
    /// Over one of the limits.
    TooLarge,
    /// The state is not ours, was changed, expired or belongs to another call.
    BadState,
    /// The answers do not match the questions.
    BadAnswer,
    /// An answer holds the server's stored secret.
    SecretInAnswer,
}

impl ElicitError {
    pub fn slug(self) -> &'static str {
        match self {
            Self::UnsupportedRequest => "input_request_unsupported",
            Self::ModeNotAllowed => "input_mode_not_allowed",
            Self::SecretField => "input_asks_for_secret",
            Self::LinkRefused => "input_link_refused",
            Self::TooLarge => "input_too_large",
            Self::BadState => "input_state_invalid",
            Self::BadAnswer => "input_answer_invalid",
            Self::SecretInAnswer => "input_answer_holds_secret",
        }
    }

    /// Words the agent can pass on.
    pub fn detail(self) -> &'static str {
        match self {
            Self::UnsupportedRequest => {
                "The MCP server asked for something Locksmith does not relay (only questions for the user are \
                 relayed), so the call was stopped."
            }
            Self::ModeNotAllowed => {
                "The MCP server asked the user a kind of question this server's settings in Locksmith do not allow, \
                 so the call was stopped. An admin can change it in the server's settings."
            }
            Self::SecretField => {
                "The MCP server asked for a password, key or token in a form, which Locksmith never relays, so the \
                 call was stopped."
            }
            Self::LinkRefused => {
                "The MCP server sent a link to a site this server's settings in Locksmith do not allow, so the call \
                 was stopped. An admin can add the site in the server's settings."
            }
            Self::TooLarge => {
                "The MCP server asked too many questions for one call, so the call was stopped."
            }
            Self::BadState => {
                "This answer does not belong to a question Locksmith is waiting on (it expired after 5 minutes, or \
                 the call changed). Call the tool again from the start."
            }
            Self::BadAnswer => {
                "The answer does not match the questions asked. Call the tool again from the start."
            }
            Self::SecretInAnswer => {
                "An answer held a secret Locksmith keeps for this server, so it was not sent. Never type secrets \
                 into an agent; call the tool again from the start."
            }
        }
    }
}

/// Whether `pattern` is a host pattern a link allowlist takes: a lowercase DNS name (`docs.example.com`), or one
/// with a leading `*.` for its subdomains. No scheme, port, path or `xn--` label.
pub fn valid_domain_pattern(pattern: &str) -> bool {
    let wildcard = pattern.strip_prefix("*.");
    let host = wildcard.unwrap_or(pattern);
    // `*.github.io` or `*.co.uk` would allow any site anyone can register there: a wildcard needs a parent that is
    // not a public suffix (the Public Suffix List).
    if wildcard.is_some_and(|parent| psl::suffix_str(parent) == Some(parent)) {
        return false;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with("xn--")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn host_allowed(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| match p.strip_prefix("*.") {
        Some(parent) => host
            .strip_suffix(parent)
            .is_some_and(|rest| rest.ends_with('.') && rest.len() > 1),
        None => host == p,
    })
}

/// A link that meets Anthropic's rules: `https`, a host, no user info, no `xn--` label, at most 8 KiB. Returns its
/// host.
pub fn link_host(link: &str) -> Option<String> {
    if link.len() > MAX_LINK_BYTES {
        return None;
    }
    let url = Url::parse(link).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if host.split('.').any(|l| l.starts_with("xn--")) {
        return None;
    }
    Some(host)
}

/// Words that say a field wants a credential or card data (field name, title or description).
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api key",
    "apikey",
    "api_key",
    "api-key",
    "access key",
    "private key",
    "credential",
    "card number",
    "credit card",
    "cvv",
    "cvc",
    "security code",
    "pin code",
];

fn asks_for_secret(name: &str, field: &Value) -> bool {
    if field.get("format").and_then(Value::as_str) == Some("password") {
        return true;
    }
    let text = [
        Some(name),
        field.get("title").and_then(Value::as_str),
        field.get("description").and_then(Value::as_str),
    ]
    .into_iter()
    .flatten()
    .map(|t| t.to_ascii_lowercase().replace(['_', '-'], " "))
    .collect::<Vec<_>>()
    .join(" ");
    SECRET_WORDS
        .iter()
        .any(|w| text.contains(&w.replace(['_', '-'], " ")))
}

/// The JSON type a field's answer must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    String,
    Number,
    Integer,
    Boolean,
    /// A multiple choice: an array of strings.
    Strings,
}

/// What one input request asked: a form's fields, or a link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Asked {
    Form { fields: BTreeMap<String, FieldType> },
    Link,
}

/// What the audit records of one screened round: never the questions' text or a link's path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoundSummary {
    pub forms: u32,
    pub links: u32,
    pub fields: u32,
    /// The hosts of the links.
    pub link_hosts: Vec<String>,
}

/// Screen an upstream's `input_required` before it reaches the agent: what was asked, per request key.
pub fn screen(
    result: &InputRequiredResult,
    modes: Modes,
    input: &McpUserInput,
    asked_so_far: u32,
) -> Result<(BTreeMap<String, Asked>, RoundSummary), ElicitError> {
    let empty = InputRequests::new();
    let requests = result.input_requests.as_ref().unwrap_or(&empty);
    if requests.len() > MAX_REQUESTS_PER_RESULT
        || asked_so_far + requests.len() as u32 > MAX_REQUESTS_PER_CALL
    {
        return Err(ElicitError::TooLarge);
    }
    if result
        .request_state
        .as_ref()
        .is_some_and(|s| s.len() > MAX_UPSTREAM_STATE)
    {
        return Err(ElicitError::TooLarge);
    }
    let mut asked = BTreeMap::new();
    let mut summary = RoundSummary::default();
    for (key, request) in requests {
        let InputRequest::Elicitation(request) = request else {
            return Err(ElicitError::UnsupportedRequest);
        };
        let params = serde_json::to_value(&request.params).map_err(|_| ElicitError::BadAnswer)?;
        let message = params.get("message").and_then(Value::as_str).unwrap_or("");
        if message.chars().count() > MAX_MESSAGE_CHARS {
            return Err(ElicitError::TooLarge);
        }
        match params.get("mode").and_then(Value::as_str).unwrap_or("form") {
            "url" => {
                if !modes.narrowed(input).url {
                    return Err(ElicitError::ModeNotAllowed);
                }
                let link = params.get("url").and_then(Value::as_str).unwrap_or("");
                let host = link_host(link).ok_or(ElicitError::LinkRefused)?;
                if !host_allowed(&host, &input.link_domains) {
                    return Err(ElicitError::LinkRefused);
                }
                summary.links += 1;
                if !summary.link_hosts.contains(&host) {
                    summary.link_hosts.push(host);
                }
                asked.insert(key.clone(), Asked::Link);
            }
            "form" => {
                if !modes.narrowed(input).form {
                    return Err(ElicitError::ModeNotAllowed);
                }
                let properties = params
                    .pointer("/requestedSchema/properties")
                    .and_then(Value::as_object)
                    .ok_or(ElicitError::BadAnswer)?;
                let mut fields = BTreeMap::new();
                for (name, field) in properties {
                    if asks_for_secret(name, field) {
                        return Err(ElicitError::SecretField);
                    }
                    let kind = match field.get("type").and_then(Value::as_str) {
                        Some("string") => FieldType::String,
                        Some("number") => FieldType::Number,
                        Some("integer") => FieldType::Integer,
                        Some("boolean") => FieldType::Boolean,
                        Some("array") => FieldType::Strings,
                        _ => return Err(ElicitError::BadAnswer),
                    };
                    fields.insert(name.clone(), kind);
                }
                summary.fields += fields.len() as u32;
                if summary.fields as usize > MAX_FIELDS {
                    return Err(ElicitError::TooLarge);
                }
                summary.forms += 1;
                asked.insert(key.clone(), Asked::Form { fields });
            }
            _ => return Err(ElicitError::UnsupportedRequest),
        }
    }
    Ok((asked, summary))
}

/// How the user answered, for the audit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnswerSummary {
    pub accepted: u32,
    pub declined: u32,
    pub cancelled: u32,
}

impl AnswerSummary {
    /// The one word the audit records: `accept` when every answer accepted, else `decline` or `cancel`.
    pub fn action(self) -> &'static str {
        if self.cancelled > 0 {
            "cancel"
        } else if self.declined > 0 {
            "decline"
        } else {
            "accept"
        }
    }
}

/// Check the agent's answers against what was asked. Every key asked must be answered and nothing else; an accepted
/// form carries only the fields asked, each of its type (a missing yes/no is treated as no by the upstream, as the
/// spec says, so it is not required here); no answer may hold the stored secret (`holds_secret`).
pub fn check_answers(
    responses: Option<&InputResponses>,
    asked: &BTreeMap<String, Asked>,
    holds_secret: impl Fn(&[u8]) -> bool,
) -> Result<AnswerSummary, ElicitError> {
    if asked.is_empty() {
        return match responses {
            None => Ok(AnswerSummary::default()),
            Some(r) if r.is_empty() => Ok(AnswerSummary::default()),
            Some(_) => Err(ElicitError::BadAnswer),
        };
    }
    let responses = responses.ok_or(ElicitError::BadAnswer)?;
    if responses.len() != asked.len() || responses.keys().any(|k| !asked.contains_key(k)) {
        return Err(ElicitError::BadAnswer);
    }
    let mut summary = AnswerSummary::default();
    for (key, answer) in responses {
        let raw = serde_json::to_vec(answer).map_err(|_| ElicitError::BadAnswer)?;
        if raw.len() > MAX_RESULT_BYTES {
            return Err(ElicitError::TooLarge);
        }
        if holds_secret(&raw) {
            return Err(ElicitError::SecretInAnswer);
        }
        let action = answer
            .get("action")
            .and_then(Value::as_str)
            .ok_or(ElicitError::BadAnswer)?;
        match action {
            "accept" => summary.accepted += 1,
            "decline" => {
                summary.declined += 1;
                continue;
            }
            "cancel" => {
                summary.cancelled += 1;
                continue;
            }
            _ => return Err(ElicitError::BadAnswer),
        }
        match &asked[key] {
            Asked::Link => {}
            Asked::Form { fields } => {
                let Some(content) = answer.get("content") else {
                    continue;
                };
                let content = content.as_object().ok_or(ElicitError::BadAnswer)?;
                for (name, value) in content {
                    let ok = match fields.get(name).ok_or(ElicitError::BadAnswer)? {
                        FieldType::String => value.is_string(),
                        FieldType::Number => value.is_number(),
                        FieldType::Integer => value.is_i64() || value.is_u64(),
                        FieldType::Boolean => value.is_boolean(),
                        FieldType::Strings => value
                            .as_array()
                            .is_some_and(|a| a.iter().all(Value::is_string)),
                    };
                    if !ok {
                        return Err(ElicitError::BadAnswer);
                    }
                }
            }
        }
    }
    Ok(summary)
}

/// Why the gateway itself asked, and what to do when the agent comes back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum OwnAsk {
    /// The call waits for an approval on this request: decide again on the next try.
    Approval { request: String },
    /// The server's credential is missing: try the call again.
    Credential,
    /// The agent's user has no working account at the server: try the call again.
    Account,
}

/// The gateway's state of one call between rounds. Sealed; the agent never reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub org: String,
    pub agent: String,
    pub upstream: String,
    pub tool: String,
    /// SHA-256 of the call's arguments (lowercase hex): changed arguments start over.
    pub args: String,
    /// The access rule that allowed the call, if one did.
    pub rule: Option<String>,
    /// Rounds so far, this one included.
    pub round: u32,
    /// Input requests so far over every round.
    pub asked_total: u32,
    /// What this round asked, per request key.
    pub asked: BTreeMap<String, Asked>,
    /// The upstream's own `requestState`, passed back unchanged.
    pub upstream_state: Option<String>,
    /// Set when the gateway asked by itself instead of the upstream.
    pub own: Option<OwnAsk>,
    /// Unix seconds after which the state is refused.
    pub expires: i64,
}

/// Who and what a state must belong to.
#[derive(Debug, Clone, Copy)]
pub struct Binding<'a> {
    pub org: &'a str,
    pub agent: &'a str,
    pub upstream: &'a str,
    pub tool: &'a str,
    pub args: &'a str,
}

/// Seals and opens [`State`] with AES-256-GCM under a key derived (HKDF-SHA256) from the gateway's key material, so
/// every instance of one deployment opens what another sealed.
pub struct Sealer {
    key: SecretKey32,
}

impl Sealer {
    /// A sealer whose key is derived from `material` (32 bytes or more of a secret every instance holds).
    pub fn new(material: &[u8]) -> Self {
        Self {
            key: ls_crypto::kdf::hkdf(material, KEY_LABEL),
        }
    }

    /// A sealer with a random key: one process only (tests, a gateway with no key material).
    pub fn ephemeral() -> Self {
        Self {
            key: SecretKey32::random().unwrap_or_else(|_| SecretKey32::from_bytes([0; 32])),
        }
    }

    fn aad(upstream: &str) -> Aad {
        Aad::new()
            .field(STATE_PREFIX.as_bytes())
            .field(upstream.as_bytes())
    }

    pub fn seal(&self, state: &State) -> Option<String> {
        let plain = serde_json::to_vec(state).ok()?;
        let sealed = ls_crypto::aead::seal(&self.key, &plain, &Self::aad(&state.upstream)).ok()?;
        let mut out = Vec::with_capacity(12 + sealed.ct.len());
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ct);
        Some(format!("{STATE_PREFIX}{}", URL_SAFE_NO_PAD.encode(out)))
    }

    /// Open `text` for `binding` at `now`: refused when it is not ours, was changed, expired, or belongs to another
    /// org, agent, server, tool or set of arguments.
    pub fn open(
        &self,
        text: &str,
        binding: Binding<'_>,
        now: OffsetDateTime,
    ) -> Result<State, ElicitError> {
        let body = text
            .strip_prefix(STATE_PREFIX)
            .ok_or(ElicitError::BadState)?;
        if body.len() > 2 * MAX_RESULT_BYTES {
            return Err(ElicitError::BadState);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| ElicitError::BadState)?;
        if raw.len() < 12 + 16 {
            return Err(ElicitError::BadState);
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[..12]);
        let sealed = Sealed {
            nonce,
            ct: raw[12..].to_vec(),
        };
        let plain = ls_crypto::aead::open(&self.key, &sealed, &Self::aad(binding.upstream))
            .map_err(|_| ElicitError::BadState)?;
        let state: State =
            serde_json::from_slice(plain.expose()).map_err(|_| ElicitError::BadState)?;
        let same = state.org == binding.org
            && state.agent == binding.agent
            && state.upstream == binding.upstream
            && state.tool == binding.tool
            && state.args == binding.args;
        if !same || state.expires < now.unix_timestamp() {
            return Err(ElicitError::BadState);
        }
        Ok(state)
    }
}

/// The expiry of a state sealed at `now`.
pub fn expiry(now: OffsetDateTime) -> i64 {
    now.unix_timestamp() + STATE_TTL.as_secs() as i64
}

/// What Smith MCP needs to relay and to ask by itself: the state sealer and the console's address for its own links.
pub struct Elicitation {
    pub sealer: Sealer,
    /// The console (`https://console.example`); without it Smith MCP sends no link of its own.
    pub console_url: Option<Url>,
}

impl Elicitation {
    pub fn new(sealer: Sealer, console_url: Option<Url>) -> Self {
        Self {
            sealer,
            console_url,
        }
    }

    /// One process, no console links: tests and a gateway built without key material.
    pub fn ephemeral() -> Self {
        Self::new(Sealer::ephemeral(), None)
    }

    /// A console page (`route` after `#/`), when the console's address is known and makes a valid link.
    pub fn console_link(&self, route: &str) -> Option<String> {
        let base = self.console_url.as_ref()?;
        let link = format!("{}/#/{route}", base.as_str().trim_end_matches('/'));
        link_host(&link).map(|_| link)
    }
}

/// An `input_required` of the gateway's own: one link, with `message`, and the sealed state.
pub fn own_link(message: &str, link: &str, state: String) -> Option<InputRequiredResult> {
    let request: InputRequest = serde_json::from_value(json!({
        "method": "elicitation/create",
        "params": { "mode": "url", "message": message, "url": link, "elicitationId": "" },
    }))
    .ok()?;
    let mut requests = InputRequests::new();
    requests.insert("locksmith".to_owned(), request);
    Some(InputRequiredResult::new(Some(requests), Some(state)))
}

/// Replace the upstream's state with the gateway's sealed one; refused when the result grows past the limit.
pub fn rewrap(
    mut result: InputRequiredResult,
    sealed: String,
) -> Result<InputRequiredResult, ElicitError> {
    result.request_state = Some(sealed);
    let size = serde_json::to_vec(&result)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if size > MAX_RESULT_BYTES {
        return Err(ElicitError::TooLarge);
    }
    Ok(result)
}

#[cfg(test)]
#[path = "elicit_tests.rs"]
mod tests;
