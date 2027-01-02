//! What an approver sees of the call.

use super::*;

/// Headers that say who is calling or how to answer, never what to do. A client may write them differently each time it
/// sends the same call, so an approval doesn't cover them and the person deciding isn't shown them.
const UNCOVERED_HEADERS: [&str; 7] = [
    "accept",
    "accept-language",
    "idempotency-key",
    "traceparent",
    "tracestate",
    "user-agent",
    "x-request-id",
];

/// Headers that make some services run another method than the call's own, which the limits were checked against.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
];

/// Parts of a header's or query parameter's name that say its value is a credential, beside the names the redactor
/// knows.
const CREDENTIAL_NAME_PARTS: [&str; 5] = ["auth", "credential", "jwt", "session", "signature"];

#[derive(Serialize)]
pub(super) struct Preview<'a> {
    method: &'a str,
    host: &'a str,
    path: String,
    /// The host or path is only its start.
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<QueryPreview>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    headers: Vec<HeaderPreview>,
    /// There are more headers than these.
    #[serde(skip_serializing_if = "is_false")]
    headers_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<BodyPreview>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// What a person sees of a held call's query: a `name=value` line for each parameter.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct QueryPreview {
    pub(super) text: String,
    truncated: bool,
    redacted: bool,
}

/// One of the agent's headers as a person sees it.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct HeaderPreview {
    name: String,
    text: String,
    /// The value is only its start.
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
}

impl<'a> Preview<'a> {
    pub(super) fn of(call: &HeldCall<'a>) -> Self {
        let host = call.url.host_str().unwrap_or("");
        let path = REDACT.scrub(call.url.path());
        let (headers, headers_truncated) = headers_preview(call.headers);
        let content_type = call.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
        Self {
            method: call.method,
            host: cut(host, MAX_PREVIEW_PART),
            path: cut(&path, MAX_PREVIEW_PART).to_owned(),
            truncated: host.len() > MAX_PREVIEW_PART || path.len() > MAX_PREVIEW_PART,
            query: call.url.query().and_then(query_preview),
            headers,
            headers_truncated,
            body: body_preview(content_type, call.body),
        }
    }
}

/// The first header of a call that asks the service to run another method than the call's own. An underscore counts as
/// a hyphen: many servers read both as the same header.
pub fn method_override(headers: &HeaderMap) -> Option<&'static str> {
    METHOD_OVERRIDE_HEADERS.into_iter().find(|name| {
        headers
            .keys()
            .any(|n| n.as_str().replace('_', "-") == *name)
    })
}

/// Whether the name of a header or query parameter says that its value is a credential. `author` is not `auth`.
fn names_credential(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    CREDENTIAL_NAME_PARTS.iter().any(|part| {
        name.match_indices(part).any(|(at, _)| {
            let from = &name[at..];
            !from.starts_with("author") || from.starts_with("authori")
        })
    })
}

/// The headers an approval covers: every one the gateway forwards but [`UNCOVERED_HEADERS`], by name; those of one
/// name in the order they are sent.
pub(super) fn covered_headers(headers: &HeaderMap) -> Vec<(&str, &[u8])> {
    let mut covered: Vec<(&str, &[u8])> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .filter(|(name, _)| !UNCOVERED_HEADERS.contains(name))
        .collect();
    covered.sort_by_key(|(name, _)| *name);
    covered
}

/// The covered headers with their credentials cut out, and whether some were left out for their length.
fn headers_preview(headers: &HeaderMap) -> (Vec<HeaderPreview>, bool) {
    let mut left = MAX_HEADERS_TEXT;
    let mut shown = Vec::new();
    for (name, value) in covered_headers(headers) {
        if shown.len() == MAX_HEADERS || name.len() >= left {
            return (shown, true);
        }
        left -= name.len();
        let value = if REDACT.is_denied_name(name) || names_credential(name) {
            REDACTED.to_owned()
        } else {
            visible(&REDACT.scrub(&String::from_utf8_lossy(value)))
        };
        let text = cut(&value, left);
        left -= text.len();
        shown.push(HeaderPreview {
            name: name.to_owned(),
            truncated: text.len() < value.len(),
            text: text.to_owned(),
        });
    }
    (shown, false)
}

pub(super) fn query_preview(query: &str) -> Option<QueryPreview> {
    if query.is_empty() {
        return None;
    }
    let shown = visible(&pairs_text(query, |name| {
        REDACT.is_denied_query_name(name) || names_credential(name)
    }));
    let text = cut(&shown, MAX_QUERY_TEXT);
    Some(QueryPreview {
        truncated: text.len() < shown.len(),
        redacted: text.contains(REDACTED),
        text: text.to_owned(),
    })
}

/// Form-encoded pairs, one `name=value` a line and one given twice shown twice. A name `denied` picks loses its value.
fn pairs_text(encoded: &str, denied: impl Fn(&str) -> bool) -> String {
    let lines: Vec<String> = url::form_urlencoded::parse(encoded.as_bytes())
        .map(|(name, value)| {
            let shown = if denied(&name) {
                REDACTED.into()
            } else {
                REDACT.scrub(&value)
            };
            // A value over several lines must not read as another pair.
            format!("{}={}", REDACT.scrub(&name), shown).replace(['\r', '\n'], " ")
        })
        .collect();
    lines.join("\n")
}

/// What a person sees of a held call's body.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct BodyPreview {
    /// The body as text, credentials cut out; absent when it is not text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) text: Option<String>,
    /// The whole body's size in bytes.
    pub(super) bytes: u64,
    /// The text is only the start of the body.
    pub(super) truncated: bool,
    /// Something was cut out of the text.
    pub(super) redacted: bool,
}

/// Emails and addresses stay: whom a call is about is what the person decides on.
pub(super) static REDACT: LazyLock<Redactor> =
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
        pairs_text(text, |name| REDACT.is_denied_name(name))
    } else {
        REDACT.scrub(text).into_owned()
    };
    visible(&shown)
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
