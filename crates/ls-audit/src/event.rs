//! Server ledger events (S5 design decision 1) and their canonical encoding.
//!
//! An event names who did what to which object with which result, using allow-listed
//! identifier types only:
//! - [`Code`]: a short static code (`relay.attempt`, `ok`, `denied_host`). It can only be built
//!   from a `&'static str`, so a string taken from a request cannot become one;
//! - [`Actor`] and [`Target`]: a UUID with its object type, or a service code;
//! - [`AttrValue`]: a UUID, an integer, a code, a validated [`Host`] or a bounded [`Text`].
//!
//! [`Text`] is the one place caller-supplied text can land: at most [`Text::MAX_LEN`] printable
//! ASCII characters, so it can hold a short non-secret label (a verified claim such as a
//! repository name) but not a body, a header block or a multi-line value. Callers must only put
//! non-secret identifying values in it.
//!
//! A stored row is a [`Record`]. Its hash is `SHA256(canonical)` (no MAC suffix) over the
//! [`LEDGER_DOMAIN`](crate::LEDGER_DOMAIN) encoding of every column in a fixed order, and its
//! `prev_hash` is the previous record's hash ([`GENESIS`](crate::GENESIS) for seq 1).

use std::collections::BTreeMap;
use std::fmt;

use uuid::Uuid;

use crate::{Encoder, Hash, Link, row_hash};

/// A value that is not an allow-listed identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidIdentifier;

impl fmt::Display for InvalidIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an allow-listed audit identifier")
    }
}

impl std::error::Error for InvalidIdentifier {}

/// A static code: `[a-z][a-z0-9_.]{0,63}`. Event kinds, outcomes, service names and attribute
/// keys are codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code(&'static str);

const fn is_code(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 || !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 1;
    while i < b.len() {
        let c = b[i];
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.') {
            return false;
        }
        i += 1;
    }
    true
}

impl Code {
    /// A code from a literal. In a `const` this fails to compile when `s` is not a code.
    ///
    /// # Panics
    /// If `s` is not `[a-z][a-z0-9_.]{0,63}`.
    pub const fn new(s: &'static str) -> Self {
        assert!(is_code(s), "audit code must match [a-z][a-z0-9_.]{{0,63}}");
        Self(s)
    }

    /// A code from a static string checked at run time.
    pub const fn try_new(s: &'static str) -> Result<Self, InvalidIdentifier> {
        if is_code(s) {
            Ok(Self(s))
        } else {
            Err(InvalidIdentifier)
        }
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// Event kinds known so far. New kinds are new constants; the schema only checks the shape.
pub mod kind;

/// Common outcomes.
pub mod outcome {
    use super::Code;
    pub const OK: Code = Code::new("ok");
    pub const PENDING: Code = Code::new("pending");
    pub const DENIED: Code = Code::new("denied");
    pub const ERROR: Code = Code::new("error");

    /// Every code in this module: the allow-list a request string is checked against.
    pub const ALL: &[Code] = &[OK, PENDING, DENIED, ERROR];

    /// The code spelled `s`, if it is on the allow-list.
    pub fn lookup(s: &str) -> Option<Code> {
        ALL.iter().copied().find(|c| c.as_str() == s)
    }
}

/// Attribute keys in use. New keys are new constants.
pub mod attr;

/// Service names that may appear as `Actor::Service`.
pub mod service {
    use super::Code;
    pub const GATEWAY: Code = Code::new("gateway");
    pub const CONTROL_PLANE: Code = Code::new("control_plane");
    pub const DEV_AUTH: Code = Code::new("dev_auth");
    /// A `locksmith` command run on the server by whoever runs the install.
    pub const SERVER_COMMAND: Code = Code::new("server_command");
    /// The security watch: detections and automatic responses.
    pub const SECURITY: Code = Code::new("security");
    /// Audit streaming: the sender that delivers the ledger to a workspace's destinations.
    pub const AUDIT_STREAM: Code = Code::new("audit_stream");
    /// Chat channels: the sender that posts the workspace's alerts to Slack and Microsoft Teams.
    pub const NOTIFICATIONS: Code = Code::new("notifications");

    /// Every service code: the allow-list a request string is checked against.
    pub const ALL: &[Code] = &[
        GATEWAY,
        CONTROL_PLANE,
        DEV_AUTH,
        SERVER_COMMAND,
        SECURITY,
        AUDIT_STREAM,
        NOTIFICATIONS,
    ];

    /// The code spelled `s`, if it is on the allow-list.
    pub fn lookup(s: &str) -> Option<Code> {
        ALL.iter().copied().find(|c| c.as_str() == s)
    }
}

/// Who acted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Agent(Uuid),
    User(Uuid),
    /// A CI job, a server or Terraform, signed in as a service account.
    ServiceAccount(Uuid),
    /// A Locksmith service acting on its own (`gateway`, `control_plane`).
    Service(Code),
}

impl Actor {
    /// The stored form: `agent:<uuid>`, `user:<uuid>`, `serviceaccount:<uuid>` or `service:<code>`.
    pub fn to_text(&self) -> String {
        match self {
            Self::Agent(id) => format!("agent:{}", id.hyphenated()),
            Self::User(id) => format!("user:{}", id.hyphenated()),
            Self::ServiceAccount(id) => format!("serviceaccount:{}", id.hyphenated()),
            Self::Service(c) => format!("service:{}", c.as_str()),
        }
    }
}

/// What was acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Org(Uuid),
    Secret(Uuid),
    Agent(Uuid),
    Grant(Uuid),
    WorkloadIdentity(Uuid),
    ServiceAccount(Uuid),
}

impl Target {
    /// The stored form: `<type>:<uuid>`.
    pub fn to_text(&self) -> String {
        let (t, id) = match self {
            Self::Org(id) => ("org", id),
            Self::Secret(id) => ("secret", id),
            Self::Agent(id) => ("agent", id),
            Self::Grant(id) => ("grant", id),
            Self::WorkloadIdentity(id) => ("workload", id),
            Self::ServiceAccount(id) => ("serviceaccount", id),
        };
        format!("{t}:{}", id.hyphenated())
    }
}

/// A validated, lower-cased host name or IP literal (no port, path or query): DNS labels of
/// `[a-z0-9-]`, an IPv4 address, or a bracketed IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host(String);

impl Host {
    pub fn parse(s: &str) -> Result<Self, InvalidIdentifier> {
        let h = s.to_ascii_lowercase();
        let ok = if let Some(inner) = h.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            inner.parse::<std::net::Ipv6Addr>().is_ok()
        } else {
            let name = h.strip_suffix('.').unwrap_or(&h);
            !name.is_empty()
                && name.len() <= 253
                && name.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
        };
        if ok {
            Ok(Self(h))
        } else {
            Err(InvalidIdentifier)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A short non-secret label: 1 to [`Text::MAX_LEN`] printable ASCII characters (`0x20..=0x7e`),
/// so no control character, newline or non-ASCII byte. Used for identifying claim values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text(String);

impl Text {
    /// The longest accepted text, in characters.
    pub const MAX_LEN: usize = 256;

    pub fn parse(s: &str) -> Result<Self, InvalidIdentifier> {
        if !s.is_empty()
            && s.len() <= Self::MAX_LEN
            && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            Ok(Self(s.to_owned()))
        } else {
            Err(InvalidIdentifier)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An attribute value: identifier types and a bounded [`Text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrValue {
    Id(Uuid),
    Int(i64),
    Code(Code),
    Host(Host),
    Text(Text),
}

/// The type tag of a stored attribute (its JSON key and its encoded tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrTag {
    Id,
    Int,
    Code,
    Host,
    Text,
}

impl AttrTag {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Int => "int",
            Self::Code => "code",
            Self::Host => "host",
            Self::Text => "text",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "id" => Self::Id,
            "int" => Self::Int,
            "code" => Self::Code,
            "host" => Self::Host,
            "text" => Self::Text,
            _ => return None,
        })
    }
}

impl AttrValue {
    fn stored(&self) -> (AttrTag, String) {
        match self {
            Self::Id(id) => (AttrTag::Id, id.hyphenated().to_string()),
            Self::Int(i) => (AttrTag::Int, i.to_string()),
            Self::Code(c) => (AttrTag::Code, c.as_str().to_owned()),
            Self::Host(h) => (AttrTag::Host, h.as_str().to_owned()),
            Self::Text(t) => (AttrTag::Text, t.as_str().to_owned()),
        }
    }
}

/// Event attributes keyed by code, e.g. `secret_id`, `host`, `status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs(BTreeMap<Code, AttrValue>);

impl Attrs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, key: Code, value: AttrValue) -> Self {
        self.0.insert(key, value);
        self
    }

    pub fn id(self, key: Code, id: Uuid) -> Self {
        self.with(key, AttrValue::Id(id))
    }

    pub fn int(self, key: Code, i: i64) -> Self {
        self.with(key, AttrValue::Int(i))
    }

    pub fn code(self, key: Code, c: Code) -> Self {
        self.with(key, AttrValue::Code(c))
    }

    pub fn host(self, key: Code, h: Host) -> Self {
        self.with(key, AttrValue::Host(h))
    }

    pub fn text(self, key: Code, t: Text) -> Self {
        self.with(key, AttrValue::Text(t))
    }

    /// The stored form.
    pub fn stored(&self) -> StoredAttrs {
        StoredAttrs(
            self.0
                .iter()
                .map(|(k, v)| {
                    let (t, s) = v.stored();
                    (k.as_str().to_owned(), t, s)
                })
                .collect(),
        )
    }
}

/// Attributes as stored and read back: `(key, tag, text)` sorted by key. Reading never
/// normalises the text, so any edit to a stored value changes the hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredAttrs(Vec<(String, AttrTag, String)>);

impl StoredAttrs {
    /// `{"<key>": {"<tag>": <value>}}`; `int` values are JSON integers, the rest strings.
    pub fn to_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (k, t, s) in &self.0 {
            let v = match t {
                AttrTag::Int => serde_json::Value::Number(
                    s.parse::<i64>()
                        .expect("int attrs are written from i64")
                        .into(),
                ),
                _ => serde_json::Value::String(s.clone()),
            };
            let mut inner = serde_json::Map::new();
            inner.insert(t.as_str().to_owned(), v);
            m.insert(k.clone(), serde_json::Value::Object(inner));
        }
        serde_json::Value::Object(m)
    }

    /// Parse the stored JSON; `None` when it is not in the shape [`Self::to_json`] writes.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let mut out = Vec::new();
        for (k, inner) in v.as_object()? {
            let inner = inner.as_object()?;
            if inner.len() != 1 {
                return None;
            }
            let (t, val) = inner.iter().next()?;
            let tag = AttrTag::parse(t)?;
            let text = match tag {
                AttrTag::Int => val.as_i64()?.to_string(),
                _ => val.as_str()?.to_owned(),
            };
            out.push((k.clone(), tag, text));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Some(Self(out))
    }

    pub fn entries(&self) -> &[(String, AttrTag, String)] {
        &self.0
    }

    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new(b"");
        let n = u32::try_from(self.0.len()).expect("fewer than u32::MAX attributes");
        e.field(&n.to_be_bytes());
        for (k, t, s) in &self.0 {
            e.field(k.as_bytes())
                .field(t.as_str().as_bytes())
                .field(s.as_bytes());
        }
        e.finish()
    }
}

/// An event to append. The store assigns `seq`, `id`, `at` and the hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub kind: Code,
    pub actor: Actor,
    pub target: Option<Target>,
    pub outcome: Code,
    pub attrs: Attrs,
}

/// One stored `audit_events` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub org_id: Uuid,
    pub seq: u64,
    pub id: Uuid,
    /// Microseconds since the Unix epoch (Postgres `timestamptz` precision).
    pub at_micros: i64,
    pub kind: String,
    pub actor: String,
    pub target: Option<String>,
    pub outcome: String,
    /// `None` when the stored JSON does not parse; the hash then cannot match.
    pub attrs: Option<StoredAttrs>,
    pub prev_hash: Hash,
    /// The stored hash.
    pub hash: Hash,
}

impl Record {
    /// Build the next record for `event` and compute its hash.
    pub fn new(
        org_id: Uuid,
        seq: u64,
        id: Uuid,
        at_micros: i64,
        event: &Event,
        prev_hash: Hash,
    ) -> Self {
        let mut r = Self {
            org_id,
            seq,
            id,
            at_micros,
            kind: event.kind.as_str().to_owned(),
            actor: event.actor.to_text(),
            target: event.target.map(|t| t.to_text()),
            outcome: event.outcome.as_str().to_owned(),
            attrs: Some(event.attrs.stored()),
            prev_hash,
            hash: [0; 32],
        };
        r.hash = r.compute_hash();
        r
    }

    /// The canonical encoding of every column except `hash`, in a fixed order.
    pub fn canonical(&self) -> Vec<u8> {
        let mut e = Encoder::ledger();
        e.field(self.org_id.as_bytes())
            .field(&self.seq.to_be_bytes())
            .field(self.id.as_bytes())
            .field(&self.at_micros.to_be_bytes())
            .field(self.kind.as_bytes())
            .field(self.actor.as_bytes())
            .opt_field(self.target.as_deref().map(str::as_bytes))
            .field(self.outcome.as_bytes())
            .opt_field(self.attrs.as_ref().map(StoredAttrs::encode).as_deref())
            .field(&self.prev_hash);
        e.finish()
    }

    /// `SHA256(canonical)`: the server ledger has no MAC suffix.
    pub fn compute_hash(&self) -> Hash {
        row_hash(&self.canonical(), &[])
    }

    /// The row as the verify walk sees it.
    pub fn link(&self) -> Link {
        Link {
            seq: self.seq,
            prev_hash: self.prev_hash,
            hash: self.compute_hash(),
            stored_hash: Some(self.hash),
        }
    }
}

#[cfg(test)]
mod tests;
