//! The shared value model: a flat map of key to value inside a scope on the provider's side.

use std::collections::BTreeMap;

pub use ls_crypto::SecretBytes;
use zeroize::Zeroizing;

/// Where on the provider's side: the fields the manifest's `[scope]` asks for (a project, an environment, a path),
/// plus the connection's non-secret `config` (an instance URL, a region). Neither is secret.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    pub fields: BTreeMap<String, String>,
    pub config: BTreeMap<String, String>,
}

impl Scope {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn field(mut self, name: &str, value: &str) -> Self {
        self.fields.insert(name.to_owned(), value.to_owned());
        self
    }

    pub fn config(mut self, name: &str, value: &str) -> Self {
        self.config.insert(name.to_owned(), value.to_owned());
        self
    }
}

/// One entry of a picker: what the scope field stores and the name shown. Never a secret value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Choice {
    pub value: String,
    pub label: String,
}

/// A key as the provider holds it. No value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteKey {
    /// The name on the provider's side (after Locksmith's naming rule was applied).
    pub name: String,
    /// The provider's own id for the entry, when its API addresses entries by id rather than by name.
    pub remote_id: Option<String>,
    /// Non-secret metadata the provider returned (comment, tags), by the manifest's `metadata` names.
    pub metadata: BTreeMap<String, String>,
}

impl RemoteKey {
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            remote_id: None,
            metadata: BTreeMap::new(),
        }
    }
}

/// One key and its value, for `get` answers and `put` requests. No Debug, Display or Clone: the value is secret.
pub struct Item {
    pub key: RemoteKey,
    pub value: SecretBytes,
}

impl Item {
    pub fn new(key: RemoteKey, value: SecretBytes) -> Self {
        Self { key, value }
    }

    /// The value as text, when it is UTF-8 (environment values always are).
    pub fn value_str(&self) -> Option<&str> {
        std::str::from_utf8(self.value.expose()).ok()
    }
}

/// What a `put` did to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutResult {
    pub name: String,
    /// The provider's id for the entry after the write, when its API returns one.
    pub remote_id: Option<String>,
}

/// The credential the runtime hands an adapter for one call: the fields of the connection's auth method (a token,
/// an access token from the OAuth broker, a username and password, ...). No Debug, Display or Clone.
#[derive(Default)]
pub struct AuthContext {
    /// The auth method's id from the manifest (`api-key`, `oauth`, ...).
    pub method: String,
    fields: BTreeMap<String, Zeroizing<String>>,
}

impl AuthContext {
    pub fn new(method: &str) -> Self {
        Self {
            method: method.to_owned(),
            fields: BTreeMap::new(),
        }
    }

    pub fn with(mut self, name: &str, value: Zeroizing<String>) -> Self {
        self.fields.insert(name.to_owned(), value);
        self
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(|v| v.as_str())
    }
}
