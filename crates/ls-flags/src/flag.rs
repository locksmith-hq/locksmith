//! The flag document and the set of flags a source hands out.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Whether a flag serves its variants. A disabled flag answers with the caller's default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FlagState {
    Enabled,
    Disabled,
}

/// What a flag is for. Phase 1 only creates release toggles; the other kinds are labels for later, so
/// stored documents do not need to change when they arrive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagKind {
    /// Hides unfinished work. Short-lived: remove the flag once the work ships.
    #[default]
    Release,
    /// Compares variants. Not served differently yet.
    Experiment,
    /// Turns a running feature off in an incident. Long-lived.
    Ops,
    /// Opens a feature to some users. Not served differently yet.
    Permission,
}

/// One flag. The JSON field names are the stored ones, so a document written by one build reads in another.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    pub key: String,
    /// Bumped on every change; a writer sets it with a condition on the old value.
    pub version: u64,
    pub state: FlagState,
    /// Named values. A release toggle has `on: true` and `off: false`.
    pub variants: BTreeMap<String, Value>,
    /// The variant an enabled flag serves.
    pub default_variant: String,
    /// Rules that pick another variant per caller. Not evaluated yet: a flag with rules answers with the
    /// caller's default and [`crate::ErrorCode::General`], so no rule is silently ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targeting: Option<Value>,
    #[serde(default)]
    pub kind: FlagKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The date by which the flag should be removed (`YYYY-MM-DD`). Informational.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl Flag {
    /// A release toggle with `on` and `off` variants, serving `on` when `on` is true.
    pub fn release(key: impl Into<String>, on: bool) -> Self {
        let variants = BTreeMap::from([
            ("on".to_owned(), Value::Bool(true)),
            ("off".to_owned(), Value::Bool(false)),
        ]);
        Flag {
            key: key.into(),
            version: 1,
            state: FlagState::Enabled,
            variants,
            default_variant: if on { "on" } else { "off" }.to_owned(),
            targeting: None,
            kind: FlagKind::Release,
            owner: None,
            description: None,
            expires_at: None,
        }
    }

    /// True when the flag carries targeting rules (an empty object counts as none).
    pub fn has_targeting(&self) -> bool {
        match &self.targeting {
            None | Some(Value::Null) => false,
            Some(Value::Object(rules)) => !rules.is_empty(),
            Some(_) => true,
        }
    }

    /// Checks the document is well formed: a valid key, at least one variant, and a default variant that
    /// exists. A writer calls this before storing; a reader skips documents that fail it.
    pub fn validate(&self) -> Result<(), FlagError> {
        validate_key(&self.key)?;
        if self.variants.is_empty() {
            return Err(FlagError::NoVariants(self.key.clone()));
        }
        if !self.variants.contains_key(&self.default_variant) {
            return Err(FlagError::UnknownDefaultVariant {
                key: self.key.clone(),
                variant: self.default_variant.clone(),
            });
        }
        Ok(())
    }
}

/// Every flag of one environment, as of one version.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct FlagSet {
    /// Changes whenever any flag changes. A source reports it cheaply so callers reload only on change.
    pub version: u64,
    pub flags: BTreeMap<String, Flag>,
    /// Set by [`crate::CodeDefaults`]: there is no store, so a missing flag is normal, not an error.
    #[serde(skip)]
    pub defaults_only: bool,
}

impl FlagSet {
    /// Builds a set from documents, dropping any that fail [`Flag::validate`] and returning their errors.
    pub fn from_flags(
        version: u64,
        flags: impl IntoIterator<Item = Flag>,
    ) -> (Self, Vec<FlagError>) {
        let mut set = FlagSet {
            version,
            ..FlagSet::default()
        };
        let mut rejected = Vec::new();
        for flag in flags {
            match flag.validate() {
                Ok(()) => {
                    set.flags.insert(flag.key.clone(), flag);
                }
                Err(err) => rejected.push(err),
            }
        }
        (set, rejected)
    }

    pub fn get(&self, key: &str) -> Option<&Flag> {
        self.flags.get(key)
    }
}

/// Why a flag document was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlagError {
    InvalidKey(String),
    NoVariants(String),
    UnknownDefaultVariant { key: String, variant: String },
}

impl fmt::Display for FlagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlagError::InvalidKey(key) => write!(
                f,
                "flag key {key:?} is invalid: use 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit"
            ),
            FlagError::NoVariants(key) => write!(f, "flag {key:?} has no variants"),
            FlagError::UnknownDefaultVariant { key, variant } => {
                write!(
                    f,
                    "flag {key:?} serves variant {variant:?}, which it does not define"
                )
            }
        }
    }
}

impl std::error::Error for FlagError {}

/// Flag keys are 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`, starting with a letter or digit.
/// They appear in storage keys, logs and URLs, so nothing else is allowed.
pub fn validate_key(key: &str) -> Result<(), FlagError> {
    let ok = !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && key.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(FlagError::InvalidKey(key.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys() {
        for good in [
            "a",
            "new-billing",
            "console.kms_filters",
            "0day",
            &"a".repeat(64),
        ] {
            assert_eq!(validate_key(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "-x",
            ".x",
            "Upper",
            "has space",
            "slash/x",
            "ünï",
            &"a".repeat(65),
        ] {
            assert!(validate_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn release_toggle_is_valid() {
        let flag = Flag::release("new-billing", true);
        assert_eq!(flag.validate(), Ok(()));
        assert_eq!(flag.default_variant, "on");
        assert_eq!(Flag::release("x", false).default_variant, "off");
    }

    #[test]
    fn invalid_documents_are_refused() {
        let mut flag = Flag::release("x", true);
        flag.default_variant = "maybe".into();
        assert!(matches!(
            flag.validate(),
            Err(FlagError::UnknownDefaultVariant { .. })
        ));
        flag.variants.clear();
        assert!(matches!(flag.validate(), Err(FlagError::NoVariants(_))));
    }

    #[test]
    fn stored_shape_round_trips() {
        let stored = json!({
            "key": "new-billing",
            "version": 3,
            "state": "ENABLED",
            "variants": {"on": true, "off": false},
            "defaultVariant": "off",
            "targeting": {},
            "kind": "release",
            "owner": "billing",
            "expiresAt": "2027-03-01"
        });
        let flag: Flag = serde_json::from_value(stored).unwrap();
        assert_eq!(flag.version, 3);
        assert_eq!(flag.state, FlagState::Enabled);
        assert!(!flag.has_targeting());
        assert_eq!(flag.owner.as_deref(), Some("billing"));
        let back = serde_json::to_value(&flag).unwrap();
        assert_eq!(back["defaultVariant"], "off");
        assert_eq!(back["state"], "ENABLED");
    }

    #[test]
    fn kind_defaults_to_release() {
        let flag: Flag = serde_json::from_value(json!({
            "key": "x", "version": 1, "state": "DISABLED", "variants": {"on": true}, "defaultVariant": "on"
        }))
        .unwrap();
        assert_eq!(flag.kind, FlagKind::Release);
    }

    #[test]
    fn set_drops_bad_documents() {
        let mut bad = Flag::release("bad", true);
        bad.default_variant = "nope".into();
        let (set, rejected) = FlagSet::from_flags(7, [Flag::release("good", true), bad]);
        assert_eq!(set.version, 7);
        assert!(set.get("good").is_some());
        assert!(set.get("bad").is_none());
        assert_eq!(rejected.len(), 1);
    }
}
