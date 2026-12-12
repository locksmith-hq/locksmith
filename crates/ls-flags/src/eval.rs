//! Evaluating one flag from a set: pure, synchronous, never fails.

use serde_json::Value;

use crate::flag::{FlagSet, FlagState};

/// Why a lookup returned what it did. Names follow the OpenFeature resolution reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The flag is enabled and served its default variant.
    Static,
    /// The flag is disabled, so the caller's default was returned.
    Disabled,
    /// No store is configured; the caller's default was returned.
    Default,
    /// The last refresh failed, so the value comes from the last good copy.
    Stale,
    /// Something went wrong; see the error code. The caller's default was returned.
    Error,
}

impl Reason {
    /// Wire name, as in the OpenFeature result (`STATIC`, `DISABLED`, ...).
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Static => "STATIC",
            Reason::Disabled => "DISABLED",
            Reason::Default => "DEFAULT",
            Reason::Stale => "STALE",
            Reason::Error => "ERROR",
        }
    }
}

/// What went wrong. Names follow the OpenFeature error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// Nothing has been loaded yet and no last good copy exists.
    ProviderNotReady,
    FlagNotFound,
    /// The flag's value is not the type the caller asked for.
    TypeMismatch,
    /// Anything else, such as a flag with targeting rules this build cannot evaluate yet.
    General,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::ProviderNotReady => "PROVIDER_NOT_READY",
            ErrorCode::FlagNotFound => "FLAG_NOT_FOUND",
            ErrorCode::TypeMismatch => "TYPE_MISMATCH",
            ErrorCode::General => "GENERAL",
        }
    }
}

/// The result of one lookup. `value` is always usable: on any error it is the caller's default.
#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation<T> {
    pub value: T,
    pub variant: Option<String>,
    pub reason: Reason,
    pub error: Option<ErrorCode>,
    /// The version of the flag that answered, when one did.
    pub flag_version: Option<u64>,
}

impl<T> Evaluation<T> {
    fn fallback(default: T, reason: Reason, error: Option<ErrorCode>) -> Self {
        Evaluation {
            value: default,
            variant: None,
            reason,
            error,
            flag_version: None,
        }
    }
}

/// A type a flag can hold. Implemented for `bool`, `String`, `i64`, `f64` and `serde_json::Value`.
pub trait FlagType: Sized {
    fn from_value(value: &Value) -> Option<Self>;
}

impl FlagType for bool {
    fn from_value(value: &Value) -> Option<Self> {
        value.as_bool()
    }
}

impl FlagType for String {
    fn from_value(value: &Value) -> Option<Self> {
        value.as_str().map(str::to_owned)
    }
}

impl FlagType for i64 {
    fn from_value(value: &Value) -> Option<Self> {
        value.as_i64()
    }
}

impl FlagType for f64 {
    fn from_value(value: &Value) -> Option<Self> {
        value.as_f64()
    }
}

impl FlagType for Value {
    fn from_value(value: &Value) -> Option<Self> {
        Some(value.clone())
    }
}

/// Evaluates `key` against `set`. `None` means nothing was ever loaded.
///
/// Order: no set → not ready; defaults-only set → default; missing → not found; disabled → default;
/// targeting rules → general error (not evaluated yet); otherwise the default variant, checked for type.
pub fn evaluate<T: FlagType>(set: Option<&FlagSet>, key: &str, default: T) -> Evaluation<T> {
    let Some(set) = set else {
        return Evaluation::fallback(default, Reason::Error, Some(ErrorCode::ProviderNotReady));
    };
    if set.defaults_only {
        return Evaluation::fallback(default, Reason::Default, None);
    }
    let Some(flag) = set.get(key) else {
        return Evaluation::fallback(default, Reason::Error, Some(ErrorCode::FlagNotFound));
    };
    let answered = |mut eval: Evaluation<T>| {
        eval.flag_version = Some(flag.version);
        eval
    };
    if flag.state == FlagState::Disabled {
        return answered(Evaluation::fallback(default, Reason::Disabled, None));
    }
    if flag.has_targeting() {
        return answered(Evaluation::fallback(
            default,
            Reason::Error,
            Some(ErrorCode::General),
        ));
    }
    let Some(raw) = flag.variants.get(&flag.default_variant) else {
        // A validated set never gets here; answer safely if a hand-built one does.
        return answered(Evaluation::fallback(
            default,
            Reason::Error,
            Some(ErrorCode::General),
        ));
    };
    match T::from_value(raw) {
        Some(value) => Evaluation {
            value,
            variant: Some(flag.default_variant.clone()),
            reason: Reason::Static,
            error: None,
            flag_version: Some(flag.version),
        },
        None => answered(Evaluation::fallback(
            default,
            Reason::Error,
            Some(ErrorCode::TypeMismatch),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flag::Flag;
    use serde_json::json;

    fn set(flags: impl IntoIterator<Item = Flag>) -> FlagSet {
        FlagSet::from_flags(1, flags).0
    }

    #[test]
    fn enabled_release_toggle() {
        let s = set([
            Flag::release("on-flag", true),
            Flag::release("off-flag", false),
        ]);
        let on = evaluate(Some(&s), "on-flag", false);
        assert!(on.value);
        assert_eq!(on.reason, Reason::Static);
        assert_eq!(on.variant.as_deref(), Some("on"));
        assert_eq!(on.flag_version, Some(1));
        let off = evaluate(Some(&s), "off-flag", true);
        assert!(!off.value);
        assert_eq!(off.variant.as_deref(), Some("off"));
    }

    #[test]
    fn disabled_flag_returns_callers_default() {
        let mut flag = Flag::release("x", true);
        flag.state = FlagState::Disabled;
        let s = set([flag]);
        let eval = evaluate(Some(&s), "x", false);
        assert!(!eval.value);
        assert_eq!(eval.reason, Reason::Disabled);
        assert_eq!(eval.error, None);
    }

    #[test]
    fn missing_flag() {
        let eval = evaluate(Some(&set([])), "nope", true);
        assert!(eval.value);
        assert_eq!(eval.reason, Reason::Error);
        assert_eq!(eval.error, Some(ErrorCode::FlagNotFound));
    }

    #[test]
    fn nothing_loaded() {
        let eval = evaluate::<bool>(None, "x", true);
        assert!(eval.value);
        assert_eq!(eval.error, Some(ErrorCode::ProviderNotReady));
    }

    #[test]
    fn defaults_only_is_not_an_error() {
        let s = FlagSet {
            defaults_only: true,
            ..FlagSet::default()
        };
        let eval = evaluate(Some(&s), "anything", true);
        assert!(eval.value);
        assert_eq!(eval.reason, Reason::Default);
        assert_eq!(eval.error, None);
    }

    #[test]
    fn type_mismatch_returns_default() {
        let s = set([Flag::release("x", true)]);
        let eval = evaluate(Some(&s), "x", "fallback".to_owned());
        assert_eq!(eval.value, "fallback");
        assert_eq!(eval.error, Some(ErrorCode::TypeMismatch));
    }

    #[test]
    fn other_types() {
        let mut flag = Flag::release("limit", true);
        flag.variants = [
            ("small".to_owned(), json!(10)),
            ("big".to_owned(), json!(100)),
        ]
        .into();
        flag.default_variant = "big".into();
        let mut colour = Flag::release("colour", true);
        colour.variants = [("blue".to_owned(), json!("blue"))].into();
        colour.default_variant = "blue".into();
        let s = set([flag, colour]);
        assert_eq!(evaluate(Some(&s), "limit", 0_i64).value, 100);
        assert_eq!(evaluate(Some(&s), "limit", 0.0_f64).value, 100.0);
        assert_eq!(evaluate(Some(&s), "colour", String::new()).value, "blue");
        assert_eq!(
            evaluate(Some(&s), "colour", Value::Null).value,
            json!("blue")
        );
    }

    #[test]
    fn targeting_rules_are_not_silently_ignored() {
        let mut flag = Flag::release("x", true);
        flag.targeting = Some(json!({"if": [true, "on", "off"]}));
        let s = set([flag]);
        let eval = evaluate(Some(&s), "x", false);
        assert!(!eval.value);
        assert_eq!(eval.error, Some(ErrorCode::General));

        let mut empty = Flag::release("y", true);
        empty.targeting = Some(json!({}));
        let s = set([empty]);
        assert_eq!(evaluate(Some(&s), "y", false).reason, Reason::Static);
    }

    #[test]
    fn wire_names() {
        assert_eq!(Reason::Static.as_str(), "STATIC");
        assert_eq!(ErrorCode::FlagNotFound.as_str(), "FLAG_NOT_FOUND");
    }
}
