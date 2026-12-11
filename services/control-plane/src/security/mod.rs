//! Security watch: decoy secrets that trip, and detections that read the ledger.
//!
//! Everything here writes to the audit ledger, so every trip and alert is as tamper-evident
//! as the events it is about (per-org hash chain, hybrid Ed25519 + ML-DSA-65 checkpoints).
//! The notification fan-out then tells owners, by the same rules as any other event.
//!
//! - **Decoys** ([`decoy`]) are the honey secrets of migration 0021. They look like any other
//!   secret, but nothing may use one: the gateway's material fetch refuses it, and a relay,
//!   Git, AWS or database use of one writes `honey.triggered` with the agent that reached for
//!   it.
//! - **Detections** ([`detect`]) count refusals and failed sign-ins per actor over a window and
//!   write `security.alert` when a count reaches its threshold. A paid build may tune them
//!   (`security_rule_settings`); the open build reads the built-in defaults or the stored ones.
//!
//! Nothing here reads or writes a secret value except [`decoy::generate`], which makes a
//! decoy's value straight into [`ls_envelope::SecretBytes`].

pub mod decoy;
pub mod detect;

use ls_audit::{Code, kind};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The closed set of detections. Their keys are the `security_rule_settings.rule` values.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    /// One agent or person refused again and again: probing for secrets it has no grant to.
    DeniedBurst,
    /// One person's sign-in failing again and again: someone guessing a code.
    SignInFailures,
}

/// A detection's effective settings: the built-in default, or a paid build's override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RuleSettings {
    pub rule: Rule,
    pub enabled: bool,
    /// How many matching events by one actor inside the window raise an alert.
    pub threshold: i32,
    /// The window, in minutes.
    pub window_minutes: i32,
    /// `false` while the built-in default applies.
    pub customized: bool,
}

/// The lowest and highest threshold and window a setting may hold (the table's checks).
pub const THRESHOLD_RANGE: std::ops::RangeInclusive<i32> = 2..=10_000;
pub const WINDOW_RANGE: std::ops::RangeInclusive<i32> = 1..=1_440;

impl Rule {
    pub const ALL: [Rule; 2] = [Rule::DeniedBurst, Rule::SignInFailures];

    pub fn key(self) -> &'static str {
        match self {
            Rule::DeniedBurst => "denied_burst",
            Rule::SignInFailures => "sign_in_failures",
        }
    }

    pub fn from_key(s: &str) -> Option<Rule> {
        Self::ALL.into_iter().find(|r| r.key() == s)
    }

    /// The ledger code the alert names the rule by.
    pub fn code(self) -> Code {
        match self {
            Rule::DeniedBurst => Code::new("denied_burst"),
            Rule::SignInFailures => Code::new("sign_in_failures"),
        }
    }

    /// The ledger kinds the rule counts.
    pub fn kinds(self) -> &'static [Code] {
        match self {
            Rule::DeniedBurst => &[
                kind::RELAY_DENIED,
                kind::GIT_DENIED,
                kind::AWS_CREDENTIALS_DENIED,
                kind::DB_SESSION_DENIED,
                kind::WORKLOAD_IDENTITY_DENIED,
                kind::AGENT_REFUSED,
            ],
            Rule::SignInFailures => &[kind::AUTH_VERIFY_FAILED, kind::AUTH_EMAIL_CODE_FAILED],
        }
    }

    /// The built-in settings: ten refusals in ten minutes; two used-up sign-in codes (or unverified-email
    /// refusals) in an hour. A sign-in failure is written to the person's own ledger (their personal workspace), so
    /// that rule tells the person whose account it is, and each code is only used up after five wrong tries.
    pub fn default_settings(self) -> RuleSettings {
        let (threshold, window_minutes) = match self {
            Rule::DeniedBurst => (10, 10),
            Rule::SignInFailures => (2, 60),
        };
        RuleSettings {
            rule: self,
            enabled: true,
            threshold,
            window_minutes,
            customized: false,
        }
    }
}

/// Every detection's settings for the bound org: its stored overrides over the defaults.
pub async fn rule_settings(
    c: &mut crate::db::sql::PgConnection,
) -> Result<Vec<RuleSettings>, crate::db::sql::Error> {
    use crate::db::sql::{self, Row};
    let rows = sql::query(
        "SELECT rule, enabled, threshold, window_minutes FROM security_rule_settings ORDER BY rule",
    )
    .fetch_all(c)
    .await?;
    let mut out: Vec<RuleSettings> = Rule::ALL.iter().map(|r| r.default_settings()).collect();
    for row in &rows {
        let Some(rule) = Rule::from_key(row.try_get("rule")?) else {
            continue;
        };
        if let Some(s) = out.iter_mut().find(|s| s.rule == rule) {
            s.enabled = row.try_get("enabled")?;
            s.threshold = row.try_get("threshold")?;
            s.window_minutes = row.try_get("window_minutes")?;
            s.customized = true;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_keys_round_trip_and_match_the_table() {
        for r in Rule::ALL {
            assert_eq!(Rule::from_key(r.key()), Some(r));
            assert_eq!(r.code().as_str(), r.key());
            assert_eq!(serde_json::to_value(r).unwrap(), r.key());
            let d = r.default_settings();
            assert!(THRESHOLD_RANGE.contains(&d.threshold));
            assert!(WINDOW_RANGE.contains(&d.window_minutes));
            assert!(d.enabled && !d.customized);
        }
        assert_eq!(Rule::from_key("decoy"), None);
        let sql = include_str!("../../migrations/0070_security_watch.sql");
        assert!(sql.contains("rule IN ('denied_burst', 'sign_in_failures')"));
    }

    #[test]
    fn every_counted_kind_is_a_ledger_kind() {
        for r in Rule::ALL {
            for k in r.kinds() {
                assert!(kind::ALL.contains(k), "{} is not a ledger kind", k.as_str());
            }
        }
    }
}
