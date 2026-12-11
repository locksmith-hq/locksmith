//! Decoy secrets: what one looks like, and what happens when something reaches for one.

use ls_audit::{Actor, Attrs, Code, Event, Target, attr, kind, outcome};
use ls_envelope::SecretBytes;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection};

/// What a decoy imitates: the `secrets.honey_template` values (migration 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    /// An AWS access key id (`AKIA` and 16 more).
    AwsAccessKey,
    /// A GitHub personal access token (`ghp_` and 36 more).
    GithubPat,
    /// A Slack bot token (`xoxb-...`).
    SlackToken,
    /// Forty hex digits, like most API keys.
    GenericApiKey,
}

impl Template {
    pub const ALL: [Template; 4] = [
        Template::AwsAccessKey,
        Template::GithubPat,
        Template::SlackToken,
        Template::GenericApiKey,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Template::AwsAccessKey => "aws_access_key",
            Template::GithubPat => "github_pat",
            Template::SlackToken => "slack_token",
            Template::GenericApiKey => "generic_api_key",
        }
    }

    pub fn from_key(s: &str) -> Option<Template> {
        Self::ALL.into_iter().find(|t| t.key() == s)
    }
}

/// The random source failed; nothing was made.
#[derive(Debug)]
pub struct NoRandom;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALNUM: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const DIGITS: &[u8; 10] = b"0123456789";
const HEX: &[u8; 16] = b"0123456789abcdef";

/// A fresh value in the template's shape, straight into [`SecretBytes`] (zeroized on drop). It
/// is random, valid nowhere, and never returned by any route.
pub fn generate(template: Template) -> Result<SecretBytes, NoRandom> {
    let a = ls_crypto::SecretKey32::random().map_err(|_| NoRandom)?;
    let b = ls_crypto::SecretKey32::random().map_err(|_| NoRandom)?;
    let mut random = a.expose().iter().chain(b.expose().iter()).copied();
    // Every shape is under 64 bytes: the buffer never grows, so no copy is left behind.
    let mut out: Vec<u8> = Vec::with_capacity(64);
    let mut take = |out: &mut Vec<u8>, alphabet: &[u8], n: usize| {
        for _ in 0..n {
            let r = random.next().unwrap_or(0);
            out.push(alphabet[usize::from(r) % alphabet.len()]);
        }
    };
    match template {
        Template::AwsAccessKey => {
            out.extend_from_slice(b"AKIA");
            take(&mut out, BASE32, 16);
        }
        Template::GithubPat => {
            out.extend_from_slice(b"ghp_");
            take(&mut out, ALNUM, 36);
        }
        Template::SlackToken => {
            out.extend_from_slice(b"xoxb-");
            take(&mut out, DIGITS, 12);
            out.push(b'-');
            take(&mut out, DIGITS, 13);
            out.push(b'-');
            take(&mut out, ALNUM, 24);
        }
        Template::GenericApiKey => take(&mut out, HEX, 40),
    }
    debug_assert!(out.len() <= 64);
    Ok(SecretBytes::new(out))
}

/// Whether `secret_id` is a decoy of the bound org.
pub async fn is_decoy(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, sql::Error> {
    Ok(
        sql::query_scalar::<_, bool>("SELECT kind = 'honey' FROM secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_optional(c)
            .await?
            .unwrap_or(false),
    )
}

/// How long one trip by one actor stands for every later one: a retry loop is one alert.
pub const TRIP_QUIET_SECS: i64 = 120;

/// `honey.triggered`: `actor` reached for the decoy `secret_id` through `via` (a ledger kind, or
/// `material`). Refused, always.
pub fn triggered(actor: Actor, secret_id: Uuid, via: Code) -> Event {
    Event {
        kind: kind::HONEY_TRIGGERED,
        actor,
        target: Some(Target::Secret(secret_id)),
        outcome: outcome::DENIED,
        attrs: Attrs::new().code(attr::VIA, via),
    }
}

/// Writes `honey.triggered` in the caller's transaction unless one for the same decoy (and, with
/// `same_actor`, the same actor) was written in the last [`TRIP_QUIET_SECS`]. Returns whether it
/// wrote one.
pub async fn trip(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    secret_id: Uuid,
    via: Code,
    same_actor: bool,
) -> Result<bool, sql::Error> {
    let target = Target::Secret(secret_id).to_text();
    let recent: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1 AND kind = 'honey.triggered' \
         AND target = $2 AND at > now() - make_interval(secs => $3) AND ($4::text IS NULL OR actor = $4))",
    )
    .bind(org_id)
    .bind(&target)
    .bind(TRIP_QUIET_SECS as f64)
    .bind(same_actor.then(|| actor.to_text()))
    .fetch_one(&mut *c)
    .await?;
    if recent {
        return Ok(false);
    }
    crate::audit::append(c, org_id, &triggered(actor, secret_id, via)).await?;
    Ok(true)
}

/// `decoy.created`: who planted which decoy, and what it imitates.
pub fn created(actor: Actor, secret_id: Uuid, template: Template) -> Event {
    Event {
        kind: kind::DECOY_CREATED,
        actor,
        target: Some(Target::Secret(secret_id)),
        outcome: outcome::OK,
        attrs: Attrs::new().code(attr::REASON, Code::new(template.key())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: Template) -> String {
        String::from_utf8(generate(t).unwrap().expose().to_vec()).unwrap()
    }

    #[test]
    fn values_have_the_template_shape_and_differ_every_time() {
        let aws = text(Template::AwsAccessKey);
        assert_eq!(aws.len(), 20);
        assert!(aws.starts_with("AKIA"));
        assert!(aws[4..].bytes().all(|b| BASE32.contains(&b)));

        let gh = text(Template::GithubPat);
        assert_eq!(gh.len(), 40);
        assert!(gh.starts_with("ghp_") && gh[4..].bytes().all(|b| b.is_ascii_alphanumeric()));

        let slack = text(Template::SlackToken);
        let parts: Vec<&str> = slack.split('-').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "xoxb");
        assert_eq!(
            (parts[1].len(), parts[2].len(), parts[3].len()),
            (12, 13, 24)
        );
        assert!(
            parts[1]
                .bytes()
                .chain(parts[2].bytes())
                .all(|b| b.is_ascii_digit())
        );

        let key = text(Template::GenericApiKey);
        assert_eq!(key.len(), 40);
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );

        assert_ne!(text(Template::GenericApiKey), key);
        assert_ne!(text(Template::GithubPat), gh);
    }

    #[test]
    fn template_keys_match_the_table() {
        let sql = include_str!("../../migrations/0021_honey_tokens.sql");
        for t in Template::ALL {
            assert_eq!(Template::from_key(t.key()), Some(t));
            assert_eq!(serde_json::to_value(t).unwrap(), t.key());
            assert!(sql.contains(&format!("'{}'", t.key())));
        }
    }
}
