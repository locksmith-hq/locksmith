//! API keys: a user's scripts call the management API as them, with less access than they have (locksmith-roadmap
//! docs/design/api-keys.md).
//!
//! Format: `lsuk_`, then 65 characters for `org_id(16) || random(32)`, then 6 characters for the CRC-32 of all that
//! stands before them, all of `[0-9A-Za-z]`. The workspace id is routing data, not a secret: it says under which
//! workspace's row-level security to look. The checksum lets a scanner drop a lookalike; it proves nothing. Only the
//! SHA-256 of the whole text is stored.
//!
//! A key is sent as `Authorization: Bearer` on the management API only: the gateway, the MCP endpoints and the sign-in
//! routes refuse it. What it may call is [`crate::authz::key_access`].

use std::cell::Cell;
use std::net::IpAddr;
use std::time::Duration;

use axum::extract::Request;
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::Response;
use secrecy::{ExposeSecret, SecretString};
use serde::de::{self, Deserialize, Deserializer, Visitor};
use serde::{Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, bearer};
use crate::authz::key_access::{Access, Rule};
use crate::authz::roles::KeyInUse;
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection, Row as _};
use crate::notify::email::{self, Content, Tone};
use crate::notify::mailer::OutboundMail;
use crate::problem::{ApiError, Kind};

/// What a user's key starts with.
pub const USER_PREFIX: &str = "lsuk_";
const RAW_BYTES: usize = 16 + 32;
/// 62^65 is the first power of 62 above 2^384.
const BODY_CHARS: usize = 65;
const CHECKSUM_CHARS: usize = 6;
const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// A new key, to be shown once. No `Debug`, `Display` or `Clone`; `Serialize` only for the one answer that carries it.
pub struct NewKey(SecretString);

/// What is kept of a key.
#[derive(Clone)]
pub struct Stored {
    pub hash: [u8; 32],
    pub last4: String,
}

impl NewKey {
    pub fn generate(org_id: Uuid) -> Result<(Self, Stored), ApiError> {
        let random =
            ls_crypto::SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
        let mut raw = Zeroizing::new([0u8; RAW_BYTES]);
        raw[..16].copy_from_slice(org_id.as_bytes());
        raw[16..].copy_from_slice(random.expose());
        // Its whole size at once: growing would leave a copy behind.
        let mut text = Zeroizing::new(String::with_capacity(
            USER_PREFIX.len() + BODY_CHARS + CHECKSUM_CHARS,
        ));
        text.push_str(USER_PREFIX);
        push_body(&raw, &mut text);
        let sum = checksum(&text);
        text.push_str(&sum);
        let stored = Stored {
            hash: Sha256::digest(text.as_bytes()).into(),
            last4: text[text.len() - 4..].to_owned(),
        };
        Ok((Self(SecretString::from(text.as_str())), stored))
    }

    /// The key's text (for tests that send it).
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl Serialize for NewKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.0.expose_secret())
    }
}

/// A key's text in a request body. No `Debug`, `Display`, `Clone` or `Serialize`.
pub struct KeyInput(SecretString);

impl KeyInput {
    pub fn parse(&self) -> Option<Presented> {
        Presented::parse(self.0.expose_secret())
    }
}

impl<'de> Deserialize<'de> for KeyInput {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = KeyInput;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<KeyInput, E> {
                Ok(KeyInput(SecretString::from(s)))
            }
        }
        d.deserialize_string(V)
    }
}

/// A key somebody sent that has the right shape: where to look, and what for. Not the key itself.
#[derive(Clone, Copy)]
pub struct Presented {
    pub org_id: Uuid,
    pub hash: [u8; 32],
}

impl Presented {
    pub fn parse(text: &str) -> Option<Self> {
        let body = text.strip_prefix(USER_PREFIX)?;
        if body.len() != BODY_CHARS + CHECKSUM_CHARS || !body.is_ascii() {
            return None;
        }
        let (kept, sum) = text.split_at(text.len() - CHECKSUM_CHARS);
        if checksum(kept) != sum {
            return None;
        }
        let raw = read_body(&body[..BODY_CHARS])?;
        Some(Self {
            org_id: Uuid::from_slice(&raw[..16]).ok()?,
            hash: Sha256::digest(text.as_bytes()).into(),
        })
    }
}

/// `raw` as a base-62 number of [`BODY_CHARS`] digits.
fn push_body(raw: &[u8; RAW_BYTES], out: &mut String) {
    let mut number = Zeroizing::new(*raw);
    let mut digits = Zeroizing::new([0u8; BODY_CHARS]);
    for digit in digits.iter_mut().rev() {
        let mut rest = 0u32;
        for byte in number.iter_mut() {
            let value = (rest << 8) | u32::from(*byte);
            *byte = (value / 62) as u8;
            rest = value % 62;
        }
        *digit = DIGITS[rest as usize];
    }
    out.extend(digits.iter().map(|d| char::from(*d)));
}

/// The bytes [`push_body`] wrote; `None` for a character that is no digit or a number that does not fit.
fn read_body(body: &str) -> Option<Zeroizing<[u8; RAW_BYTES]>> {
    let mut raw = Zeroizing::new([0u8; RAW_BYTES]);
    for c in body.bytes() {
        let mut carry = DIGITS.iter().position(|d| *d == c)? as u32;
        for byte in raw.iter_mut().rev() {
            let value = u32::from(*byte) * 62 + carry;
            *byte = (value & 0xff) as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(raw)
}

fn checksum(text: &str) -> String {
    let mut sum = crc32fast::hash(text.as_bytes());
    let mut out = [0u8; CHECKSUM_CHARS];
    for digit in out.iter_mut().rev() {
        *digit = DIGITS[(sum % 62) as usize];
        sum /= 62;
    }
    out.iter().map(|d| char::from(*d)).collect()
}

/// The key a request's `Authorization` header carries: `None` when it carries something else.
pub fn sent(authorization: &[u8]) -> Option<&str> {
    bearer(authorization)
        .and_then(|t| std::str::from_utf8(t).ok())
        .filter(|t| t.starts_with(USER_PREFIX))
}

/// A key that works, as it is stored.
struct Found {
    id: Uuid,
    user_id: Uuid,
    access: Access,
    /// The workspace lets users have keys.
    on: bool,
    /// The address is one the key may be used from.
    address_ok: bool,
}

/// The live key `key` stands for, marked as used now from `ip`. `None` for one that is unknown, ended or revoked.
async fn find(
    state: &AppState,
    key: Presented,
    ip: Option<IpAddr>,
) -> Result<Option<Found>, ApiError> {
    let found = state
        .db()
        .with_org(key.org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT k.id, k.user_id, k.access::text AS access, k.all_projects, o.user_api_keys, \
                       k.allowed_cidrs IS NULL OR coalesce($2::inet <<= ANY(k.allowed_cidrs), false) AS address_ok \
                     FROM api_keys k JOIN orgs o ON o.id = k.org_id \
                     WHERE k.org_id = $1 AND k.token_hash = $3 AND k.revoked_at IS NULL AND k.expires_at > now()",
                )
                .bind(key.org_id)
                .bind(ip.map(|i| i.to_string()))
                .bind(key.hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else { return Ok(None) };
                let access: String = row.try_get("access")?;
                let found = Found {
                    id: row.try_get("id")?,
                    user_id: row.try_get("user_id")?,
                    access: Access {
                        levels: crate::hub_connections::levels_from(
                            &serde_json::from_str(&access).unwrap_or_default(),
                        ),
                        all_projects: row.try_get("all_projects")?,
                    },
                    on: row.try_get("user_api_keys")?,
                    address_ok: row.try_get("address_ok")?,
                };
                if found.on && found.address_ok {
                    // Once a minute is enough for a list, and spares a write on every request.
                    sql::query(
                        "UPDATE api_keys SET last_used_at = now(), last_used_ip = $2 WHERE id = $1 \
                         AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute' \
                              OR last_used_ip IS DISTINCT FROM $2)",
                    )
                    .bind(found.id)
                    .bind(ip.map(|i| i.to_string()))
                    .execute(&mut *c)
                    .await?;
                }
                Ok::<_, ApiError>(Some(found))
            })
        })
        .await;
    match found {
        // A key of a deleted workspace is a key that does not work.
        Err(e) if e.kind == Kind::NotFound => Ok(None),
        other => other,
    }
}

/// Ends the live key `id`: whether it was live.
pub(crate) async fn end(c: &mut PgConnection, id: Uuid) -> sql::Result<bool> {
    let ended = sql::query(
        "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(id)
    .execute(c)
    .await?;
    Ok(ended.rows_affected() > 0)
}

/// A key that somebody found and that was ended for it.
pub(crate) struct Ended {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: String,
    pub last4: String,
}

/// Ends the live key `key` stands for; `None` when there is none.
pub(crate) async fn end_found(state: &AppState, key: Presented) -> Result<Option<Ended>, ApiError> {
    let ended = state
        .db()
        .with_org(key.org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "UPDATE api_keys SET revoked_at = now() WHERE org_id = $1 AND token_hash = $2 \
                     AND revoked_at IS NULL AND expires_at > now() RETURNING id, user_id, name, last4",
                )
                .bind(key.org_id)
                .bind(key.hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else { return Ok(None) };
                let ended = Ended {
                    id: row.try_get("id")?,
                    user_id: row.try_get("user_id")?,
                    name: row.try_get("name")?,
                    last4: row.try_get("last4")?,
                };
                let event = audit::api_key_reported(key.org_id, ended.id, ended.user_id);
                audit::append(c, key.org_id, &event).await?;
                Ok::<_, ApiError>(Some(ended))
            })
        })
        .await;
    match ended {
        Err(e) if e.kind == Kind::NotFound => Ok(None),
        other => other,
    }
}

/// What a user is emailed about their key.
#[derive(Clone, Copy)]
pub(crate) enum News {
    Made,
    Found,
}

const MAIL_TIMEOUT: Duration = Duration::from_secs(5);
const FOOTER: &str =
    "Locksmith sends this for every API key that is made or reported, and it cannot be turned off.";

/// Email the user about their key. A mail that cannot be sent never undoes what was done.
pub(crate) async fn tell(
    state: &AppState,
    user_id: Uuid,
    news: News,
    name: &str,
    last4: &str,
    from: &Caller,
) {
    let Some(mailer) = state.mailer() else {
        return;
    };
    type Address = (Option<String>, Option<String>);
    let to: Result<Option<Address>, sql::Error> = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query_as("SELECT email, time_zone FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_optional(c)
                    .await
            })
        })
        .await;
    let Ok(Some((Some(to), time_zone))) = to else {
        tracing::warn!(user_id = %user_id, "API key email has no address");
        return;
    };
    let now = crate::notify::iso_millis(time::OffsetDateTime::now_utc());
    let when = email::when(&now, time_zone.as_deref());
    let href = email::console_link(state.emailed_console_url(), "account");
    let mail = mail(&to, news, (name, last4), &when, from, href);
    if !matches!(
        tokio::time::timeout(MAIL_TIMEOUT, mailer.send(&mail)).await,
        Ok(Ok(()))
    ) {
        tracing::warn!(user_id = %user_id, "API key email not sent");
    }
}

fn mail(
    to: &str,
    news: News,
    (name, last4): (&str, &str),
    when: &str,
    from: &Caller,
    href: Option<String>,
) -> OutboundMail {
    let mut rows = vec![
        ("API key".to_owned(), name.to_owned()),
        ("Ends in".to_owned(), last4.to_owned()),
        ("When".to_owned(), when.to_owned()),
    ];
    let (title, body, tone) = match news {
        News::Made => {
            // For a found key it would be the address of whoever reported it.
            if let Some(ip) = &from.ip {
                rows.push(("IP address".to_owned(), ip.clone()));
            }
            (
                "New API key on your Locksmith account",
                "An API key was made that acts as you. If it was you, there is nothing to do. If it was not, revoke it in \
                 your user settings, then change the password of your sign-in service.",
                Tone::Brand,
            )
        }
        News::Found => (
            "Your API key was found and revoked",
            "Somebody found this API key outside your control and reported it, so it no longer works. Check the activity \
             of your workspace for what was done with it, and make a new key for whatever used it.",
            Tone::Warning,
        ),
    };
    email::to_account(
        to,
        Content {
            workspace: "Locksmith".to_owned(),
            product: "API keys".to_owned(),
            icon: None,
            tone,
            title: title.to_owned(),
            body: body.to_owned(),
            rows,
            href,
            footer: FOOTER.to_owned(),
        },
        "api-key",
    )
}

/// Whether a request carries a key that works. The edge asks before it looks up any id the request names.
pub(crate) async fn holds(state: &AppState, headers: &HeaderMap) -> bool {
    let key = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| sent(v.as_bytes()))
        .and_then(Presented::parse);
    let Some(key) = key else { return false };
    let known: Result<bool, sql::Error> = state
        .db()
        .with_org(key.org_id, move |c| {
            Box::pin(async move {
                sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM api_keys WHERE org_id = $1 AND token_hash = $2 \
                     AND revoked_at IS NULL AND expires_at > now())",
                )
                .bind(key.org_id)
                .bind(key.hash.as_slice())
                .fetch_one(c)
                .await
            })
        })
        .await;
    known.unwrap_or(false)
}

/// What the route a request matched asks of a key ([`crate::authz::routes::gate`] puts it there). None: keys are refused.
#[derive(Debug, Clone, Copy)]
pub struct Asked(pub Option<Rule>);

/// Binds a request that carries a key to the key's workspace, as its user, with what the user holds now cut down to what
/// the key allows. `401` for a key that does not work, `403` for a route or an address it may not use.
///
/// How the user signs in to the console (their method, a 2FA code) is not asked again: they did it to make the key. That
/// they are still a member, and the workspace's network rule, are.
pub(crate) async fn bind(
    state: &AppState,
    parts: &Parts,
    text: &str,
) -> Result<OrgBinding, ApiError> {
    let key = Presented::parse(text).ok_or_else(ApiError::unauthenticated)?;
    let ip = crate::caller::address(state, &parts.extensions, &parts.headers);
    let found = find(state, key, ip)
        .await?
        .ok_or_else(ApiError::unauthenticated)?;
    let user = crate::users::access_in(state, found.user_id, key.org_id).await?;
    let role = user.role.ok_or_else(ApiError::unauthenticated)?;
    if !found.on {
        return Err(ApiError::new(
            Kind::Forbidden,
            "API keys of users are turned off in this workspace.",
        ));
    }
    if !found.address_ok {
        return Err(ApiError::new(
            Kind::Forbidden,
            "This API key may not be used from your network address.",
        ));
    }
    crate::auth::network_gate(state, key.org_id, found.user_id, ip).await?;
    let rule = parts.extensions.get::<Asked>().and_then(|a| a.0);
    let Some(rule) = rule else {
        return Err(ApiError::not_with_api_key());
    };
    if !found.access.allows(rule) {
        return Err(refused(rule));
    }
    // A self-hosted install serves its one workspace only.
    if state.single_workspace().is_some()
        && crate::install::workspace(state.db()).await? != Some(key.org_id)
    {
        return Err(ApiError::unauthenticated());
    }
    let span = tracing::Span::current();
    span.record("org_id", tracing::field::display(key.org_id));
    span.record("user_id", tracing::field::display(found.user_id));
    let in_use = KeyInUse {
        id: found.id,
        all_projects: found.access.all_projects,
    };
    let _ = IN_USE.try_with(|k| k.set(Some(found.id)));
    Ok(OrgBinding {
        org_id: key.org_id,
        role: Some(role),
        member: Some(found.user_id),
        user: Some(found.user_id),
        dev: false,
        held: user
            .held
            .limited_to(found.access.permissions())
            .through(in_use),
    })
}

fn refused(rule: Rule) -> ApiError {
    match rule {
        Rule::Any | Rule::Agents | Rule::SendOut => ApiError::not_with_api_key(),
        Rule::Area(area, need) | Rule::EveryProject(area, need) => {
            let what = match need {
                ls_mcp_server::access::Need::View => "view",
                ls_mcp_server::access::Need::Change => "change",
            };
            let all = match rule {
                Rule::EveryProject(..) => " in every project",
                _ => "",
            };
            ApiError::new(
                Kind::Forbidden,
                format!(
                    "This API key may not do this: it needs `{}: {what}`{all}.",
                    area.as_str()
                ),
            )
        }
    }
}

/// The projects a key for chosen projects works in.
pub(crate) async fn projects_of(c: &mut PgConnection, key: Uuid) -> sql::Result<Vec<Uuid>> {
    sql::query_scalar("SELECT project_id FROM api_key_projects WHERE api_key_id = $1")
        .bind(key)
        .fetch_all(c)
        .await
}

tokio::task_local! {
    /// The key the request running in this task came with, once it is known.
    static IN_USE: Cell<Option<Uuid>>;
}

/// The middleware that lets [`in_use`] answer for the request it wraps.
pub async fn remember(request: Request, next: Next) -> Response {
    IN_USE.scope(Cell::new(None), next.run(request)).await
}

/// The key the running request came with, for the audit log to name.
pub(crate) fn in_use() -> Option<Uuid> {
    IN_USE.try_with(Cell::get).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_reads_back_to_its_workspace_and_its_hash() {
        for org in [Uuid::now_v7(), Uuid::nil(), Uuid::max()] {
            let (key, stored) = NewKey::generate(org).unwrap();
            let text = key.expose();
            assert_eq!(text.len(), 5 + 65 + 6);
            assert!(text[5..].bytes().all(|b| b.is_ascii_alphanumeric()));
            assert!(text.ends_with(&stored.last4));
            let read = Presented::parse(text).unwrap();
            assert_eq!((read.org_id, read.hash), (org, stored.hash));
        }
    }

    #[test]
    fn a_changed_cut_or_foreign_text_is_no_key() {
        let (key, _) = NewKey::generate(Uuid::now_v7()).unwrap();
        let text = key.expose();
        let other = if text.as_bytes()[20] == b'x' {
            "y"
        } else {
            "x"
        };
        let mut changed = text.to_owned();
        changed.replace_range(20..21, other);
        // The largest number of 65 digits does not fit in 48 bytes, whatever its checksum.
        let mut large = format!("{USER_PREFIX}{}", "z".repeat(BODY_CHARS));
        large.push_str(&checksum(&large));
        for bad in [
            changed.as_str(),
            &text[..text.len() - 1],
            &text[5..],
            &format!("{text}0"),
            &text.replacen("lsuk_", "lssk_", 1),
            &large,
            &format!("{USER_PREFIX}{}", "é".repeat(35)),
            "lsuk_",
            "",
        ] {
            assert!(Presented::parse(bad).is_none(), "{} characters", bad.len());
        }
    }

    #[test]
    fn only_a_bearer_with_the_prefix_is_a_key() {
        assert_eq!(sent(b"Bearer lsuk_abc"), Some("lsuk_abc"));
        assert_eq!(sent(b"Basic lsuk_abc"), None);
        assert_eq!(sent(b"Bearer eyJhbGciOiJFUzI1NiJ9"), None);
    }
}
