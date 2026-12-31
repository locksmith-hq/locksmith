//! API keys: scripts call the management API as the user who made the key, with less access than they have, or as a
//! service account (locksmith-roadmap docs/design/api-keys.md).
//!
//! Format: `lsuk_` for a user's key and `lssk_` for a service account's, then 65 characters for `org_id(16) || random(32)`, then 6 characters for the CRC-32 of all that
//! stands before them, all of `[0-9A-Za-z]`. The workspace id is routing data, not a secret: it says under which
//! workspace's row-level security to look. The checksum lets a scanner drop a lookalike; it proves nothing. Only the
//! SHA-256 of the whole text is stored.
//!
//! A key is sent as `Authorization: Bearer` on the management API only: the gateway, the MCP endpoints and the sign-in
//! routes refuse it. What it may call is [`crate::authz::key_access`]. It never reads a value there: a service account's
//! key is traded for a token that does (`POST /v1/service-account-tokens/api-key`), a user's never. A service account's 15-minute token
//! ([`crate::service_auth`]) is let in here too, as one of its keys.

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

use crate::agent_token::ServiceClaims;
use crate::app::AppState;
use crate::audit;
use crate::auth::{OrgBinding, bearer};
use crate::authz::key_access::{Access, Rule};
use crate::authz::roles::{Held, KeyInUse};
use crate::caller::Caller;
use crate::db::sql::{self, PgConnection, Row as _};
use crate::notify::email::{self, Message, Tone};
use crate::problem::{ApiError, Kind};
use crate::service_trust::Trusted;

/// What a user's key starts with.
pub const USER_PREFIX: &str = "lsuk_";
/// What a service account's key starts with. As long as [`USER_PREFIX`].
pub const SERVICE_PREFIX: &str = "lssk_";
const RAW_BYTES: usize = 16 + 32;
/// 62^65 is the first power of 62 above 2^384.
const BODY_CHARS: usize = 65;
const CHECKSUM_CHARS: usize = 6;
const DIGITS: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Who a key belongs to and acts as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOwner {
    User(Uuid),
    ServiceAccount(Uuid),
}

impl KeyOwner {
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::User(_) => USER_PREFIX,
            Self::ServiceAccount(_) => SERVICE_PREFIX,
        }
    }

    /// The owner of an `api_keys` row, which has exactly one.
    pub(crate) fn of(row: &sql::PgRow) -> sql::Result<Self> {
        Ok(match row.try_get("user_id")? {
            Some(user) => Self::User(user),
            None => Self::ServiceAccount(row.try_get("service_account_id")?),
        })
    }

    /// Its value for the `user_id` and `service_account_id` columns.
    pub(crate) const fn columns(self) -> (Option<Uuid>, Option<Uuid>) {
        match self {
            Self::User(id) => (Some(id), None),
            Self::ServiceAccount(id) => (None, Some(id)),
        }
    }
}

/// A new key, to be shown once. No `Debug`, `Display` or `Clone`; `Serialize` only for the one answer that carries it.
pub struct NewKey(SecretString);

/// What is kept of a key.
#[derive(Clone)]
pub struct Stored {
    pub hash: [u8; 32],
    pub last4: String,
}

impl NewKey {
    pub fn generate(org_id: Uuid, prefix: &str) -> Result<(Self, Stored), ApiError> {
        let random =
            ls_crypto::SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
        let mut raw = Zeroizing::new([0u8; RAW_BYTES]);
        raw[..16].copy_from_slice(org_id.as_bytes());
        raw[16..].copy_from_slice(random.expose());
        // Its whole size at once: growing would leave a copy behind.
        let mut text = Zeroizing::new(String::with_capacity(
            prefix.len() + BODY_CHARS + CHECKSUM_CHARS,
        ));
        text.push_str(prefix);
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
        let body = text
            .strip_prefix(USER_PREFIX)
            .or_else(|| text.strip_prefix(SERVICE_PREFIX))?;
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
        .filter(|t| t.starts_with(USER_PREFIX) || t.starts_with(SERVICE_PREFIX))
}

/// What a request that is no user's own session came with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Through {
    Key(Uuid),
    /// A service account's token, from signing in through this trust.
    Trust(Uuid),
}

impl Through {
    pub(crate) const fn id(self) -> Uuid {
        match self {
            Self::Key(id) | Self::Trust(id) => id,
        }
    }
}

/// A key that works, as it is stored, or a service account that signed in.
pub(crate) struct Found {
    pub through: Through,
    pub owner: KeyOwner,
    access: Access,
    /// A service account may change what production protects.
    production: bool,
    /// The workspace lets users have keys, or the service account is not paused.
    pub on: bool,
    /// The address is one the key may be used from.
    pub address_ok: bool,
}

/// The live key `key` stands for, marked as used now from `ip`. `None` for one that is unknown, ended or revoked.
pub(crate) async fn find(
    state: &AppState,
    key: Presented,
    ip: Option<IpAddr>,
) -> Result<Option<Found>, ApiError> {
    let found = state
        .db()
        .with_org(key.org_id, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT k.id, k.user_id, k.service_account_id, coalesce(s.access, k.access)::text AS access, \
                       coalesce(s.all_projects, k.all_projects) AS all_projects, \
                       coalesce(s.production, false) AS production, \
                       coalesce(s.manage_agents, false) AS manage_agents, \
                       CASE WHEN s.id IS NULL THEN o.user_api_keys ELSE s.paused_at IS NULL END AS works, \
                       k.allowed_cidrs IS NULL OR coalesce($2::inet <<= ANY(k.allowed_cidrs), false) AS address_ok \
                     FROM api_keys k JOIN orgs o ON o.id = k.org_id \
                       LEFT JOIN service_accounts s ON s.org_id = k.org_id AND s.id = k.service_account_id \
                     WHERE k.org_id = $1 AND k.token_hash = $3 AND k.revoked_at IS NULL AND k.expires_at > now()",
                )
                .bind(key.org_id)
                .bind(ip.map(|i| i.to_string()))
                .bind(key.hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else { return Ok(None) };
                let id: Uuid = row.try_get("id")?;
                let found = Found {
                    through: Through::Key(id),
                    owner: KeyOwner::of(&row)?,
                    access: access_of(&row)?,
                    production: row.try_get("production")?,
                    on: row.try_get("works")?,
                    address_ok: row.try_get("address_ok")?,
                };
                if found.on && found.address_ok {
                    // Once a minute is enough for a list, and spares a write on every request.
                    sql::query(
                        "UPDATE api_keys SET last_used_at = now(), last_used_ip = $2 WHERE id = $1 \
                         AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute' \
                              OR last_used_ip IS DISTINCT FROM $2)",
                    )
                    .bind(id)
                    .bind(ip.map(|i| i.to_string()))
                    .execute(&mut *c)
                    .await?;
                    if let KeyOwner::ServiceAccount(account) = found.owner {
                        sql::query(
                            "UPDATE service_accounts SET last_used_at = now() WHERE id = $1 \
                             AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
                        )
                        .bind(account)
                        .execute(&mut *c)
                        .await?;
                    }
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

/// The access columns of a row, a key's or a service account's.
fn access_of(row: &sql::PgRow) -> sql::Result<Access> {
    let levels: String = row.try_get("access")?;
    Ok(Access {
        levels: crate::hub_connections::levels_from(
            &serde_json::from_str(&levels).unwrap_or_default(),
        ),
        all_projects: row.try_get("all_projects")?,
        agents: row.try_get("manage_agents")?,
    })
}

/// The service account a token was made for, as it is now. `None` when it or the trust it signed in through is gone.
async fn signed_in(state: &AppState, claims: &ServiceClaims) -> Result<Option<Found>, ApiError> {
    let (account, trust) = (claims.sub, claims.trust);
    let found = state
        .db()
        .with_org(claims.org, move |c| {
            Box::pin(async move {
                let row = sql::query(
                    "SELECT a.access::text AS access, a.all_projects, a.production, a.manage_agents, \
                       a.paused_at IS NULL AS works, t.spec::text AS spec \
                     FROM service_account_trusts t JOIN service_accounts a ON a.id = t.service_account_id \
                     WHERE t.id = $1 AND a.id = $2",
                )
                .bind(trust)
                .bind(account)
                .fetch_optional(c)
                .await?;
                let Some(row) = row else { return Ok(None) };
                let trusted: Trusted = serde_json::from_str(row.try_get("spec")?)
                    .map_err(|e| sql::Error::Decode(e.into()))?;
                Ok::<_, ApiError>(Some(Found {
                    through: Through::Trust(trust),
                    owner: KeyOwner::ServiceAccount(account),
                    access: access_of(&row)?,
                    // As for reading: a branch alone is no guard for production.
                    production: row.try_get("production")? && trusted.for_production(),
                    on: row.try_get("works")?,
                    address_ok: true,
                }))
            })
        })
        .await;
    match found {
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
    pub owner: KeyOwner,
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
                     AND revoked_at IS NULL AND expires_at > now() RETURNING id, user_id, service_account_id, name, last4",
                )
                .bind(key.org_id)
                .bind(key.hash.as_slice())
                .fetch_optional(&mut *c)
                .await?;
                let Some(row) = row else { return Ok(None) };
                let ended = Ended {
                    id: row.try_get("id")?,
                    owner: KeyOwner::of(&row)?,
                    name: row.try_get("name")?,
                    last4: row.try_get("last4")?,
                };
                let event = audit::api_key_reported(key.org_id, ended.owner, ended.id);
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

/// What a user is emailed about a key: their own, or a service account's.
#[derive(Clone, Copy)]
pub(crate) enum News {
    Made,
    Found,
    ServiceMade,
    ServiceFound,
}

const MAIL_TIMEOUT: Duration = Duration::from_secs(5);
const FOOTER: &str =
    "Locksmith sends this for every API key that is made or reported, and it cannot be turned off.";

/// Email whoever has to know that `ended` was found: its user, or for a service account every owner and admin.
pub(crate) async fn tell_found(state: &AppState, org_id: Uuid, ended: &Ended, from: &Caller) {
    let (users, news) = match ended.owner {
        KeyOwner::User(id) => (vec![id], News::Found),
        KeyOwner::ServiceAccount(_) => {
            let managers: Result<Vec<Uuid>, sql::Error> = state
                .db()
                .with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query_scalar(
                            "SELECT user_id FROM memberships WHERE org_id = $1 AND role IN ('owner', 'admin')",
                        )
                        .bind(org_id)
                        .fetch_all(c)
                        .await
                    })
                })
                .await;
            if managers.is_err() {
                tracing::warn!(org_id = %org_id, api_key_id = %ended.id, "nobody told of a found API key");
            }
            (managers.unwrap_or_default(), News::ServiceFound)
        }
    };
    for user in users {
        tell(state, user, news, &ended.name, &ended.last4, from).await;
    }
}

/// Email the user about a key. A mail that cannot be sent never undoes what was done.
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
    let page = match news {
        News::Made | News::Found => "account",
        News::ServiceMade | News::ServiceFound => "api-keys",
    };
    let href = email::console_link(state.emailed_console_url(), page);
    let mail = key_mail(news, (name, last4), &when, from, href)
        .to(&to, format!("api-key-{}", Uuid::now_v7()));
    if !matches!(
        tokio::time::timeout(MAIL_TIMEOUT, mailer.send(&mail)).await,
        Ok(Ok(()))
    ) {
        tracing::warn!(user_id = %user_id, "API key email not sent");
    }
}

pub(crate) fn key_mail(
    news: News,
    (name, last4): (&str, &str),
    when: &str,
    from: &Caller,
    href: Option<String>,
) -> Message {
    let mut rows = vec![
        ("API key".to_owned(), name.to_owned()),
        ("Ends in".to_owned(), last4.to_owned()),
        ("When".to_owned(), when.to_owned()),
    ];
    // For a found key it would be the address of whoever reported it.
    if let (News::Made | News::ServiceMade, Some(ip)) = (news, &from.ip) {
        rows.push(("IP address".to_owned(), ip.clone()));
    }
    let (title, body, tone) = match news {
        News::Made => (
            "New API key on your Locksmith account",
            "An API key was made that acts as you. If it was you, there is nothing to do. If it was not, revoke it in \
             your user settings, then change the password of your sign-in service.",
            Tone::Brand,
        ),
        News::ServiceMade => (
            "You made an API key for a service account",
            "The key works until it expires or is revoked, also after you leave the workspace. If you did not make it, \
             revoke it, then change the password of your sign-in service.",
            Tone::Brand,
        ),
        News::ServiceFound => (
            "A service account's API key was found and revoked",
            "Somebody found this API key outside your control and reported it, so it no longer works. Whatever used it \
             has stopped: make a new key for it, and check the activity of your workspace for what was done with this one.",
            Tone::Warning,
        ),
        News::Found => (
            "Your API key was found and revoked",
            "Somebody found this API key outside your control and reported it, so it no longer works. Check the activity \
             of your workspace for what was done with it, and make a new key for whatever used it.",
            Tone::Warning,
        ),
    };
    let mut mail = Message::account("API keys", title, body, FOOTER)
        .with_rows(rows)
        .with_button("Review your API keys", href);
    mail.content.tone = tone;
    mail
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
/// A service account's key acts as the account, which is no user and has no role: the request holds what the account's
/// access gives, and the workspace's network rule, which is about users, does not ask. The key has addresses of its own.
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
    admit(state, parts, key.org_id, ip, found).await
}

/// Binds a request that carries a service account token, with what the account's own keys would get: its access as it is
/// now, not as it was when the token was made. `401` once the account or the trust is gone.
///
/// A token from a repeated identity token is taken too, because Terraform starts more than once with the same one. It
/// never manages agents: whoever makes an agent gets its sign-in and can give it secrets to use, and a repeat may be
/// somebody who found the identity token in a log.
pub(crate) async fn bind_service(
    state: &AppState,
    parts: &Parts,
    claims: &ServiceClaims,
) -> Result<OrgBinding, ApiError> {
    let ip = crate::caller::address(state, &parts.extensions, &parts.headers);
    let mut found = signed_in(state, claims)
        .await?
        .ok_or_else(ApiError::unauthenticated)?;
    if !claims.first && std::mem::take(&mut found.access.agents) {
        let rule = parts.extensions.get::<Asked>().and_then(|a| a.0);
        if found.on && matches!(rule, Some(Rule::Agents)) {
            return Err(ApiError::new(
                Kind::Forbidden,
                "This identity token was used before, so it cannot manage agents. Get a new one from the platform and \
                 sign in again.",
            ));
        }
    }
    admit(state, parts, claims.org, ip, found).await
}

async fn admit(
    state: &AppState,
    parts: &Parts,
    org_id: Uuid,
    ip: Option<IpAddr>,
    found: Found,
) -> Result<OrgBinding, ApiError> {
    let user = match found.owner {
        KeyOwner::User(id) => {
            let user = crate::users::access_in(state, id, org_id).await?;
            let Some(role) = user.role else {
                state
                    .db()
                    .with_account(id, move |c| {
                        Box::pin(async move { crate::account_suspension::refuse(c, id).await })
                    })
                    .await?;
                return Err(ApiError::unauthenticated());
            };
            Some((id, role, user.held))
        }
        KeyOwner::ServiceAccount(_) => None,
    };
    if !found.on {
        return Err(ApiError::new(
            Kind::Forbidden,
            match found.owner {
                KeyOwner::User(_) => "API keys of users are turned off in this workspace.",
                KeyOwner::ServiceAccount(_) => "This service account is paused.",
            },
        ));
    }
    if !found.address_ok {
        return Err(ApiError::new(
            Kind::Forbidden,
            "This API key may not be used from your network address.",
        ));
    }
    if let Some((user, ..)) = user {
        crate::auth::network_gate(state, org_id, user, ip).await?;
    }
    let rule = parts.extensions.get::<Asked>().and_then(|a| a.0);
    let Some(rule) = rule else {
        return Err(match found.through {
            Through::Key(_) => ApiError::not_with_api_key(),
            Through::Trust(_) => ApiError::new(
                Kind::Forbidden,
                "A service account cannot do this. Use the console.",
            ),
        });
    };
    if !found.access.allows(rule) {
        return Err(refused(rule, found.owner));
    }
    // A self-hosted install serves its one workspace only.
    if state.single_workspace().is_some()
        && crate::install::workspace(state.db()).await? != Some(org_id)
    {
        return Err(ApiError::unauthenticated());
    }
    let span = tracing::Span::current();
    span.record("org_id", tracing::field::display(org_id));
    if let Some((user, ..)) = user {
        span.record("user_id", tracing::field::display(user));
    }
    let in_use = KeyInUse {
        id: found.through.id(),
        all_projects: found.access.all_projects,
        service_account: found.owner.columns().1,
    };
    let (held, limit) = match user {
        Some((.., held)) => (held, found.access.permissions()),
        None => (
            Held::NONE,
            found.access.service_permissions(found.production),
        ),
    };
    let _ = IN_USE.try_with(|k| k.set(Some(found.through)));
    let id = user.map(|(id, ..)| id);
    Ok(OrgBinding {
        org_id,
        role: user.map(|(_, role, _)| role),
        member: id,
        user: id,
        dev: false,
        held: held.limited_to(limit).through(in_use),
    })
}

fn refused(rule: Rule, owner: KeyOwner) -> ApiError {
    let who = match owner {
        KeyOwner::User(_) => "API key",
        KeyOwner::ServiceAccount(_) => "service account",
    };
    match rule {
        Rule::Agents if matches!(owner, KeyOwner::ServiceAccount(_)) => ApiError::new(
            Kind::Forbidden,
            "This service account may not do this: it needs `manage_agents`.",
        ),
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
                    "This {who} may not do this: it needs `{}: {what}`{all}.",
                    area.as_str()
                ),
            )
        }
    }
}

/// `account` as a caller, with what its access gives it now. `None` when it is paused or gone, or may no longer change
/// secrets.
pub(crate) async fn account_changing_secrets(
    c: &mut PgConnection,
    org_id: Uuid,
    account: Uuid,
) -> Result<Option<crate::project_access::Caller>, ApiError> {
    let caller = account_caller(c, org_id, account).await?;
    Ok(caller
        .filter(|(access, _)| {
            access.allows(crate::authz::key_access::Rule::Area(
                ls_mcp_server::access::Area::Secrets,
                ls_mcp_server::access::Need::Change,
            ))
        })
        .map(|(_, caller)| caller))
}

/// `account` as a caller, with what its access gives it now, and that access. `None` when it is paused or gone.
pub(crate) async fn account_caller(
    c: &mut PgConnection,
    org_id: Uuid,
    account: Uuid,
) -> Result<Option<(Access, crate::project_access::Caller)>, ApiError> {
    let row = sql::query(
        "SELECT access::text AS access, all_projects, production, manage_agents FROM service_accounts \
         WHERE id = $1 AND paused_at IS NULL",
    )
    .bind(account)
    .fetch_optional(c)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let access = access_of(&row)?;
    let caller = crate::project_access::Caller {
        org_id,
        user: None,
        org_role: None,
        dev: false,
        held: Held::NONE
            .limited_to(access.service_permissions(row.try_get("production")?))
            .through(KeyInUse {
                // No key: only the account decides here.
                id: account,
                all_projects: access.all_projects,
                service_account: Some(account),
            }),
    };
    Ok(Some((access, caller)))
}

/// The projects a key for chosen projects works in.
pub(crate) async fn projects_of(c: &mut PgConnection, key: KeyInUse) -> sql::Result<Vec<Uuid>> {
    match key.service_account {
        Some(account) => sql::query_scalar(
            "SELECT project_id FROM service_account_projects WHERE service_account_id = $1",
        )
        .bind(account),
        None => sql::query_scalar("SELECT project_id FROM api_key_projects WHERE api_key_id = $1")
            .bind(key.id),
    }
    .fetch_all(c)
    .await
}

tokio::task_local! {
    /// What the request running in this task came with, once it is known.
    static IN_USE: Cell<Option<Through>>;
}

/// The middleware that lets [`in_use`] answer for the request it wraps.
pub async fn remember(request: Request, next: Next) -> Response {
    IN_USE.scope(Cell::new(None), next.run(request)).await
}

/// The key the running request came with, or the trust its account signed in through, for the audit log to name.
pub(crate) fn in_use() -> Option<Through> {
    IN_USE.try_with(Cell::get).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_reads_back_to_its_workspace_and_its_hash() {
        for (org, prefix) in [
            (Uuid::now_v7(), USER_PREFIX),
            (Uuid::nil(), USER_PREFIX),
            (Uuid::max(), SERVICE_PREFIX),
        ] {
            let (key, stored) = NewKey::generate(org, prefix).unwrap();
            let text = key.expose();
            assert_eq!(text.len(), 5 + 65 + 6);
            assert!(text.starts_with(prefix));
            assert!(text[5..].bytes().all(|b| b.is_ascii_alphanumeric()));
            assert!(text.ends_with(&stored.last4));
            let read = Presented::parse(text).unwrap();
            assert_eq!((read.org_id, read.hash), (org, stored.hash));
        }
    }

    #[test]
    fn a_changed_cut_or_foreign_text_is_no_key() {
        let (key, _) = NewKey::generate(Uuid::now_v7(), USER_PREFIX).unwrap();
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
        assert_eq!(sent(b"Bearer lssk_abc"), Some("lssk_abc"));
        assert_eq!(sent(b"Basic lsuk_abc"), None);
        assert_eq!(sent(b"Bearer eyJhbGciOiJFUzI1NiJ9"), None);
    }
}
