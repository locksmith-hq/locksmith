//! Console sessions in a store every API instance shares (Redis, Valkey, Upstash).
//!
//! - Keys are `ls:v1:<kind>:...` with HMACs of the real identifiers under the store's key, so the
//!   store's keys name no cookie, OAuth state or user. Each environment has a store of its own;
//!   two deployments that share one anyway, each with its own key, name different entries.
//! - Each key's hash tag (`{...}`) is the thing it belongs to: a session (with its revocation
//!   mark) or a user (their session set and 2FA keys). A cluster spreads them over its slots, and
//!   every script touches one tag only. Steps that span tags (a new session, a rotation, signing
//!   out everywhere) run in an order that fails closed: a session is in its user's set before it
//!   exists (a rotation's new id too, before the old one ends), the old session is ended before
//!   its replacement is made, and signing out everywhere marks every member it ends, stored yet
//!   or not.
//! - Values are sealed (AES-256-GCM) with the key name as associated data: the store's operator,
//!   a leaked password or another deployment sees only ciphertext, and an entry copied under
//!   another key fails to open and reads as absent.
//! - A key is created only with `SET NX` and never changes owner. Changing a live session runs
//!   one script that first compares the stored value with the one read, so two instances cannot
//!   clobber each other.
//! - A session ended early (sign out, rotation) leaves a revocation mark until the longest session
//!   could have ended, so a value written back under its key by something that cannot delete keys
//!   (a replayed command log, a partial restore) stays dead. It does not stop someone holding the
//!   store's password: they can delete the mark as easily as write the value. Only state the store
//!   cannot rewrite (in Postgres) would.

use hmac::{Hmac, KeyInit, Mac};
use ls_crypto::SecretKey32;
use ls_crypto::aead::{Aad, Sealed};
use ls_redis::redis::{self, Script};
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    ABSOLUTE, Live, OAUTH_TTL, Session, SessionId, SessionStore, Unavailable, last_used, ttl,
};

/// Shortest key accepted for the store's key.
const MIN_KEY_BYTES: usize = 32;
const NONCE_LEN: usize = 12;

/// A setting [`RedisSessions::new`] refused. Names the setting, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadSetting {
    Url,
    Ca,
    /// Not standard base64 of at least 32 bytes.
    Key,
}

/// Every key starts with this (`v1`: the key layout). No hash tag here: each key carries its own.
const PREFIX: &str = "ls:v1:";

/// The shared session store.
pub struct RedisSessions {
    store: ls_redis::Store,
    /// [`PREFIX`].
    prefix: String,
    hmac_key: SecretKey32,
    seal_key: SecretKey32,
    user_add: Script,
    touch: Script,
    peek: Script,
    update: Script,
    retire: Script,
    end: Script,
    end_marked: Script,
    code_state: Script,
    code_issue: Script,
    code_try: Script,
    code_spend: Script,
}

impl RedisSessions {
    /// Ready to connect; the first call opens the connection. `key` (standard base64 of at least
    /// 32 random bytes) names and seals every entry (one per environment, held only by the API).
    pub fn new(
        url: &str,
        ca_pem: Option<&str>,
        mode: ls_redis::Mode,
        iam: Option<ls_redis::Iam>,
        key: &SecretString,
    ) -> Result<Self, BadSetting> {
        use base64::Engine as _;
        // Decoded, so the length counts key bytes, not characters (32 hex characters are 16 bytes).
        let key = zeroize::Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(key.expose_secret().trim())
                .map_err(|_| BadSetting::Key)?,
        );
        if key.len() < MIN_KEY_BYTES {
            return Err(BadSetting::Key);
        }
        let store = ls_redis::Store::new("redis", url, ca_pem, mode, iam).map_err(|e| match e {
            ls_redis::Invalid::Url => BadSetting::Url,
            ls_redis::Invalid::Ca => BadSetting::Ca,
        })?;
        Ok(Self {
            store,
            prefix: PREFIX.to_owned(),
            hmac_key: ls_crypto::kdf::hkdf(&key, "locksmith.console-sessions.hmac.v1"),
            seal_key: ls_crypto::kdf::hkdf(&key, "locksmith.console-sessions.seal.v1"),
            user_add: Script::new(USER_ADD_LUA),
            touch: Script::new(TOUCH_LUA),
            peek: Script::new(PEEK_LUA),
            update: Script::new(UPDATE_LUA),
            retire: Script::new(RETIRE_LUA),
            end: Script::new(END_LUA),
            end_marked: Script::new(END_MARKED_LUA),
            code_state: Script::new(&format!("{CODE_WAIT_LUA}{CODE_STATE_LUA}")),
            code_issue: Script::new(&format!("{CODE_WAIT_LUA}{CODE_ISSUE_LUA}")),
            code_try: Script::new(CODE_TRY_LUA),
            code_spend: Script::new(CODE_SPEND_LUA),
        })
    }

    /// HMAC of `id` under the store's key, hex: what the store sees instead of `id`.
    fn hide(&self, kind: &str, id: &[u8]) -> String {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(self.hmac_key.expose())
            .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
        m.update(kind.as_bytes());
        m.update(&[0]);
        m.update(id);
        hex(&m.finalize().into_bytes())
    }

    pub(super) fn session_member(&self, id: &SessionId) -> String {
        self.hide("sess", id.cookie_value().as_bytes())
    }

    /// Tagged by the session: its revocation mark shares the slot.
    pub(super) fn session_key(&self, member: &str) -> String {
        format!("{}sess:{{{member}}}", self.prefix)
    }

    /// The mark left by a session ended early: a value written back under its key stays dead.
    pub(super) fn revoked_key(&self, member: &str) -> String {
        format!("{}revoked:{{{member}}}", self.prefix)
    }

    /// The hash tag of a user's keys: their session set and their 2FA keys.
    fn user_tag(&self, user_id: Uuid) -> String {
        self.hide("user", user_id.as_bytes())
    }

    fn user_key(&self, user_id: Uuid) -> String {
        format!("{}user-sess:{{{}}}", self.prefix, self.user_tag(user_id))
    }

    fn sign_in_key(&self, state: &str) -> String {
        format!(
            "{}oauth:{}",
            self.prefix,
            self.hide("oauth", state.as_bytes())
        )
    }

    /// `<ends_at ms>:<nonce><ciphertext>`: the end stays readable to the scripts (it caps the
    /// TTL) and is bound into the seal, so it cannot be moved.
    fn seal_session(
        &self,
        key: &str,
        user_id: Uuid,
        payload: &[u8],
        ends_ms: i64,
    ) -> Result<Vec<u8>, Unavailable> {
        let head = format!("{ends_ms}:");
        let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(16 + payload.len()));
        plain.extend_from_slice(user_id.as_bytes());
        plain.extend_from_slice(payload);
        let sealed = ls_crypto::aead::seal(&self.seal_key, &plain, &session_aad(key, &head))
            .map_err(|_| Unavailable)?;
        let mut out = head.into_bytes();
        out.extend_from_slice(&sealed.nonce);
        out.extend_from_slice(&sealed.ct);
        Ok(out)
    }

    fn open_session(&self, key: &str, value: Vec<u8>) -> Option<Session> {
        let colon = value.iter().position(|b| *b == b':')?;
        let head = std::str::from_utf8(&value[..=colon]).ok()?;
        let ends_ms: i64 = head[..colon].parse().ok()?;
        let body = &value[colon + 1..];
        let (nonce, ct) = body.split_at_checked(NONCE_LEN)?;
        let sealed = Sealed {
            nonce: nonce.try_into().ok()?,
            ct: ct.to_vec(),
        };
        let plain = ls_crypto::aead::open(&self.seal_key, &sealed, &session_aad(key, head)).ok()?;
        let (user, payload) = plain.expose().split_at_checked(16)?;
        Some(Session {
            user_id: Uuid::from_slice(user).ok()?,
            payload: ls_crypto::SecretBytes::new(payload.to_vec()),
            ends_at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(ends_ms) * 1_000_000)
                .ok()?,
            stamp: value,
        })
    }

    /// Writes the session under a new or the same id, if `old` is still what is stored.
    async fn swap(
        &self,
        id: &SessionId,
        old: &Session,
        new_id: Option<&SessionId>,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        let ttl_ms = millis_of(ttl(now, old.ends_at));
        if ttl_ms == 0 {
            return Ok(false);
        }
        let old_member = self.session_member(id);
        let (old_key, revoked) = (self.session_key(&old_member), self.revoked_key(&old_member));
        let Some(new_id) = new_id else {
            let value = self.seal_session(&old_key, old.user_id, payload, millis(old.ends_at))?;
            let done: i64 = self
                .store
                .run(|mut c| {
                    let mut inv = self.update.prepare_invoke();
                    inv.key(&old_key)
                        .key(&revoked)
                        .arg(old.stamp.as_slice())
                        .arg(value.as_slice())
                        .arg(ttl_ms);
                    async move { inv.invoke_async(&mut c).await }
                })
                .await?;
            return Ok(done == 1);
        };
        let new_member = self.session_member(new_id);
        let new_key = self.session_key(&new_member);
        let value = self.seal_session(&new_key, old.user_id, payload, millis(old.ends_at))?;
        let user_key = self.user_key(old.user_id);
        self.store
            .run(|mut c| {
                let mut retire = self.retire.prepare_invoke();
                retire
                    .key(&old_key)
                    .key(&revoked)
                    .arg(old.stamp.as_slice())
                    .arg(millis_of(ABSOLUTE));
                let mut add = self.user_add.prepare_invoke();
                add.key(&user_key).arg(&new_member).arg(millis_of(ABSOLUTE));
                let (new_key, value, user_key) = (new_key.clone(), value.clone(), user_key.clone());
                let (old_member, new_member) = (old_member.clone(), new_member.clone());
                async move {
                    // The new member joins the set before the old id ends, so signing out
                    // everywhere at the same time finds one of them and marks it. The old id
                    // ends before the new one exists: a failure in between means signing in
                    // again, never two live sessions.
                    add.invoke_async::<()>(&mut c).await?;
                    if retire.invoke_async::<i64>(&mut c).await? != 1 {
                        let _ = redis::cmd("SREM")
                            .arg(&user_key)
                            .arg(&new_member)
                            .query_async::<i64>(&mut c)
                            .await;
                        return Ok(false);
                    }
                    let made: Option<String> = redis::cmd("SET")
                        .arg(&new_key)
                        .arg(value.as_slice())
                        .arg("NX")
                        .arg("PX")
                        .arg(ttl_ms)
                        .query_async(&mut c)
                        .await?;
                    // Tidying the set: a member left behind ends nothing.
                    let _ = redis::cmd("SREM")
                        .arg(&user_key)
                        .arg(&old_member)
                        .query_async::<i64>(&mut c)
                        .await;
                    Ok(made.is_some())
                }
            })
            .await
    }
}

/// When a sign-in's next code may be sent and until when its live code can be entered (2FA codes,
/// [`crate::second_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeWait {
    pub send_after: Option<OffsetDateTime>,
    pub code_expires_at: Option<OffsetDateTime>,
}

/// A try taken on a live code: its id and Argon2id hash, the tries used with this one, and the
/// stored value (to spend exactly this code).
pub struct CodeTry {
    pub id: Uuid,
    pub phc: zeroize::Zeroizing<String>,
    pub used: i64,
    stamp: Vec<u8>,
}

/// The limits a code is sent and entered under (the second step's constants).
#[derive(Debug, Clone, Copy)]
pub struct CodeRules {
    pub life: std::time::Duration,
    pub resend_after: std::time::Duration,
    pub max_per_hour: i64,
    pub max_tries: i64,
}

/// 2FA codes: the code of a sign-in (sealed: its id and Argon2id hash), the tries used on it, and
/// the user's sends in the last hour (a sorted set scored by send time, for the resend wait and
/// the hourly cap, as a sliding window).
impl RedisSessions {
    fn code_keys(&self, user_id: Uuid, sign_in: &[u8]) -> [String; 4] {
        let mut who = user_id.as_bytes().to_vec();
        who.extend_from_slice(sign_in);
        let code = self.hide("code", &who);
        let user = self.user_tag(user_id);
        [
            format!("{}code:{{{user}}}:{code}", self.prefix),
            format!("{}code-tries:{{{user}}}:{code}", self.prefix),
            format!("{}code-sent:{{{user}}}", self.prefix),
            // A send's member starts with its sign-in, so the resend wait is per sign-in.
            format!("{}:", self.hide("code-sign-in", sign_in)),
        ]
    }

    async fn code_wait(
        &self,
        script: &Script,
        user_id: Uuid,
        sign_in: &[u8],
        rules: CodeRules,
        extra: &[Vec<u8>],
    ) -> Result<(i64, i64), Unavailable> {
        let [code, tries, sent, prefix] = self.code_keys(user_id, sign_in);
        self.store
            .run(|mut c| {
                let mut inv = script.prepare_invoke();
                inv.key(&code)
                    .key(&tries)
                    .key(&sent)
                    .arg(&prefix)
                    .arg(millis_of(rules.resend_after))
                    .arg(rules.max_per_hour)
                    .arg(millis_of(HOUR))
                    .arg(rules.max_tries);
                for a in extra {
                    inv.arg(a.as_slice());
                }
                async move { inv.invoke_async(&mut c).await }
            })
            .await
    }

    /// Where a sign-in's code stands.
    pub async fn code_state(
        &self,
        user_id: Uuid,
        sign_in: &[u8],
        rules: CodeRules,
        now: OffsetDateTime,
    ) -> Result<CodeWait, Unavailable> {
        let (wait, ttl) = self
            .code_wait(&self.code_state, user_id, sign_in, rules, &[])
            .await?;
        Ok(CodeWait {
            send_after: at(wait),
            code_expires_at: (ttl > 0).then(|| now + time::Duration::milliseconds(ttl)),
        })
    }

    /// Stores a new code for the sign-in (only the newest works) and records the send, unless the
    /// resend wait or the hourly cap says not yet. `false`: nothing was stored.
    pub async fn issue_code(
        &self,
        user_id: Uuid,
        sign_in: &[u8],
        id: Uuid,
        phc: &str,
        rules: CodeRules,
    ) -> Result<bool, Unavailable> {
        let [code, ..] = self.code_keys(user_id, sign_in);
        let mut plain = zeroize::Zeroizing::new(id.as_bytes().to_vec());
        plain.extend_from_slice(phc.as_bytes());
        let sealed = ls_crypto::aead::seal(&self.seal_key, &plain, &code_aad(&code))
            .map_err(|_| Unavailable)?;
        let mut value = sealed.nonce.to_vec();
        value.extend_from_slice(&sealed.ct);
        let member = format!(
            "{}{}",
            self.code_keys(user_id, sign_in)[3],
            hex(id.as_bytes())
        );
        let extra = [
            value,
            millis_of(rules.life).to_string().into_bytes(),
            member.into_bytes(),
        ];
        let (stored, _) = self
            .code_wait(&self.code_issue, user_id, sign_in, rules, &extra)
            .await?;
        Ok(stored == 1)
    }

    /// Takes one try on the sign-in's live code, before it is checked, so parallel guesses share
    /// the limit. `None`: no code can be entered (none, expired, or its tries used up).
    pub async fn take_code_try(
        &self,
        user_id: Uuid,
        sign_in: &[u8],
        rules: CodeRules,
    ) -> Result<Option<CodeTry>, Unavailable> {
        let [code, tries, ..] = self.code_keys(user_id, sign_in);
        let got: Option<(Vec<u8>, i64)> = self
            .store
            .run(|mut c| {
                let mut inv = self.code_try.prepare_invoke();
                inv.key(&code).key(&tries).arg(rules.max_tries);
                async move { inv.invoke_async(&mut c).await }
            })
            .await?;
        let Some((stamp, used)) = got else {
            return Ok(None);
        };
        // A value that does not open (altered, or moved from another key) is no code.
        let Some((nonce, ct)) = stamp.split_at_checked(NONCE_LEN) else {
            return Ok(None);
        };
        let Ok(nonce) = nonce.try_into() else {
            return Ok(None);
        };
        let sealed = Sealed {
            nonce,
            ct: ct.to_vec(),
        };
        let Ok(plain) = ls_crypto::aead::open(&self.seal_key, &sealed, &code_aad(&code)) else {
            return Ok(None);
        };
        let Some((id, phc)) = plain.expose().split_at_checked(16) else {
            return Ok(None);
        };
        let (Ok(id), Ok(phc)) = (Uuid::from_slice(id), std::str::from_utf8(phc)) else {
            return Ok(None);
        };
        Ok(Some(CodeTry {
            id,
            phc: zeroize::Zeroizing::new(phc.to_owned()),
            used,
            stamp,
        }))
    }

    /// Spends the code `t` was taken on, if it is still the sign-in's code: one code proves once.
    pub async fn spend_code(
        &self,
        user_id: Uuid,
        sign_in: &[u8],
        t: &CodeTry,
    ) -> Result<bool, Unavailable> {
        let [code, tries, ..] = self.code_keys(user_id, sign_in);
        let spent: i64 = self
            .store
            .run(|mut c| {
                let mut inv = self.code_spend.prepare_invoke();
                inv.key(&code).key(&tries).arg(t.stamp.as_slice());
                async move { inv.invoke_async(&mut c).await }
            })
            .await?;
        Ok(spent == 1)
    }
}

const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

/// A time in ms since the epoch, or none for 0.
fn at(ms: i64) -> Option<OffsetDateTime> {
    (ms > 0)
        .then(|| OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000).ok())
        .flatten()
}

fn code_aad(key: &str) -> Aad {
    Aad::new()
        .field(b"locksmith.sign-in-code.v1")
        .field(key.as_bytes())
}

fn session_aad(key: &str, head: &str) -> Aad {
    Aad::new()
        .field(b"locksmith.console-session.v1")
        .field(key.as_bytes())
        .field(head.as_bytes())
}

fn sign_in_aad(key: &str) -> Aad {
    Aad::new()
        .field(b"locksmith.console-sign-in.v1")
        .field(key.as_bytes())
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn millis(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

fn millis_of(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// The start of the code scripts: forgets sends older than an hour and sets `wait`, the time (ms)
/// a new code may be sent, or 0: the newest send of this sign-in plus the resend wait, and with
/// the hourly cap reached, the cap-th newest send plus an hour (as Postgres counts it).
/// Times come from the store's own clock (`TIME`): one clock for every API instance, as the
/// database's `now()` is for `email_codes`.
/// KEYS: the code, its tries, the user's sends. ARGV: the sign-in's member prefix, the resend wait
/// (ms), the hourly cap, an hour (ms), the most tries.
const CODE_WAIT_LUA: &str = r"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now - tonumber(ARGV[4]))
local sent = redis.call('ZRANGE', KEYS[3], 0, -1, 'WITHSCORES')
local wait = 0
for i = 1, #sent, 2 do
  if string.sub(sent[i], 1, #ARGV[1]) == ARGV[1] then
    wait = math.max(wait, tonumber(sent[i + 1]) + tonumber(ARGV[2]))
  end
end
local n = #sent / 2
local cap = tonumber(ARGV[3])
if n >= cap then wait = math.max(wait, tonumber(sent[2 * (n - cap + 1)]) + tonumber(ARGV[4])) end
if wait <= now then wait = 0 end
";

/// Returns the wait and the live code's TTL (ms; negative: none, or its tries are used up).
const CODE_STATE_LUA: &str = r"
local ttl = redis.call('PTTL', KEYS[1])
if tonumber(redis.call('GET', KEYS[2]) or '0') >= tonumber(ARGV[5]) then ttl = -2 end
return {wait, ttl}
";

/// ARGV[6..]: the sealed code, its TTL (ms), the send's member. Returns {1, 0} stored, {0, wait}
/// not yet. A new code replaces the last one: only the newest works.
const CODE_ISSUE_LUA: &str = r"
if wait > 0 then return {0, wait} end
redis.call('SET', KEYS[1], ARGV[6], 'PX', ARGV[7])
redis.call('DEL', KEYS[2])
redis.call('ZADD', KEYS[3], now, ARGV[8])
redis.call('PEXPIRE', KEYS[3], ARGV[4])
return {1, 0}
";

/// KEYS: the code, its tries. ARGV: the most tries. Returns {code, tries used with this one}, or
/// nothing when no try is left.
const CODE_TRY_LUA: &str = r"
local v = redis.call('GET', KEYS[1])
if not v then return false end
if tonumber(redis.call('GET', KEYS[2]) or '0') >= tonumber(ARGV[1]) then return false end
local used = redis.call('INCR', KEYS[2])
if used == 1 then redis.call('PEXPIRE', KEYS[2], math.max(redis.call('PTTL', KEYS[1]), 1)) end
return {v, used}
";

/// KEYS: the code, its tries. ARGV: the code as read. Returns 1 spent, 0 it changed.
const CODE_SPEND_LUA: &str = r"
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('DEL', KEYS[1], KEYS[2])
  return 1
end
return 0
";

/// KEYS: the user's set. ARGV: a session's member, the set's TTL (ms). Adds the member before
/// the session is stored, so no session exists outside its user's set.
const USER_ADD_LUA: &str = r"
redis.call('SADD', KEYS[1], ARGV[1])
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[2]) then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return 1
";

/// KEYS: the session, its revocation mark. ARGV: now (ms), idle (ms). Returns the value with its
/// idle time started again (never past its end), or false.
const TOUCH_LUA: &str = r"
if redis.call('EXISTS', KEYS[2]) == 1 then redis.call('DEL', KEYS[1]) return false end
local v = redis.call('GET', KEYS[1])
if not v then return false end
local stop = tonumber(string.match(v, '^(%d+):'))
if not stop then return false end
local ttl = math.min(tonumber(ARGV[2]), stop - tonumber(ARGV[1]))
if ttl <= 0 then redis.call('DEL', KEYS[1]) return false end
redis.call('PEXPIRE', KEYS[1], ttl)
return v
";

/// KEYS: the session, its revocation mark. Returns {value, TTL (ms)} without starting the idle time again, or false.
const PEEK_LUA: &str = r"
if redis.call('EXISTS', KEYS[2]) == 1 then return false end
local v = redis.call('GET', KEYS[1])
if not v then return false end
return {v, redis.call('PTTL', KEYS[1])}
";

/// KEYS: the session, its revocation mark. ARGV: the value read, the new value, TTL (ms).
/// Returns 1 replaced, 0 the session changed or ended.
const UPDATE_LUA: &str = r"
if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], ARGV[2], 'XX', 'PX', ARGV[3])
return 1
";

/// KEYS: the session, its revocation mark. ARGV: the value read, the mark's TTL (ms). Ends the
/// session for a rotation if it is still the one read: returns 1 ended, 0 it changed or ended.
const RETIRE_LUA: &str = r"
if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], '1', 'NX', 'PX', ARGV[2])
return 1
";

/// KEYS: the session, its revocation mark. ARGV: the mark's TTL (ms). Ends the session; marks it
/// only if there was one, so made-up ids leave nothing behind. Returns 1 ended, 0 none.
const END_LUA: &str = r"
local n = redis.call('DEL', KEYS[1])
if n == 1 then redis.call('SET', KEYS[2], '1', 'NX', 'PX', ARGV[1]) end
return n
";

/// As [`END_LUA`], but always marks: for a member of a user's set (never a made-up id), whose
/// session may be stored just after, by a sign-in that added it to the set first.
const END_MARKED_LUA: &str = r"
local n = redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], '1', 'NX', 'PX', ARGV[1])
return n
";

/// Times `end_all` reads the user's set again when sign-ins keep adding to it.
const END_ALL_TRIES: usize = 3;

#[async_trait::async_trait]
impl SessionStore for RedisSessions {
    async fn create(
        &self,
        user_id: Uuid,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<SessionId, Unavailable> {
        let ends_at = now + ABSOLUTE;
        let id = SessionId::new().ok_or(Unavailable)?;
        let member = self.session_member(&id);
        let key = self.session_key(&member);
        let value = self.seal_session(&key, user_id, payload, millis(ends_at))?;
        let user_key = self.user_key(user_id);
        let ttl_ms = millis_of(ttl(now, ends_at));
        let stored: bool = self
            .store
            .run(|mut c| {
                let mut add = self.user_add.prepare_invoke();
                add.key(&user_key).arg(&member).arg(millis_of(ABSOLUTE));
                let (key, value) = (key.clone(), value.clone());
                async move {
                    // Into the user's set first: a session never exists outside it, or signing
                    // out everywhere would miss it. A member left by a failed store ends nothing.
                    add.invoke_async::<()>(&mut c).await?;
                    let made: Option<String> = redis::cmd("SET")
                        .arg(&key)
                        .arg(value.as_slice())
                        .arg("NX")
                        .arg("PX")
                        .arg(ttl_ms)
                        .query_async(&mut c)
                        .await?;
                    Ok(made.is_some())
                }
            })
            .await?;
        // 256 random bits never collide; a taken key means something is wrong: refuse.
        if stored { Ok(id) } else { Err(Unavailable) }
    }

    async fn touch(
        &self,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, Unavailable> {
        let member = self.session_member(id);
        let (key, revoked) = (self.session_key(&member), self.revoked_key(&member));
        let value: Option<Vec<u8>> = self
            .store
            .run(|mut c| {
                let mut inv = self.touch.prepare_invoke();
                inv.key(&key)
                    .key(&revoked)
                    .arg(millis(now))
                    .arg(millis_of(super::IDLE));
                async move { inv.invoke_async(&mut c).await }
            })
            .await?;
        let Some(value) = value else {
            return Ok(None);
        };
        let Some(session) = self.open_session(&key, value) else {
            tracing::warn!("console session failed its seal check; refused");
            return Ok(None);
        };
        Ok((session.ends_at > now).then_some(session))
    }

    async fn update(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        self.swap(id, old, None, payload, now).await
    }

    async fn rotate(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SessionId>, Unavailable> {
        let new = SessionId::new().ok_or(Unavailable)?;
        Ok(self
            .swap(id, old, Some(&new), payload, now)
            .await?
            .then_some(new))
    }

    async fn end(&self, id: &SessionId) -> Result<(), Unavailable> {
        let member = self.session_member(id);
        let (key, revoked) = (self.session_key(&member), self.revoked_key(&member));
        self.store
            .run(|mut c| {
                let mut inv = self.end.prepare_invoke();
                inv.key(&key).key(&revoked).arg(millis_of(ABSOLUTE));
                async move { inv.invoke_async::<i64>(&mut c).await }
            })
            .await?;
        Ok(())
    }

    async fn list(&self, user_id: Uuid, now: OffsetDateTime) -> Result<Vec<Live>, Unavailable> {
        let user_key = self.user_key(user_id);
        let found: Vec<(String, Vec<u8>, i64)> = self
            .store
            .run(|mut c| {
                let user_key = user_key.clone();
                async move {
                    // Each session is its own slot. A member with no session (idle too long, or being made right now)
                    // stays in the set: taking it out could hide a session about to be stored.
                    let members: Vec<String> = redis::cmd("SMEMBERS")
                        .arg(&user_key)
                        .query_async(&mut c)
                        .await?;
                    let mut found = Vec::new();
                    for m in members {
                        let mut inv = self.peek.prepare_invoke();
                        inv.key(self.session_key(&m)).key(self.revoked_key(&m));
                        let got: Option<(Vec<u8>, i64)> = inv.invoke_async(&mut c).await?;
                        if let Some((value, left)) = got {
                            found.push((m, value, left));
                        }
                    }
                    Ok(found)
                }
            })
            .await?;
        Ok(found
            .into_iter()
            .filter_map(|(member, value, left)| {
                let s = self.open_session(&self.session_key(&member), value)?;
                let left = std::time::Duration::from_millis(u64::try_from(left).ok()?);
                (s.user_id == user_id && s.ends_at > now).then(|| Live {
                    last_used: last_used(now, left, s.ends_at),
                    payload: s.payload,
                    handle: member,
                })
            })
            .collect())
    }

    fn handle(&self, id: &SessionId) -> String {
        self.session_member(id)
    }

    async fn end_listed(&self, user_id: Uuid, handle: &str) -> Result<(), Unavailable> {
        let user_key = self.user_key(user_id);
        let (key, revoked) = (self.session_key(handle), self.revoked_key(handle));
        self.store
            .run(|mut c| {
                let mut inv = self.end_marked.prepare_invoke();
                inv.key(&key).key(&revoked).arg(millis_of(ABSOLUTE));
                let user_key = user_key.clone();
                async move {
                    let theirs: bool = redis::cmd("SISMEMBER")
                        .arg(&user_key)
                        .arg(handle)
                        .query_async(&mut c)
                        .await?;
                    if !theirs {
                        return Ok(());
                    }
                    inv.invoke_async::<i64>(&mut c).await?;
                    redis::cmd("SREM")
                        .arg(&user_key)
                        .arg(handle)
                        .query_async::<i64>(&mut c)
                        .await?;
                    Ok(())
                }
            })
            .await
    }

    async fn end_all(&self, user_id: Uuid) -> Result<usize, Unavailable> {
        let user_key = self.user_key(user_id);
        self.store
            .run(|mut c| {
                let user_key = user_key.clone();
                async move {
                    // Each session is its own slot: end them one by one, then take exactly those
                    // members out of the set. A sign-in meanwhile adds a member, read next time.
                    let mut ended = 0;
                    for _ in 0..END_ALL_TRIES {
                        let members: Vec<String> = redis::cmd("SMEMBERS")
                            .arg(&user_key)
                            .query_async(&mut c)
                            .await?;
                        if members.is_empty() {
                            break;
                        }
                        for m in &members {
                            let mut inv = self.end_marked.prepare_invoke();
                            inv.key(self.session_key(m))
                                .key(self.revoked_key(m))
                                .arg(millis_of(ABSOLUTE));
                            ended += inv.invoke_async::<usize>(&mut c).await?;
                        }
                        redis::cmd("SREM")
                            .arg(&user_key)
                            .arg(&members)
                            .query_async::<i64>(&mut c)
                            .await?;
                    }
                    Ok(ended)
                }
            })
            .await
    }

    async fn put_sign_in(
        &self,
        state: &str,
        payload: &[u8],
        _now: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        let key = self.sign_in_key(state);
        let sealed = ls_crypto::aead::seal(&self.seal_key, payload, &sign_in_aad(&key))
            .map_err(|_| Unavailable)?;
        let mut value = sealed.nonce.to_vec();
        value.extend_from_slice(&sealed.ct);
        let stored: Option<String> = self
            .store
            .run(|mut c| {
                let (key, value) = (key.clone(), value.clone());
                async move {
                    redis::cmd("SET")
                        .arg(key)
                        .arg(value)
                        .arg("NX")
                        .arg("PX")
                        .arg(millis_of(OAUTH_TTL))
                        .query_async(&mut c)
                        .await
                }
            })
            .await?;
        Ok(stored.is_some())
    }

    async fn take_sign_in(
        &self,
        state: &str,
        _now: OffsetDateTime,
    ) -> Result<Option<ls_crypto::SecretBytes>, Unavailable> {
        let key = self.sign_in_key(state);
        let value: Option<Vec<u8>> = self
            .store
            .run(|mut c| {
                let key = key.clone();
                async move { redis::cmd("GETDEL").arg(key).query_async(&mut c).await }
            })
            .await?;
        let Some(value) = value else {
            return Ok(None);
        };
        let opened = value.split_at_checked(NONCE_LEN).and_then(|(n, ct)| {
            let sealed = Sealed {
                nonce: n.try_into().ok()?,
                ct: ct.to_vec(),
            };
            ls_crypto::aead::open(&self.seal_key, &sealed, &sign_in_aad(&key)).ok()
        });
        if opened.is_none() {
            tracing::warn!("console sign-in state failed its seal check; refused");
        }
        Ok(opened)
    }
}
