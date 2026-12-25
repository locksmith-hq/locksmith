//! Authenticator apps (TOTP, RFC 6238: SHA-1, 6 digits, 30 seconds) as the second step of a sign-in.
//!
//! A user with an authenticator proves a sign-in with its code, or with one of their recovery codes, and no code is
//! sent by email any more: whoever controls the mailbox can also reset the password, so accepting an emailed code
//! too would make the app worth nothing. A proven sign-in is the same row either way
//! ([`crate::second_step::prove_in`]), so everything that asks for a code (a workspace's rule, the user's own setting,
//! a step-up) takes the app's.
//!
//! A code works once (`last_step`), and [`MAX_TRIES`] wrong ones stop every try for [`LOCK`]. The secret is encrypted
//! under [`AgentTokenSigner::account_key`]. While that key is being replaced a secret under the old one still opens, and
//! is sealed under the new one then ([`reseal_all`] does it for everyone). Once no key here opens it, the authenticator
//! counts as not set up, so the user falls back to the code by email. Where none can be sent, the recovery codes still
//! work, so nobody is locked out.
//! The secret and the recovery codes are shown once and are never logged.

use std::sync::Arc;

use aws_lc_rs::hmac;
use data_encoding::BASE32_NOPAD;
use ls_audit::kind;
use ls_crypto::SecretKey32;
use ls_crypto::aead::{self, Aad, Sealed};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agent_token::AgentTokenSigner;
use crate::app::AppState;
use crate::audit;
use crate::db::sql::{self, PgConnection, Row};
use crate::db::{Database, DbReadiness};
use crate::problem::{ApiError, Kind};
use crate::second_step::{self, SignInKey};
use crate::users;

/// Seconds a code lasts (RFC 6238's default; what every app assumes).
const STEP_SECS: i64 = 30;
/// Steps either side of now a code is accepted for: a phone's clock drifts.
const DRIFT: i64 = 1;
/// Bytes of an app's secret: SHA-1's output size, as RFC 4226 recommends.
const SECRET_LEN: usize = 20;
/// Wrong codes before the authenticator stops taking any.
pub const MAX_TRIES: i16 = 5;
/// How long it then takes none.
pub const LOCK: Duration = Duration::minutes(15);
/// How long a new secret waits for its first code.
const SETUP_LIFE: Duration = Duration::minutes(30);
pub const RECOVERY_CODES: usize = 10;
/// Bytes of a recovery code: 80 bits, so its SHA-256 cannot be guessed.
const RECOVERY_LEN: usize = 10;

type Secret = Zeroizing<Vec<u8>>;

/// The 6 digits of `secret` at `step` (RFC 4226 truncation).
fn code_at(secret: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let at = usize::from(tag[tag.len() - 1] & 0x0f);
    let word = u32::from_be_bytes([tag[at], tag[at + 1], tag[at + 2], tag[at + 3]]);
    (word & 0x7fff_ffff) % 1_000_000
}

/// The step `digits` is the code of, near `now`. Every step is computed whatever matches.
fn step_of(secret: &[u8], digits: &str, now: OffsetDateTime) -> Option<i64> {
    let entered: u32 = digits.parse().ok()?;
    let current = now.unix_timestamp() / STEP_SECS;
    let mut found = None;
    for step in current - DRIFT..=current + DRIFT {
        if code_at(secret, step) == entered {
            found = Some(step);
        }
    }
    found
}

fn aad(user_id: Uuid, id: Uuid) -> Aad {
    Aad::new()
        .field(b"locksmith.authenticator.v1")
        .field(user_id.as_bytes())
        .field(id.as_bytes())
}

fn seal(key: &SecretKey32, user_id: Uuid, id: Uuid, secret: &[u8]) -> Option<Vec<u8>> {
    let sealed = aead::seal(key, secret, &aad(user_id, id)).ok()?;
    let mut out = sealed.nonce.to_vec();
    out.extend_from_slice(&sealed.ct);
    Some(out)
}

fn open(key: &SecretKey32, user_id: Uuid, id: Uuid, stored: &[u8]) -> Option<Secret> {
    let (nonce, ct) = stored.split_first_chunk::<12>()?;
    let sealed = Sealed {
        nonce: *nonce,
        ct: ct.to_vec(),
    };
    let plain = aead::open(key, &sealed, &aad(user_id, id)).ok()?;
    Some(Zeroizing::new(plain.expose().to_vec()))
}

fn recovery_hash(user_id: Uuid, code: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(b"locksmith.recovery-code.v1")
        .chain_update(user_id.as_bytes())
        .chain_update(code)
        .finalize()
        .to_vec()
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, ApiError> {
    let key = SecretKey32::random().map_err(|_| ApiError::bare(Kind::Internal))?;
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&key.expose()[..N]);
    Ok(out)
}

/// What was typed: the app's 6 digits, or a recovery code. Spaces and dashes are ignored.
enum Entered {
    Digits(Zeroizing<String>),
    Recovery(Zeroizing<Vec<u8>>),
}

fn entered(text: &str) -> Option<Entered> {
    if let Some(digits) = second_step::normalise(text) {
        return Some(Entered::Digits(digits));
    }
    let plain: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect(),
    );
    let bytes = Zeroizing::new(BASE32_NOPAD.decode(plain.as_bytes()).ok()?);
    (bytes.len() == RECOVERY_LEN).then_some(Entered::Recovery(bytes))
}

/// The user's live row. No `Debug`: it holds the open secret.
struct Live {
    id: Uuid,
    /// `None` when this server's key does not open it.
    secret: Option<Secret>,
    confirmed_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    recovery_hashes: Vec<Vec<u8>>,
    last_step: i64,
    tries: i16,
    tries_since: Option<OffsetDateTime>,
    /// The sign-in that started the setup.
    set_up_in: Vec<u8>,
    /// The user has an address a code could go to.
    has_email: bool,
}

impl Live {
    /// Codes come from this authenticator. With an unreadable secret it stays on only for its recovery codes, and
    /// only when no code can come by email (`mail`: this server sends any).
    fn is_on(&self, mail: bool) -> bool {
        self.confirmed_at.is_some() && (self.secret.is_some() || !(mail && self.has_email))
    }
}

/// The user's authenticator, locked for the transaction, unless none is set up.
async fn live(
    c: &mut PgConnection,
    signer: &AgentTokenSigner,
    user_id: Uuid,
) -> Result<Option<Live>, ApiError> {
    let row = sql::query(
        "SELECT id, sealed_secret, confirmed_at, created_at, recovery_hashes, last_step, tries, tries_since, \
         set_up_in, EXISTS (SELECT 1 FROM users u WHERE u.id = user_id AND u.email IS NOT NULL) AS has_email \
         FROM authenticators WHERE user_id = $1 AND removed_at IS NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *c)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let id: Uuid = r.try_get("id")?;
    let stored: Vec<u8> = r.try_get("sealed_secret")?;
    let mut secret = None;
    for (n, key) in signer.account_keys().enumerate() {
        let Some(opened) = open(key, user_id, id, &stored) else {
            continue;
        };
        // Sealed under the key being replaced: seal it under the new one while the row is locked.
        if n > 0 {
            let sealed = seal(signer.account_key(), user_id, id, &opened[..])
                .ok_or_else(|| ApiError::bare(Kind::Internal))?;
            sql::query("UPDATE authenticators SET sealed_secret = $2 WHERE id = $1")
                .bind(id)
                .bind(sealed)
                .execute(&mut *c)
                .await?;
        }
        secret = Some(opened);
        break;
    }
    if secret.is_none() {
        tracing::warn!("authenticator secret not readable with this server's key");
    }
    Ok(Some(Live {
        id,
        secret,
        confirmed_at: r.try_get("confirmed_at")?,
        created_at: r.try_get("created_at")?,
        recovery_hashes: r.try_get("recovery_hashes")?,
        last_step: r.try_get("last_step")?,
        tries: r.try_get("tries")?,
        tries_since: r.try_get("tries_since")?,
        set_up_in: r.try_get("set_up_in")?,
        has_email: r.try_get("has_email")?,
    }))
}

/// How many users [`reseal_all`] reads at a time.
const RESEAL_PAGE: i32 = 500;

/// Seal every authenticator secret that is still under a key being replaced under the current one, so the old key can
/// be dropped and nobody has to set up their app again. Returns how many users have an authenticator. A user whose
/// secret cannot be moved does not stop the others; then the answer is an error and the old key must stay. Safe to
/// repeat. The workspaces' scan keys ([`crate::scan`]) are under the same key and are moved first.
pub async fn reseal_all(db: &Database, signer: Arc<AgentTokenSigner>) -> Result<usize, ApiError> {
    let mut after = Uuid::nil();
    let mut seen = 0;
    let mut failed = crate::scan::reseal_all(db, &signer).await.err();
    loop {
        let users: Vec<Uuid> = db
            .with_account(Uuid::nil(), move |c| {
                Box::pin(async move {
                    Ok::<_, ApiError>(
                        sql::query_scalar("SELECT authenticator_owners($1, $2)")
                            .bind(after)
                            .bind(RESEAL_PAGE)
                            .fetch_one(c)
                            .await?,
                    )
                })
            })
            .await?;
        let Some(last) = users.last() else {
            return failed.map_or(Ok(seen), Err);
        };
        after = *last;
        seen += users.len();
        for user_id in users {
            let signer = signer.clone();
            let moved = db
                .with_account(user_id, move |c| {
                    Box::pin(async move { live(c, &signer, user_id).await.map(|_| ()) })
                })
                .await;
            if let Err(e) = moved {
                failed = Some(e);
            }
        }
    }
}

/// The longest wait before [`reseal_when_ready`] tries again.
const RESEAL_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// [`reseal_all`] once the migrations are applied, tried again until every secret is moved.
pub(crate) async fn reseal_when_ready(
    db: Database,
    readiness: Arc<DbReadiness>,
    signer: Arc<AgentTokenSigner>,
) {
    let mut wait = std::time::Duration::from_secs(5);
    while !readiness.is_migrated() {
        tokio::time::sleep(wait).await;
    }
    loop {
        match reseal_all(&db, signer.clone()).await {
            Ok(users) => {
                tracing::info!(
                    count = users,
                    "authenticator secrets are sealed under the current agent signing key"
                );
                return;
            }
            Err(_) => tracing::warn!(
                "not every authenticator secret is sealed under the current agent signing key yet: keep the old key"
            ),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RESEAL_RETRY_MAX);
    }
}

/// A user's authenticator, as the account page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub added_at: OffsetDateTime,
    pub recovery_codes_left: usize,
}

/// The user's confirmed authenticator, if they have one this server can check.
pub async fn status(state: &AppState, user_id: Uuid) -> Result<Option<Status>, ApiError> {
    let Some(signer) = state.agent_signer_arc() else {
        return Ok(None);
    };
    let mail = state.mailer().is_some();
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let row = live(c, &signer, user_id).await?.filter(|l| l.is_on(mail));
                Ok::<_, ApiError>(row.and_then(|l| {
                    l.confirmed_at.map(|added_at| Status {
                        added_at,
                        recovery_codes_left: l.recovery_hashes.len(),
                    })
                }))
            })
        })
        .await
}

/// Whether the user's codes come from an authenticator app.
pub async fn is_on(state: &AppState, user_id: Uuid) -> Result<bool, ApiError> {
    Ok(status(state, user_id).await?.is_some())
}

/// A new authenticator to add to an app: shown once.
pub struct Setup {
    /// The secret in base32, to type into an app.
    pub secret: Zeroizing<String>,
    /// The same as an `otpauth://` address, for a QR code.
    pub uri: Zeroizing<String>,
}

fn unavailable() -> ApiError {
    ApiError::new(
        Kind::Unavailable,
        "This Locksmith has no agent signing key, which also protects authenticator secrets. Ask its admin to set LOCKSMITH_AGENT_SIGNING_KEY.",
    )
}

/// Percent-encode a label for `otpauth://` (RFC 3986 unreserved characters stay).
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// Make a secret for the user to add to their app. It counts for nothing until [`confirm`]; starting again replaces
/// one that was never confirmed.
pub async fn begin(
    state: &AppState,
    user_id: Uuid,
    sign_in: SignInKey,
    account: &str,
) -> Result<Setup, ApiError> {
    let signer = state.agent_signer_arc().ok_or_else(unavailable)?;
    let secret = random::<SECRET_LEN>()?;
    let id = Uuid::now_v7();
    let sealed = seal(signer.account_key(), user_id, id, &secret[..])
        .ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let mail = state.mailer().is_some();
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                if live(c, &signer, user_id)
                    .await?
                    .is_some_and(|l| l.is_on(mail))
                {
                    return Err(ApiError::conflict(
                        "You already have an authenticator app. Remove it before you add another.",
                    ));
                }
                remove_in(c, user_id).await?;
                sql::query(
                    "INSERT INTO authenticators (id, user_id, sealed_secret, set_up_in) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(id)
                .bind(user_id)
                .bind(sealed)
                .bind(sign_in.bytes())
                .execute(&mut *c)
                .await?;
                Ok(())
            })
        })
        .await?;
    let secret = Zeroizing::new(BASE32_NOPAD.encode(&secret[..]));
    let uri = Zeroizing::new(format!(
        "otpauth://totp/Locksmith:{}?secret={}&issuer=Locksmith",
        encode(account),
        *secret
    ));
    Ok(Setup { secret, uri })
}

/// Turn the new authenticator on with its first code, which also proves this sign-in. Returns the recovery codes,
/// shown once. From then on every sign-in asks for a code; `asks` says whether it did already.
///
/// All of it is one transaction, the ledger rows too: an app that is on while its recovery codes were never shown
/// would lock its user out. Only the sign-in that started the setup can finish it, and [`MAX_TRIES`] wrong codes close
/// it, so nobody else can guess a code while it waits.
pub async fn confirm(
    state: &AppState,
    user_id: Uuid,
    sign_in: SignInKey,
    asks: bool,
    text: &str,
) -> Result<Vec<Zeroizing<String>>, ApiError> {
    let signer = state.agent_signer_arc().ok_or_else(unavailable)?;
    let digits = second_step::normalise(text)
        .ok_or_else(|| ApiError::validation("Enter the 6 digits your app shows."))?;
    let mut codes = Vec::with_capacity(RECOVERY_CODES);
    let mut hashes = Vec::with_capacity(RECOVERY_CODES);
    for _ in 0..RECOVERY_CODES {
        let code = random::<RECOVERY_LEN>()?;
        hashes.push(recovery_hash(user_id, &code[..]));
        let plain = Zeroizing::new(BASE32_NOPAD.encode(&code[..]));
        codes.push(Zeroizing::new(
            [&plain[..4], &plain[4..8], &plain[8..12], &plain[12..]].join("-"),
        ));
    }
    let wrong = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let now = OffsetDateTime::now_utc();
                let Some(l) = live(c, &signer, user_id)
                    .await?
                    .filter(|l| {
                        l.confirmed_at.is_none()
                            && l.created_at > now - SETUP_LIFE
                            && l.set_up_in == sign_in.bytes()
                    })
                else {
                    return Err(ApiError::conflict(
                        "This setup is no longer open. Start again to get a new QR code.",
                    ));
                };
                let step = l.secret.as_ref().and_then(|s| step_of(s, &digits, now));
                let Some(step) = step else {
                    // Committed, not rolled back with an error: the count must hold.
                    if l.tries + 1 >= MAX_TRIES {
                        remove_in(c, user_id).await?;
                        return Ok(Some(
                            "That code is not right either, so this setup is closed. Start again to get a new QR code.",
                        ));
                    }
                    sql::query("UPDATE authenticators SET tries = tries + 1 WHERE id = $1")
                        .bind(l.id)
                        .execute(&mut *c)
                        .await?;
                    return Ok(Some(
                        "That code is not right. Check that your phone's clock is set automatically, and enter the code the app shows now.",
                    ));
                };
                sql::query(
                    "UPDATE authenticators SET confirmed_at = now(), last_step = $2, recovery_hashes = $3, \
                     tries = 0 WHERE id = $1",
                )
                .bind(l.id)
                .bind(step)
                .bind(hashes)
                .execute(&mut *c)
                .await?;
                second_step::prove_in(c, user_id, sign_in, sign_in.proven_life()).await?;
                let added = audit::auth_authenticator(kind::AUTH_AUTHENTICATOR_ADDED, user_id);
                audit::append_account(c, user_id, &added).await?;
                if !asks {
                    ask_in(c, user_id, true).await?;
                }
                Ok(None)
            })
        })
        .await?;
    match wrong {
        Some(why) => Err(ApiError::validation(why)),
        None => Ok(codes),
    }
}

/// What entering a code did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Right: the sign-in is proven.
    Proven,
    /// A recovery code: the sign-in is proven and the code is gone, with this many left.
    Recovered { left: usize },
    /// Wrong, with this many tries left.
    Wrong { tries_left: i16 },
    /// The app's code was right, but it was entered before.
    Used,
    /// That was the last try: nothing is accepted until then.
    LockedNow { until: OffsetDateTime },
    /// Refused unread: too many wrong tries.
    Locked { until: OffsetDateTime },
}

/// Check a code of the user's authenticator. `None` when they have none, so the caller asks for a code by email.
pub async fn check(
    state: &AppState,
    user_id: Uuid,
    sign_in: SignInKey,
    text: &str,
) -> Result<Option<Checked>, ApiError> {
    let Some(signer) = state.agent_signer_arc() else {
        return Ok(None);
    };
    let typed = entered(text);
    let mail = state.mailer().is_some();
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                let Some(l) = live(c, &signer, user_id)
                    .await?
                    .filter(|l| l.is_on(mail))
                else {
                    return Ok(None);
                };
                let now = OffsetDateTime::now_utc();
                // Tries are counted from the first wrong one; the count starts again after the lock.
                let since = l.tries_since.filter(|t| *t + LOCK > now);
                let tries = if since.is_some() { l.tries } else { 0 };
                let until = since.unwrap_or(now) + LOCK;
                if tries >= MAX_TRIES {
                    return Ok(Some(Checked::Locked { until }));
                }
                let outcome = match typed {
                    None => {
                        return Err(ApiError::validation(
                            "Enter the 6 digits your authenticator app shows, or one of your recovery codes.",
                        ));
                    }
                    Some(Entered::Digits(digits)) => match l.secret.as_ref().and_then(|s| step_of(s, &digits, now)) {
                        // The row is locked, so two entries of one code cannot both pass.
                        Some(step) if step > l.last_step => {
                            sql::query(
                                "UPDATE authenticators SET last_step = $2, tries = 0, tries_since = NULL WHERE id = $1",
                            )
                            .bind(l.id)
                            .bind(step)
                            .execute(&mut *c)
                            .await?;
                            Some(Checked::Proven)
                        }
                        Some(_) => return Ok(Some(Checked::Used)),
                        None => None,
                    },
                    Some(Entered::Recovery(code)) => {
                        let hash = recovery_hash(user_id, &code);
                        if l.recovery_hashes.contains(&hash) {
                            sql::query(
                                "UPDATE authenticators SET recovery_hashes = array_remove(recovery_hashes, $2), \
                                 tries = 0, tries_since = NULL WHERE id = $1",
                            )
                            .bind(l.id)
                            .bind(hash)
                            .execute(&mut *c)
                            .await?;
                            Some(Checked::Recovered {
                                left: l.recovery_hashes.len() - 1,
                            })
                        } else {
                            None
                        }
                    }
                };
                if let Some(right) = outcome {
                    second_step::prove_in(c, user_id, sign_in, sign_in.proven_life()).await?;
                    return Ok(Some(right));
                }
                sql::query("UPDATE authenticators SET tries = $2, tries_since = $3 WHERE id = $1")
                    .bind(l.id)
                    .bind(tries + 1)
                    .bind(since.unwrap_or(now))
                    .execute(&mut *c)
                    .await?;
                Ok(Some(if tries + 1 < MAX_TRIES {
                    Checked::Wrong {
                        tries_left: MAX_TRIES - tries - 1,
                    }
                } else {
                    Checked::LockedNow { until }
                }))
            })
        })
        .await
}

/// Empty and close the user's authenticator, set up or not. Says whether a confirmed one was removed. Runs in the
/// caller's transaction, bound to the account.
pub async fn remove_in(c: &mut PgConnection, user_id: Uuid) -> sql::Result<bool> {
    let was: Option<bool> = sql::query_scalar(
        "UPDATE authenticators SET removed_at = now(), sealed_secret = NULL, recovery_hashes = '{}' \
         WHERE user_id = $1 AND removed_at IS NULL RETURNING confirmed_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_optional(c)
    .await?;
    Ok(was.unwrap_or(false))
}

/// Whether every sign-in asks for a code, with its ledger row.
async fn ask_in(c: &mut PgConnection, user_id: Uuid, on: bool) -> sql::Result<()> {
    users::set_email_code_on_in(c, user_id, on).await?;
    audit::append_account(c, user_id, &audit::auth_email_code_switched(user_id, on)).await?;
    Ok(())
}

/// Remove the user's authenticator; `false` when none was on. `stop_asking` also stops asking for a code at every
/// sign-in, in the same transaction: with no way left to get one, asking would lock the user out.
pub async fn remove(state: &AppState, user_id: Uuid, stop_asking: bool) -> Result<bool, ApiError> {
    state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                if !remove_in(c, user_id).await? {
                    return Ok::<_, ApiError>(false);
                }
                let removed = audit::auth_authenticator(kind::AUTH_AUTHENTICATOR_REMOVED, user_id);
                audit::append_account(c, user_id, &removed).await?;
                if stop_asking {
                    ask_in(c, user_id, false).await?;
                }
                Ok(true)
            })
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1, cut to 6 digits.
    #[test]
    fn codes_match_the_rfc_vectors() {
        let secret = b"12345678901234567890";
        for (at, code) in [
            (59, 287_082),
            (1_111_111_109, 81_804),
            (1_111_111_111, 50_471),
            (1_234_567_890, 5_924),
            (2_000_000_000, 279_037),
            (20_000_000_000, 353_130),
        ] {
            assert_eq!(code_at(secret, at / STEP_SECS), code, "{at}");
        }
    }

    #[test]
    fn a_code_is_taken_one_step_either_side_and_no_further() {
        let secret = b"12345678901234567890";
        let at = |s: i64| OffsetDateTime::from_unix_timestamp(s).unwrap();
        for (now, ok) in [(59, true), (29, true), (89, true), (125, false)] {
            assert_eq!(step_of(secret, "287082", at(now)).is_some(), ok, "{now}");
        }
    }

    #[test]
    fn typed_codes_ignore_spaces_dashes_and_case() {
        assert!(matches!(entered("123 456"), Some(Entered::Digits(d)) if *d == "123456"));
        let code = BASE32_NOPAD.encode(&[7u8; RECOVERY_LEN]);
        let typed = format!("{}-{}", code[..8].to_lowercase(), &code[8..]);
        assert!(matches!(entered(&typed), Some(Entered::Recovery(b)) if *b == [7u8; RECOVERY_LEN]));
        for bad in ["", "12345", "1234567", "AAAA-AAAA", "not a code!"] {
            assert!(entered(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_secret_opens_only_for_its_user_and_key() {
        let key = |b| SecretKey32::from_bytes([b; 32]);
        let (user, id) = (Uuid::now_v7(), Uuid::now_v7());
        let sealed = seal(&key(1), user, id, b"secret").unwrap();
        assert_eq!(
            open(&key(1), user, id, &sealed).unwrap().as_slice(),
            b"secret"
        );
        assert!(open(&key(2), user, id, &sealed).is_none());
        assert!(open(&key(1), Uuid::now_v7(), id, &sealed).is_none());
    }

    #[test]
    fn the_label_is_percent_encoded() {
        assert_eq!(encode("ana+x@example.com"), "ana%2Bx%40example.com");
    }
}
