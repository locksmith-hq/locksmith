//! Email sign-in codes: the second step of a sign-in (locksmith-roadmap
//! `docs/design/email-codes-and-sign-in-rules.md`, decisions MF-1 to MF-9).
//!
//! The issuer (Cognito, Keycloak or any OIDC provider) proves the first step. When the user asks
//! for it, or a workspace they act in requires it, the API emails a 6-digit code and the sign-in
//! counts as proven once the code is entered. A sign-in is told apart by [`SignInKey`]: the
//! issuer, the subject and the issuer's session marker (`sid`, `origin_jti` or `auth_time`), which
//! a token refresh keeps and a new sign-in changes.
//!
//! The code is kept only as an Argon2id hash and is never logged, traced or returned. Both tables
//! belong to the user's personal org.
//!
//! With a shared session store (cookie sign-in, [`crate::console_sessions::RedisSessions`]), codes
//! and the sends that the resend wait and the hourly cap count live there instead of in
//! `email_codes`: they last minutes, and losing one only means asking for a new code. A proven
//! sign-in and a sign-in pass stay in Postgres either way.

use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::human::HumanIdentity;
use crate::console_sessions::{CodeRules, RedisSessions};
use crate::db::Database;
use crate::db::sql::{self, PgConnection};
use crate::notify::email::{self, Content, Tone};
use crate::notify::mailer::OutboundMail;
use crate::problem::ApiError;

/// Digits in a code (MF-2).
pub const CODE_DIGITS: usize = 6;
/// How long a code can be entered (MF-2).
pub const CODE_LIFE: Duration = Duration::minutes(10);
/// Wrong tries before a code is used up (MF-2).
pub const MAX_TRIES: i16 = 5;
/// The shortest wait between two codes for one sign-in (MF-2). A new sign-in gets its code at once (signing
/// out and back in right after turning the code on, say); the hourly cap below still holds per user.
pub const RESEND_AFTER: Duration = Duration::seconds(30);
/// The most codes one user is sent in an hour (MF-2).
pub const MAX_PER_HOUR: i64 = 5;
/// How long a proven sign-in counts (MF-3: this sign-in only). A new sign-in has a new key, so
/// this is only the upper bound of an issuer session; signing out ends it at once.
pub const PROVEN_LIFE: Duration = Duration::days(30);
/// The same, for an issuer that sets no session marker: the key is then the user alone.
pub const PROVEN_LIFE_UNMARKED: Duration = Duration::hours(12);
/// How recent a code must be for a change that asks for one again (a step-up): restoring a project to an earlier
/// moment, say. A code entered longer ago than this, or a sign-in never proven, is asked for again.
pub const STEP_UP_WITHIN: Duration = Duration::minutes(10);
/// How long a sign-in pass from an owner or admin lets a member into their workspace without a code (MF-7).
pub const PASS_LIFE: Duration = Duration::hours(24);

/// One sign-in at the issuer, as a SHA-256 (no token or marker is stored).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignInKey {
    hash: [u8; 32],
    marked: bool,
}

impl SignInKey {
    pub fn of(identity: &HumanIdentity) -> Self {
        let mut h = Sha256::new();
        for part in [
            identity.issuer.as_str(),
            identity.subject.as_str(),
            identity.session.as_deref().unwrap_or(""),
        ] {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        Self {
            hash: h.finalize().into(),
            marked: identity.session.is_some(),
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.hash
    }

    fn proven_life(&self) -> Duration {
        if self.marked {
            PROVEN_LIFE
        } else {
            PROVEN_LIFE_UNMARKED
        }
    }
}

/// A new code, as its digits. `None` when the random source fails.
fn new_code() -> Option<Zeroizing<String>> {
    // Rejection sampling: below the largest multiple of 10^6 that fits in a u32, so every code is
    // equally likely.
    const SPAN: u32 = 1_000_000;
    const LIMIT: u32 = u32::MAX - (u32::MAX % SPAN);
    loop {
        let random = ls_crypto::SecretKey32::random().ok()?;
        for chunk in random.expose().as_chunks::<4>().0 {
            let n = u32::from_be_bytes(*chunk);
            if n < LIMIT {
                return Some(Zeroizing::new(format!(
                    "{:0width$}",
                    n % SPAN,
                    width = CODE_DIGITS
                )));
            }
        }
    }
}

/// The code as entered, with spaces and dashes taken out; `None` unless it is exactly 6 digits.
pub fn normalise(entered: &str) -> Option<Zeroizing<String>> {
    let digits: String = entered
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let digits = Zeroizing::new(digits);
    (digits.len() == CODE_DIGITS && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// `t•••@example.com`: enough for the user to know which mailbox to open.
pub fn email_hint(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}•••@{domain}")
        }
        None => "•••".to_owned(),
    }
}

/// Where a sign-in stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeState {
    pub proven: bool,
    /// The live code's end, when one was sent and can still be entered.
    pub code_expires_at: Option<OffsetDateTime>,
    /// When a new code may be sent.
    pub send_after: Option<OffsetDateTime>,
}

/// Whether `key` is proven, read in the user's personal org.
pub async fn is_proven(
    db: &Database,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
) -> Result<bool, ApiError> {
    db.with_org(personal_org, move |c| {
        Box::pin(async move {
            let proven: bool = sql::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM proven_sign_ins \
                 WHERE user_id = $1 AND sign_in = $2 AND expires_at > now())",
            )
            .bind(user_id)
            .bind(key.bytes())
            .fetch_one(c)
            .await?;
            Ok(proven)
        })
    })
    .await
}

async fn state_in(c: &mut PgConnection, user_id: Uuid, key: SignInKey) -> sql::Result<CodeState> {
    let proven: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM proven_sign_ins \
         WHERE user_id = $1 AND sign_in = $2 AND expires_at > now())",
    )
    .bind(user_id)
    .bind(key.bytes())
    .fetch_one(&mut *c)
    .await?;
    let live: Option<OffsetDateTime> = sql::query_scalar(
        "SELECT expires_at FROM email_codes \
         WHERE user_id = $1 AND sign_in = $2 AND spent_at IS NULL AND tries < $3 AND expires_at > now() \
         ORDER BY sent_at DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(key.bytes())
    .bind(MAX_TRIES)
    .fetch_optional(&mut *c)
    .await?;
    let (last, in_hour): (Option<OffsetDateTime>, i64) = sql::query_as(
        "SELECT max(sent_at) FILTER (WHERE sign_in = $2), \
                count(*) FILTER (WHERE sent_at > now() - interval '1 hour') \
         FROM email_codes WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(key.bytes())
    .fetch_one(&mut *c)
    .await?;
    let now = OffsetDateTime::now_utc();
    let mut send_after = last.map(|t| t + RESEND_AFTER).filter(|t| *t > now);
    if in_hour >= MAX_PER_HOUR {
        let oldest: Option<OffsetDateTime> = sql::query_scalar(
            "SELECT sent_at FROM email_codes WHERE user_id = $1 AND sent_at > now() - interval '1 hour' \
             ORDER BY sent_at DESC OFFSET $2 LIMIT 1",
        )
        .bind(user_id)
        .bind(MAX_PER_HOUR - 1)
        .fetch_optional(&mut *c)
        .await?;
        let hour = oldest.map(|t| t + Duration::hours(1));
        send_after = send_after.max(hour);
    }
    Ok(CodeState {
        proven,
        code_expires_at: live,
        send_after,
    })
}

/// The shared store's limits: the same as `email_codes`.
const RULES: CodeRules = CodeRules {
    life: std::time::Duration::from_secs(CODE_LIFE.whole_seconds().unsigned_abs()),
    resend_after: std::time::Duration::from_secs(RESEND_AFTER.whole_seconds().unsigned_abs()),
    max_per_hour: MAX_PER_HOUR,
    max_tries: MAX_TRIES as i64,
};

fn unavailable(_: crate::console_sessions::Unavailable) -> ApiError {
    ApiError::bare(crate::problem::Kind::Unavailable)
}

/// Where the sign-in stands in the shared store (its proof in Postgres).
async fn state_shared(
    db: &Database,
    codes: &RedisSessions,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
) -> Result<CodeState, ApiError> {
    let proven = is_proven(db, personal_org, user_id, key).await?;
    let wait = codes
        .code_state(user_id, key.bytes(), RULES, OffsetDateTime::now_utc())
        .await
        .map_err(unavailable)?;
    Ok(CodeState {
        proven,
        code_expires_at: wait.code_expires_at,
        send_after: wait.send_after,
    })
}

/// Where the sign-in stands, read in the user's personal org (and the shared store, given one).
pub async fn state(
    db: &Database,
    codes: Option<&RedisSessions>,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
) -> Result<CodeState, ApiError> {
    if let Some(codes) = codes {
        return state_shared(db, codes, personal_org, user_id, key).await;
    }
    db.with_org(personal_org, move |c| {
        Box::pin(async move { Ok(state_in(c, user_id, key).await?) })
    })
    .await
}

/// What sending a code did.
pub enum Sent {
    /// A code was stored; the mail is ready to send.
    Mail(Box<OutboundMail>, CodeState),
    /// Nothing was sent: too soon after the last code, or too many this hour.
    TooSoon(CodeState),
    /// The sign-in is proven already.
    Proven(CodeState),
}

/// Store a new code for `key` and write its email, unless the sign-in is proven or the user was
/// sent one too recently. Older live codes of the sign-in are spent, so only the newest works.
/// With `again` (a step-up) a proven sign-in gets a code too: entering it proves the sign-in anew.
pub async fn issue(
    db: &Database,
    codes: Option<&RedisSessions>,
    personal_org: Uuid,
    user_id: Uuid,
    to: String,
    key: SignInKey,
    again: bool,
) -> Result<Sent, ApiError> {
    if !again && codes.is_some() && is_proven(db, personal_org, user_id, key).await? {
        return Ok(Sent::Proven(CodeState {
            proven: true,
            code_expires_at: None,
            send_after: None,
        }));
    }
    let code = new_code().ok_or_else(|| ApiError::bare(crate::problem::Kind::Internal))?;
    // Argon2id is CPU work: off the async threads.
    let hashed = {
        let code = code.clone();
        tokio::task::spawn_blocking(move || {
            ls_crypto::verifier::hash_bearer_secret(code.as_bytes()).ok()
        })
        .await
        .ok()
        .flatten()
        .ok_or_else(|| ApiError::bare(crate::problem::Kind::Internal))?
    };
    if let Some(codes) = codes {
        // The store checks the wait and stores the code in one script: two clicks cannot both pass.
        let id = Uuid::now_v7();
        let stored = codes
            .issue_code(user_id, key.bytes(), id, &hashed, RULES)
            .await
            .map_err(unavailable)?;
        let state = state_shared(db, codes, personal_org, user_id, key).await?;
        return Ok(if stored {
            Sent::Mail(Box::new(mail(&to, &code, id)), state)
        } else {
            Sent::TooSoon(state)
        });
    }
    let outcome = db
        .with_org(personal_org, move |c| {
            Box::pin(async move {
                // One user's sends in turn, so two clicks cannot both pass the wait.
                sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind(format!("email-code:{user_id}"))
                    .execute(&mut *c)
                    .await?;
                let before = state_in(c, user_id, key).await?;
                if before.proven && !again {
                    return Ok::<_, ApiError>(None);
                }
                if before.send_after.is_some() {
                    return Ok(Some(Err(before)));
                }
                sql::query(
                    "UPDATE email_codes SET spent_at = now() \
                     WHERE user_id = $1 AND sign_in = $2 AND spent_at IS NULL",
                )
                .bind(user_id)
                .bind(key.bytes())
                .execute(&mut *c)
                .await?;
                let id: Uuid = sql::query_scalar(
                    "INSERT INTO email_codes (org_id, user_id, sign_in, code_hash, expires_at) \
                     VALUES ($1, $2, $3, $4, now() + $5) RETURNING id",
                )
                .bind(personal_org)
                .bind(user_id)
                .bind(key.bytes())
                .bind(&hashed)
                .bind(CODE_LIFE)
                .fetch_one(&mut *c)
                .await?;
                Ok(Some(Ok((id, state_in(c, user_id, key).await?))))
            })
        })
        .await?;
    Ok(match outcome {
        None => Sent::Proven(CodeState {
            proven: true,
            code_expires_at: None,
            send_after: None,
        }),
        Some(Err(state)) => Sent::TooSoon(state),
        Some(Ok((id, state))) => Sent::Mail(Box::new(mail(&to, &code, id)), state),
    })
}

/// What entering a code did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// Right: the sign-in is proven.
    Proven,
    /// Wrong, with this many tries left on the code.
    Wrong { tries_left: i16 },
    /// Wrong, and that was the code's last try: it no longer works.
    UsedUp,
    /// No code can be entered: none was sent, it expired, or its tries are used up.
    NoLiveCode,
}

/// Check `code` against the sign-in's live code, counting a wrong try.
pub async fn check(
    db: &Database,
    codes: Option<&RedisSessions>,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
    code: Zeroizing<String>,
) -> Result<Checked, ApiError> {
    if let Some(codes) = codes {
        return check_shared(db, codes, personal_org, user_id, key, code).await;
    }
    let live: Option<(Uuid, String, i16)> = db
        .with_org(personal_org, move |c| {
            Box::pin(async move {
                let row = sql::query_as(
                    "SELECT id, code_hash, tries FROM email_codes \
                     WHERE user_id = $1 AND sign_in = $2 AND spent_at IS NULL AND tries < $3 \
                       AND expires_at > now() \
                     ORDER BY sent_at DESC LIMIT 1",
                )
                .bind(user_id)
                .bind(key.bytes())
                .bind(MAX_TRIES)
                .fetch_optional(c)
                .await?;
                Ok::<_, ApiError>(row)
            })
        })
        .await?;
    let Some((id, phc, _)) = live else {
        return Ok(Checked::NoLiveCode);
    };
    let right = tokio::task::spawn_blocking(move || {
        ls_crypto::verifier::verify_bearer_secret(code.as_bytes(), &phc)
    })
    .await
    .unwrap_or(false);
    let life = key.proven_life();
    db.with_org(personal_org, move |c| {
        Box::pin(async move {
            if right {
                // Spent only if nobody spent it in between: one code proves once.
                let spent = sql::query(
                    "UPDATE email_codes SET spent_at = now() \
                     WHERE id = $1 AND spent_at IS NULL AND tries < $2",
                )
                .bind(id)
                .bind(MAX_TRIES)
                .execute(&mut *c)
                .await?
                .rows_affected();
                if spent == 0 {
                    return Ok(Checked::NoLiveCode);
                }
                prove_in(c, personal_org, user_id, key, life).await?;
                return Ok(Checked::Proven);
            }
            let tries: Option<i16> = sql::query_scalar(
                "UPDATE email_codes SET tries = tries + 1 \
                 WHERE id = $1 AND spent_at IS NULL RETURNING tries",
            )
            .bind(id)
            .fetch_optional(&mut *c)
            .await?;
            Ok::<_, ApiError>(match tries {
                Some(t) if t < MAX_TRIES => Checked::Wrong {
                    tries_left: MAX_TRIES - t,
                },
                Some(_) => Checked::UsedUp,
                None => Checked::NoLiveCode,
            })
        })
    })
    .await
}

async fn prove_in(
    c: &mut PgConnection,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
    life: Duration,
) -> sql::Result<()> {
    sql::query(
        "INSERT INTO proven_sign_ins (org_id, user_id, sign_in, expires_at) \
         VALUES ($1, $2, $3, now() + $4) \
         ON CONFLICT (user_id, sign_in) \
         DO UPDATE SET proven_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(personal_org)
    .bind(user_id)
    .bind(key.bytes())
    .bind(life)
    .execute(c)
    .await?;
    Ok(())
}

/// [`check`] against the shared store: the try is taken before the code is checked, so parallel
/// guesses share the limit; a right code is spent once, and the proof goes to Postgres.
async fn check_shared(
    db: &Database,
    codes: &RedisSessions,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
    code: Zeroizing<String>,
) -> Result<Checked, ApiError> {
    let Some(t) = codes
        .take_code_try(user_id, key.bytes(), RULES)
        .await
        .map_err(unavailable)?
    else {
        return Ok(Checked::NoLiveCode);
    };
    let phc = t.phc.clone();
    let right = tokio::task::spawn_blocking(move || {
        ls_crypto::verifier::verify_bearer_secret(code.as_bytes(), &phc)
    })
    .await
    .unwrap_or(false);
    if !right {
        let used = i16::try_from(t.used).unwrap_or(MAX_TRIES);
        return Ok(if used < MAX_TRIES {
            Checked::Wrong {
                tries_left: MAX_TRIES - used,
            }
        } else {
            Checked::UsedUp
        });
    }
    // Proven first, then the code spent: the two stores share no transaction, and a failure in
    // between must not leave a right code spent and the sign-in unproven. Proving is an upsert, so
    // two right entries at once prove the same sign-in.
    let life = key.proven_life();
    db.with_org(personal_org, move |c| {
        Box::pin(
            async move { Ok::<_, ApiError>(prove_in(c, personal_org, user_id, key, life).await?) },
        )
    })
    .await?;
    // Spent by another entry meanwhile: the code has stopped working either way.
    codes
        .spend_code(user_id, key.bytes(), &t)
        .await
        .map_err(unavailable)?;
    Ok(Checked::Proven)
}

/// Whether `key` entered a right code within `within` (and is still proven), read in the user's personal org.
pub async fn proven_within(
    db: &Database,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
    within: Duration,
) -> Result<bool, ApiError> {
    db.with_org(personal_org, move |c| {
        Box::pin(async move {
            let fresh: bool = sql::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM proven_sign_ins \
                 WHERE user_id = $1 AND sign_in = $2 AND expires_at > now() AND proven_at > now() - $3)",
            )
            .bind(user_id)
            .bind(key.bytes())
            .bind(within)
            .fetch_one(c)
            .await?;
            Ok(fresh)
        })
    })
    .await
}

/// A step-up: `Ok` when this sign-in entered a code in the last [`STEP_UP_WITHIN`], otherwise `403`
/// step-up-required, which the console answers by sending a code (`POST /v1/me/sign-in-code/step-up`), asking for
/// it and trying again. A Locksmith that cannot send email cannot ask, so it does not (as a workspace cannot require
/// a code there either). An account with no email address is refused (`403`): no code can reach it.
pub async fn require_step_up(
    state: &crate::app::AppState,
    s: &crate::auth::HumanSession,
) -> Result<(), ApiError> {
    if state.mailer().is_none() {
        return Ok(());
    }
    if s.email.is_none() {
        // No address to send the code to: say so, instead of asking for a code that cannot come.
        return Err(ApiError::new(
            crate::problem::Kind::Forbidden,
            "This change needs a code sent to your email address, and this account has none. Sign in with an account that has an email address.",
        ));
    }
    if proven_within(state.db(), s.org_id, s.user_id, s.sign_in, STEP_UP_WITHIN).await? {
        return Ok(());
    }
    Err(ApiError::step_up_required())
}

/// End a proven sign-in (sign-out). Nothing happens when it was not proven.
pub async fn end(
    db: &Database,
    personal_org: Uuid,
    user_id: Uuid,
    key: SignInKey,
) -> Result<(), ApiError> {
    db.with_org(personal_org, move |c| {
        Box::pin(async move {
            sql::query(
                "UPDATE proven_sign_ins SET expires_at = now() \
                 WHERE user_id = $1 AND sign_in = $2 AND expires_at > now()",
            )
            .bind(user_id)
            .bind(key.bytes())
            .execute(c)
            .await?;
            Ok(())
        })
    })
    .await
}

/// Whether `user_id` holds a live sign-in pass for the workspace `org_id`.
pub async fn has_pass(db: &Database, org_id: Uuid, user_id: Uuid) -> Result<bool, ApiError> {
    db.with_org(org_id, move |c| {
        Box::pin(async move {
            // A pass counts only while its giver could still give it: an admin removed or demoted since, or a
            // member made an owner since (only owners pass an owner), ends it.
            let live: bool = sql::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM sign_in_passes p \
                 JOIN memberships m ON m.org_id = p.org_id AND m.user_id = p.user_id \
                 JOIN memberships k ON k.org_id = p.org_id AND k.user_id = p.given_by \
                 WHERE p.org_id = $1 AND p.user_id = $2 AND p.expires_at > now() \
                 AND (k.role = 'owner' OR (k.role = 'admin' AND m.role <> 'owner')))",
            )
            .bind(org_id)
            .bind(user_id)
            .fetch_one(c)
            .await?;
            Ok(live)
        })
    })
    .await
}

/// Record a pass for `member`, given by `by`, inside the caller's transaction (bound to `org_id`). Returns when it
/// ends.
pub async fn give_pass(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
    member: Uuid,
) -> sql::Result<OffsetDateTime> {
    sql::query_scalar(
        "INSERT INTO sign_in_passes (org_id, user_id, given_by, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING expires_at",
    )
    .bind(org_id)
    .bind(member)
    .bind(by)
    .bind(PASS_LIFE.as_seconds_f64())
    .fetch_one(c)
    .await
}

/// How long one person may not both choose a member's password (a reset link they made) and let the member skip
/// the code (a sign-in pass they gave). A password set through a link stays until the member changes it, and a pass
/// leaves a proven sign-in behind, so this is much longer than either lasts.
pub const TAKEOVER_WINDOW_DAYS: i32 = 30;

/// Hold, until the caller's transaction ends, the lock that makes the reset-link and sign-in-pass checks for one
/// member run one at a time: two requests at the same moment can not both find "nothing recent".
pub async fn lock_member(c: &mut PgConnection, org_id: Uuid, member: Uuid) -> sql::Result<()> {
    sql::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text || ':' || $2::text, 7))")
        .bind(org_id)
        .bind(member)
        .execute(c)
        .await
        .map(|_| ())
}

/// Whether `by` made `member` a password reset link that was made or used in the last [`TAKEOVER_WINDOW_DAYS`],
/// inside the caller's transaction (bound to `org_id`). A used link counts from its use: that is when the password
/// became one `by` may know.
pub async fn made_reset_recently(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
    member: Uuid,
) -> sql::Result<bool> {
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM password_resets WHERE org_id = $1 AND user_id = $2 AND made_by = $3 \
         AND COALESCE(used_at, created_at) > now() - make_interval(days => $4))",
    )
    .bind(org_id)
    .bind(member)
    .bind(by)
    .bind(TAKEOVER_WINDOW_DAYS)
    .fetch_one(c)
    .await
}

/// Whether `by` gave `member` a sign-in pass in the last [`TAKEOVER_WINDOW_DAYS`], inside the caller's transaction
/// (bound to `org_id`).
pub async fn gave_pass_recently(
    c: &mut PgConnection,
    org_id: Uuid,
    by: Uuid,
    member: Uuid,
) -> sql::Result<bool> {
    sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sign_in_passes WHERE org_id = $1 AND user_id = $2 AND given_by = $3 \
         AND given_at > now() - make_interval(days => $4))",
    )
    .bind(org_id)
    .bind(member)
    .bind(by)
    .bind(TAKEOVER_WINDOW_DAYS)
    .fetch_one(c)
    .await
}

const PASS_FOOTER: &str = "Locksmith sent this because an owner or admin of your workspace gave you a sign-in pass. \
                           If you did not ask for one, tell your workspace owner.";

/// The email that tells a member they were given a sign-in pass.
pub fn pass_mail(to: &str, member: Uuid) -> OutboundMail {
    let hours = PASS_LIFE.whole_hours();
    let title = "You can sign in without a code".to_owned();
    let body = format!(
        "An owner or admin of your Locksmith workspace let you sign in to it without an email code for the next \
         {hours} hours."
    );
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product: "Sign-in pass".to_owned(),
        icon: None,
        tone: Tone::Brand,
        title: title.clone(),
        body: body.clone(),
        rows: Vec::new(),
        href: None,
        footer: PASS_FOOTER.to_owned(),
    });
    let text = format!("Locksmith · Sign-in pass\n\n{title}\n\n{body}\n\n--\n{PASS_FOOTER}\n");
    OutboundMail {
        to: to.to_owned(),
        subject: title,
        html,
        text,
        idempotency_key: format!("sign-in-pass-{member}-{}", Uuid::now_v7()),
        inline: email::inline_images(),
    }
}

const FOOTER: &str = "Locksmith sent this because someone signed in with your account or changed a setting \
                      that needs a code. If it was not you, change your password and tell your workspace admin.";

/// The email with the code, in the branded template.
fn mail(to: &str, code: &str, id: Uuid) -> OutboundMail {
    let minutes = CODE_LIFE.whole_minutes();
    // The same code finishes a sign-in and confirms a change that needs one (turning codes on): the
    // words fit both.
    let title = "Your Locksmith code".to_owned();
    let body =
        format!("Enter {code} in Locksmith to confirm it is you. It works for {minutes} minutes.");
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product: "Security code".to_owned(),
        icon: None,
        tone: Tone::Brand,
        title: title.clone(),
        body: body.clone(),
        rows: vec![("Code".to_owned(), code.to_owned())],
        href: None,
        footer: FOOTER.to_owned(),
    });
    let text = format!("Locksmith · Security code\n\n{title}\n\n{body}\n\n--\n{FOOTER}\n");
    OutboundMail {
        to: to.to_owned(),
        subject: "Your Locksmith code".to_owned(),
        html,
        text,
        idempotency_key: format!("email-code-{id}"),
        inline: email::inline_images(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::human::LoginProvider;

    fn identity(session: Option<&str>) -> HumanIdentity {
        HumanIdentity {
            issuer: "https://issuer.test".into(),
            subject: "alice".into(),
            email: Some("alice@acme.test".into()),
            email_verified: true,
            client_id: None,
            auth_time: None,
            login_provider: LoginProvider::Password,
            session: session.map(str::to_owned),
        }
    }

    #[test]
    fn codes_are_six_digits() {
        for _ in 0..200 {
            let c = new_code().unwrap();
            assert_eq!(c.len(), 6);
            assert!(c.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn entered_codes_are_normalised() {
        assert_eq!(normalise(" 123 456 ").unwrap().as_str(), "123456");
        assert_eq!(normalise("123-456").unwrap().as_str(), "123456");
        assert!(normalise("12345").is_none());
        assert!(normalise("1234567").is_none());
        assert!(normalise("12345a").is_none());
        assert!(normalise("١٢٣٤٥٦").is_none(), "ASCII digits only");
    }

    #[test]
    fn a_new_sign_in_is_a_new_key() {
        let a = SignInKey::of(&identity(Some("sid:1")));
        assert_eq!(a, SignInKey::of(&identity(Some("sid:1"))));
        assert_ne!(a, SignInKey::of(&identity(Some("sid:2"))));
        assert_ne!(a, SignInKey::of(&identity(None)));
        assert_eq!(
            SignInKey::of(&identity(None)).proven_life(),
            PROVEN_LIFE_UNMARKED
        );
    }

    #[test]
    fn the_hint_shows_one_letter_and_the_domain() {
        assert_eq!(email_hint("tomer@acme.test"), "t•••@acme.test");
        assert_eq!(email_hint("nope"), "•••");
    }

    #[test]
    fn the_email_carries_the_code_and_no_link() {
        let m = mail("alice@acme.test", "042917", Uuid::nil());
        // The subject shows in lock-screen and inbox previews, so the code stays out of it.
        assert_eq!(m.subject, "Your Locksmith code");
        assert!(m.html.contains("042917"));
        assert!(m.text.contains("042917"));
        assert!(
            !m.text.contains("http"),
            "a code email has no link to click"
        );
    }
}
