//! Console sessions: what the API keeps for a browser signed in with a cookie (design
//! `console-sessions-bff-redis`, locksmith-roadmap). The browser holds only a random session id
//! in an `HttpOnly` cookie; the API keeps the rest here, with the short-lived OAuth state of a
//! sign-in in progress.
//!
//! Two backends: [`MemorySessions`] for a single process (a self-hosted install, tests) and
//! [`RedisSessions`] for many (the cloud API on Lambda). What a session holds is opaque here (the
//! API's own payload: tokens, the 2FA proof); this module keeps it sealed, expires it and makes
//! sure two writers cannot clobber each other.
//!
//! Every loss fails safe: an entry that is gone, expired, evicted or fails its seal check reads
//! as absent, which means signing in again, never a wider permission.

mod memory;
mod redis_backend;
pub mod web;

use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use time::OffsetDateTime;
use uuid::Uuid;

pub use ls_redis::Unavailable;
pub use memory::MemorySessions;
pub use redis_backend::{CodeRules, CodeTry, CodeWait, RedisSessions};

/// A session ends after this long without a request. Proposed in the design; still open for the
/// owner.
pub const IDLE: Duration = Duration::from_secs(12 * 60 * 60);
/// A session ends this long after sign-in, however active. Proposed in the design; still open for
/// the owner.
pub const ABSOLUTE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A sign-in must come back from the issuer within this long.
pub const OAUTH_TTL: Duration = Duration::from_secs(10 * 60);

/// Characters in a session id: 32 random bytes, base64url without padding.
const ID_LEN: usize = 43;

/// The cookie's value: 32 random bytes from the OS. No `Debug`, `Display` or `Clone`: whoever has
/// it is signed in.
pub struct SessionId(SecretString);

impl SessionId {
    /// A new random id. `None` when the random source fails.
    fn new() -> Option<Self> {
        use base64::Engine as _;
        let random = ls_crypto::SecretKey32::random().ok()?;
        Some(Self(SecretString::from(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random.expose()),
        )))
    }

    /// The id a cookie carries, if it has the shape of one.
    pub fn from_cookie(value: &str) -> Option<Self> {
        let ok = value.len() == ID_LEN
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        ok.then(|| Self(SecretString::from(value.to_owned())))
    }

    /// The value to put in the `Set-Cookie` header.
    pub fn cookie_value(&self) -> &str {
        self.0.expose_secret()
    }
}

/// A live session, as read by [`SessionStore::touch`]. Hand it back to
/// [`SessionStore::update`] or [`SessionStore::rotate`]: they change it only if nobody else did
/// since it was read.
pub struct Session {
    pub user_id: Uuid,
    /// What the API keeps for this session (sealed at rest).
    pub payload: ls_crypto::SecretBytes,
    /// The absolute end, fixed at sign-in.
    pub ends_at: OffsetDateTime,
    /// What the store compares on a change: the stored value (Redis) or a version (memory).
    stamp: Vec<u8>,
}

/// A live session as [`SessionStore::list`] finds it, without the cookie that opens it.
pub struct Live {
    /// Names the session to [`SessionStore::end_listed`]. It cannot be turned into the cookie.
    pub handle: String,
    pub payload: ls_crypto::SecretBytes,
    /// When it was last used; `None` when only its absolute end tells how long it has left.
    pub last_used: Option<OffsetDateTime>,
}

/// Where console sessions and sign-ins in progress are kept. Every method fails closed: when the
/// store cannot answer, [`Unavailable`], and the caller refuses the request.
#[async_trait::async_trait]
pub trait SessionStore: Send + Sync {
    /// A new session for `user_id`, ending [`ABSOLUTE`] from `now` (or [`IDLE`] after its last
    /// use). Never overwrites another session.
    async fn create(
        &self,
        user_id: Uuid,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<SessionId, Unavailable>;

    /// The session, if it is live, with its idle time started again.
    async fn touch(
        &self,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, Unavailable>;

    /// Replaces the session's payload (a refreshed token), keeping its id. `false` when the
    /// session changed or ended since `old` was read.
    async fn update(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable>;

    /// Moves the session to a new id with a new payload and ends the old id, in one step (after
    /// the 2FA code: no fixation). `None` when the session changed or ended since `old` was read.
    async fn rotate(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SessionId>, Unavailable>;

    /// Ends one session (sign out).
    async fn end(&self, id: &SessionId) -> Result<(), Unavailable>;

    /// The live sessions of `user_id`. Reading one is not a use: its idle time goes on.
    async fn list(&self, user_id: Uuid, now: OffsetDateTime) -> Result<Vec<Live>, Unavailable>;

    /// How [`SessionStore::list`] names the session `id`.
    fn handle(&self, id: &SessionId) -> String;

    /// Ends a session of `user_id` that [`SessionStore::list`] found. Nothing happens when it is over, or not theirs.
    async fn end_listed(&self, user_id: Uuid, handle: &str) -> Result<(), Unavailable>;

    /// Ends every session of `user_id` (sign out everywhere); returns how many were live.
    async fn end_all(&self, user_id: Uuid) -> Result<usize, Unavailable>;

    /// Keeps a sign-in in progress under its OAuth `state` for [`OAUTH_TTL`]. `false` if that
    /// state is already taken.
    async fn put_sign_in(
        &self,
        state: &str,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable>;

    /// The sign-in kept under `state`, removed as it is read: a state works once.
    async fn take_sign_in(
        &self,
        state: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ls_crypto::SecretBytes>, Unavailable>;
}

/// How long an entry may stay before its next use: [`IDLE`], never past `ends_at`. Zero when it
/// is over.
fn ttl(now: OffsetDateTime, ends_at: OffsetDateTime) -> Duration {
    let left = (ends_at - now).max(time::Duration::ZERO);
    IDLE.min(left.try_into().unwrap_or(Duration::ZERO))
}

/// When a session with `left` before it goes idle was last used: [`IDLE`] before that. `None` when its absolute end cut
/// the time short, so `left` says nothing about its last use.
fn last_used(
    now: OffsetDateTime,
    left: Duration,
    ends_at: OffsetDateTime,
) -> Option<OffsetDateTime> {
    let idle_at = now + left;
    // A store counts in milliseconds and its clock may differ a little: within a second is the end itself.
    (ends_at - idle_at > time::Duration::seconds(1)).then(|| (idle_at - IDLE).min(now))
}

#[cfg(test)]
mod tests;
