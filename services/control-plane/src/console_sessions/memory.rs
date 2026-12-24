//! Console sessions in this process's memory: a single-process API (self-hosted, tests). Lost on
//! restart, which only means signing in again.

use std::collections::HashMap;
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    ABSOLUTE, Live, OAUTH_TTL, Session, SessionId, SessionStore, Unavailable, last_used, ttl,
};

fn digest(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

struct Entry {
    user_id: Uuid,
    payload: Zeroizing<Vec<u8>>,
    ends_at: OffsetDateTime,
    idle_until: OffsetDateTime,
    version: u64,
}

#[derive(Default)]
struct State {
    /// Keyed by the SHA-256 of the session id or state: the id itself is not kept.
    sessions: HashMap<[u8; 32], Entry>,
    sign_ins: HashMap<[u8; 32], (Zeroizing<Vec<u8>>, OffsetDateTime)>,
    version: u64,
}

impl State {
    /// Drops what has expired, so the maps stay as small as the live sessions.
    fn prune(&mut self, now: OffsetDateTime) {
        self.sessions.retain(|_, e| e.idle_until > now);
        self.sign_ins.retain(|_, (_, until)| *until > now);
    }

    fn insert(
        &mut self,
        user_id: Uuid,
        payload: &[u8],
        ends_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<SessionId, Unavailable> {
        let id = SessionId::new().ok_or(Unavailable)?;
        let key = digest(id.cookie_value());
        if self.sessions.contains_key(&key) {
            return Err(Unavailable);
        }
        self.version += 1;
        self.sessions.insert(
            key,
            Entry {
                user_id,
                payload: Zeroizing::new(payload.to_vec()),
                ends_at,
                idle_until: now + ttl(now, ends_at),
                version: self.version,
            },
        );
        Ok(id)
    }

    /// The live entry under `id` whose version is `old`'s.
    fn current(
        &mut self,
        id: &SessionId,
        old: &Session,
        now: OffsetDateTime,
    ) -> Option<&mut Entry> {
        let key = digest(id.cookie_value());
        self.sessions
            .get_mut(&key)
            .filter(|e| e.idle_until > now && e.version.to_be_bytes().as_slice() == old.stamp)
    }
}

/// Sessions in this process's memory.
#[derive(Default)]
pub struct MemorySessions(Mutex<State>);

impl MemorySessions {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl SessionStore for MemorySessions {
    async fn create(
        &self,
        user_id: Uuid,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<SessionId, Unavailable> {
        let mut s = self.state();
        s.prune(now);
        s.insert(user_id, payload, now + ABSOLUTE, now)
    }

    async fn touch(
        &self,
        id: &SessionId,
        now: OffsetDateTime,
    ) -> Result<Option<Session>, Unavailable> {
        let mut s = self.state();
        let key = digest(id.cookie_value());
        let Some(e) = s.sessions.get_mut(&key) else {
            return Ok(None);
        };
        if e.idle_until <= now {
            s.sessions.remove(&key);
            return Ok(None);
        }
        e.idle_until = now + ttl(now, e.ends_at);
        Ok(Some(Session {
            user_id: e.user_id,
            payload: ls_crypto::SecretBytes::new(e.payload.to_vec()),
            ends_at: e.ends_at,
            stamp: e.version.to_be_bytes().to_vec(),
        }))
    }

    async fn update(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        let mut s = self.state();
        s.version += 1;
        let version = s.version;
        let Some(e) = s.current(id, old, now) else {
            return Ok(false);
        };
        e.payload = Zeroizing::new(payload.to_vec());
        e.idle_until = now + ttl(now, e.ends_at);
        e.version = version;
        Ok(true)
    }

    async fn rotate(
        &self,
        id: &SessionId,
        old: &Session,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<SessionId>, Unavailable> {
        let mut s = self.state();
        let Some(e) = s.current(id, old, now) else {
            return Ok(None);
        };
        let (user_id, ends_at) = (e.user_id, e.ends_at);
        let new = s.insert(user_id, payload, ends_at, now)?;
        s.sessions.remove(&digest(id.cookie_value()));
        Ok(Some(new))
    }

    async fn end(&self, id: &SessionId) -> Result<(), Unavailable> {
        self.state().sessions.remove(&digest(id.cookie_value()));
        Ok(())
    }

    async fn list(&self, user_id: Uuid, now: OffsetDateTime) -> Result<Vec<Live>, Unavailable> {
        Ok(self
            .state()
            .sessions
            .iter()
            .filter(|(_, e)| e.user_id == user_id && e.idle_until > now)
            .map(|(key, e)| Live {
                handle: hex::encode(key),
                payload: ls_crypto::SecretBytes::new(e.payload.to_vec()),
                last_used: last_used(
                    now,
                    (e.idle_until - now).try_into().unwrap_or_default(),
                    e.ends_at,
                ),
            })
            .collect())
    }

    fn handle(&self, id: &SessionId) -> String {
        hex::encode(digest(id.cookie_value()))
    }

    async fn end_listed(&self, user_id: Uuid, handle: &str) -> Result<(), Unavailable> {
        self.state()
            .sessions
            .retain(|key, e| e.user_id != user_id || hex::encode(key) != handle);
        Ok(())
    }

    async fn end_all(&self, user_id: Uuid) -> Result<usize, Unavailable> {
        let mut s = self.state();
        let before = s.sessions.len();
        s.sessions.retain(|_, e| e.user_id != user_id);
        Ok(before - s.sessions.len())
    }

    async fn put_sign_in(
        &self,
        state: &str,
        payload: &[u8],
        now: OffsetDateTime,
    ) -> Result<bool, Unavailable> {
        let mut s = self.state();
        s.prune(now);
        let key = digest(state);
        if s.sign_ins.contains_key(&key) {
            return Ok(false);
        }
        s.sign_ins
            .insert(key, (Zeroizing::new(payload.to_vec()), now + OAUTH_TTL));
        Ok(true)
    }

    async fn take_sign_in(
        &self,
        state: &str,
        now: OffsetDateTime,
    ) -> Result<Option<ls_crypto::SecretBytes>, Unavailable> {
        let taken = self.state().sign_ins.remove(&digest(state));
        Ok(taken
            .filter(|(_, until)| *until > now)
            .map(|(p, _)| ls_crypto::SecretBytes::new(p.to_vec())))
    }
}
