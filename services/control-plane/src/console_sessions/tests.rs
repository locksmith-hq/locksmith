//! Console sessions: the same contract on both backends, and what only the shared store must hold
//! (no readable key or value, environments apart, safe under eviction) against a real `valkey:8`
//! (testcontainers, needs Docker).

use std::time::Duration as StdDuration;

use ls_redis::redis;
use secrecy::SecretString;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use time::Duration;

use super::*;

const U: Uuid = Uuid::from_u128(1);
const V: Uuid = Uuid::from_u128(2);
/// 32 bytes, base64 (test only).
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const OTHER_KEY: &str = "ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoM=";

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// What every backend must do.
async fn contract(s: &dyn SessionStore) {
    let t = now();
    let id = s.create(U, b"first", t).await.unwrap();
    let read = s.touch(&id, t).await.unwrap().expect("live");
    assert_eq!(read.user_id, U);
    assert_eq!(read.payload.expose(), b"first");
    assert_eq!(
        read.ends_at.unix_timestamp(),
        (t + ABSOLUTE).unix_timestamp()
    );

    // An id that was never issued, or not shaped like one, is nobody's session.
    let stranger = SessionId::new().unwrap();
    assert!(s.touch(&stranger, t).await.unwrap().is_none());
    assert!(SessionId::from_cookie("short").is_none());
    assert!(SessionId::from_cookie(&"a".repeat(42)).is_none());
    assert!(SessionId::from_cookie(&format!("{}=", "a".repeat(42))).is_none());
    assert!(SessionId::from_cookie(id.cookie_value()).is_some());

    // Update in place, then a writer holding the old read loses.
    assert!(s.update(&id, &read, b"second", t).await.unwrap());
    assert!(!s.update(&id, &read, b"stale", t).await.unwrap());
    let read = s.touch(&id, t).await.unwrap().unwrap();
    assert_eq!(read.payload.expose(), b"second");

    // Rotation: a new id, the old one ends, the end and user stay.
    let new = s.rotate(&id, &read, b"proven", t).await.unwrap().unwrap();
    assert_ne!(new.cookie_value(), id.cookie_value());
    assert!(s.touch(&id, t).await.unwrap().is_none(), "old id ended");
    let after = s.touch(&new, t).await.unwrap().unwrap();
    assert_eq!(after.payload.expose(), b"proven");
    assert_eq!(
        after.ends_at.unix_timestamp(),
        read.ends_at.unix_timestamp()
    );
    assert!(
        s.rotate(&id, &read, b"again", t).await.unwrap().is_none(),
        "a read rotates once"
    );

    // Sign out, and sign out everywhere.
    s.end(&new).await.unwrap();
    assert!(s.touch(&new, t).await.unwrap().is_none());
    let a = s.create(U, b"a", t).await.unwrap();
    let b = s.create(U, b"b", t).await.unwrap();
    let other = s.create(V, b"v", t).await.unwrap();

    // The list has the user's own live sessions, what each keeps and when it was used, and reading it is not a use.
    let listed = s.list(U, t + Duration::hours(1)).await.unwrap();
    let mut kept: Vec<_> = listed.iter().map(|l| l.payload.expose().to_vec()).collect();
    kept.sort();
    assert_eq!(kept, [b"a", b"b"]);
    let of_a = listed.iter().find(|l| l.handle == s.handle(&a)).unwrap();
    assert_eq!(of_a.payload.expose(), b"a");
    assert!(!of_a.handle.contains(a.cookie_value()));
    // Ending one by its handle ends that one only, and only for its own user.
    s.end_listed(V, &s.handle(&a)).await.unwrap();
    assert!(s.touch(&a, t).await.unwrap().is_some(), "not V's to end");
    let gone = s.create(U, b"c", t).await.unwrap();
    s.end_listed(U, &s.handle(&gone)).await.unwrap();
    s.end_listed(U, &s.handle(&gone)).await.unwrap();
    assert!(s.touch(&gone, t).await.unwrap().is_none());
    assert_eq!(s.list(U, t).await.unwrap().len(), 2);
    assert_eq!(s.list(Uuid::from_u128(9), t).await.unwrap().len(), 0);

    assert_eq!(s.end_all(U).await.unwrap(), 2);
    assert!(s.touch(&a, t).await.unwrap().is_none());
    assert!(s.touch(&b, t).await.unwrap().is_none());
    assert!(
        s.touch(&other, t).await.unwrap().is_some(),
        "another user's session stays"
    );

    // A sign-in state works once, and is never overwritten.
    assert!(s.put_sign_in("state-1", b"pkce", t).await.unwrap());
    assert!(!s.put_sign_in("state-1", b"other", t).await.unwrap());
    assert_eq!(
        s.take_sign_in("state-1", t)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        b"pkce"
    );
    assert!(s.take_sign_in("state-1", t).await.unwrap().is_none());
}

#[tokio::test]
async fn memory_keeps_the_contract() {
    contract(&MemorySessions::default()).await;
}

#[tokio::test]
async fn the_list_says_when_a_session_was_last_used() {
    let s = MemorySessions::default();
    let t = now();
    let id = s.create(U, b"x", t).await.unwrap();
    let used = t + Duration::hours(3);
    s.touch(&id, used).await.unwrap().unwrap();
    let l = s.list(U, used + Duration::hours(2)).await.unwrap();
    assert_eq!(l[0].last_used, Some(used));
    // Over once idle too long, though nothing has removed it yet.
    let l = s.list(U, used + Duration::hours(12)).await.unwrap();
    assert!(l.is_empty());
    // In its last hours the absolute end, not the last use, sets the time left.
    assert_eq!(
        last_used(t, StdDuration::from_secs(60), t + Duration::seconds(60)),
        None
    );
}

#[tokio::test]
async fn memory_ends_a_session_at_its_idle_time_and_its_end() {
    let s = MemorySessions::default();
    let t = now();
    let id = s.create(U, b"x", t).await.unwrap();
    // Used just before its idle time runs out: it goes on.
    let later = t + Duration::hours(11);
    assert!(s.touch(&id, later).await.unwrap().is_some());
    assert!(
        s.touch(&id, later + Duration::hours(13))
            .await
            .unwrap()
            .is_none()
    );
    // Used every few hours: it still ends at its absolute end.
    let id = s.create(U, b"x", t).await.unwrap();
    let mut at = t;
    while at < t + ABSOLUTE - Duration::hours(6) {
        at += Duration::hours(6);
        assert!(s.touch(&id, at).await.unwrap().is_some());
    }
    assert!(s.touch(&id, t + ABSOLUTE).await.unwrap().is_none());
    // A sign-in left too long is gone.
    s.put_sign_in("st", b"p", t).await.unwrap();
    assert!(
        s.take_sign_in("st", t + Duration::minutes(11))
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_shared_store_refuses_a_weak_key() {
    let url = "redis://127.0.0.1:1";
    let key = SecretString::from(KEY);
    assert!(RedisSessions::new(url, None, ls_redis::Mode::Plain, None, &key).is_ok());
    assert_eq!(
        RedisSessions::new(
            url,
            None,
            ls_redis::Mode::Plain,
            None,
            &SecretString::from("short")
        )
        .err(),
        Some(redis_backend::BadSetting::Key)
    );
    // 32 characters of hex are 16 bytes: too weak.
    assert_eq!(
        RedisSessions::new(
            url,
            None,
            ls_redis::Mode::Plain,
            None,
            &SecretString::from("0123456789abcdef0123456789abcdef")
        )
        .err(),
        Some(redis_backend::BadSetting::Key)
    );
    assert_eq!(
        RedisSessions::new(
            "redis://store.example",
            None,
            ls_redis::Mode::Plain,
            None,
            &key
        )
        .err(),
        Some(redis_backend::BadSetting::Url)
    );
}

#[tokio::test]
async fn an_unreachable_store_fails_closed() {
    let s = RedisSessions::new(
        "redis://127.0.0.1:1",
        None,
        ls_redis::Mode::Plain,
        None,
        &SecretString::from(KEY),
    )
    .unwrap();
    let t = now();
    assert!(s.create(U, b"x", t).await.is_err());
    assert!(s.touch(&SessionId::new().unwrap(), t).await.is_err());
    assert!(s.take_sign_in("st", t).await.is_err());
}

struct Valkey {
    _container: ContainerAsync<GenericImage>,
    port: u16,
    mode: ls_redis::Mode,
}

impl Valkey {
    async fn start() -> Self {
        Self::start_in(ls_redis::Mode::Plain).await
    }

    /// `Mode::Cluster`: a one-node cluster, as ElastiCache Serverless looks to a client.
    async fn start_in(mode: ls_redis::Mode) -> Self {
        let cluster = if mode == ls_redis::Mode::Cluster {
            "yes"
        } else {
            "no"
        };
        let container = GenericImage::new("valkey/valkey", "8-alpine")
            .with_exposed_port(6379.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
            .with_cmd(["valkey-server", "--cluster-enabled", cluster])
            .with_startup_timeout(StdDuration::from_secs(120))
            .start()
            .await
            .expect("start valkey:8 (is Docker running?)");
        let port = container.get_host_port_ipv4(6379.tcp()).await.unwrap();
        let v = Self {
            _container: container,
            port,
            mode,
        };
        if mode == ls_redis::Mode::Cluster {
            let plain =
                ls_redis::Store::new("test", &v.url(), None, ls_redis::Mode::Plain, None).unwrap();
            ls_redis::form_test_cluster(&plain, "localhost", port)
                .await
                .expect("form a one-node cluster");
        }
        v
    }

    fn sessions(&self, key: &str) -> RedisSessions {
        RedisSessions::new(&self.url(), None, self.mode, None, &SecretString::from(key)).unwrap()
    }

    fn url(&self) -> String {
        format!("redis://127.0.0.1:{}", self.port)
    }

    async fn conn(&self) -> ls_redis::Conn {
        ls_redis::Store::new("test", &self.url(), None, self.mode, None)
            .unwrap()
            .connection()
            .await
            .unwrap()
            .1
    }

    async fn keys(&self) -> Vec<String> {
        redis::cmd("KEYS")
            .arg("*")
            .query_async(&mut self.conn().await)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_cluster_spreads_sessions_and_keeps_each_ones_keys_together() {
    let v = Valkey::start_in(ls_redis::Mode::Cluster).await;
    let s = v.sessions(KEY);
    let mut c = v.conn().await;
    let mut slot = async |k: &str| -> u16 {
        redis::cmd("CLUSTER")
            .arg("KEYSLOT")
            .arg(k)
            .query_async(&mut c)
            .await
            .unwrap()
    };
    let mut slots = std::collections::HashSet::new();
    for _ in 0..8 {
        let m = s.session_member(&SessionId::new().unwrap());
        let here = slot(&s.session_key(&m)).await;
        assert_eq!(
            here,
            slot(&s.revoked_key(&m)).await,
            "a session and its mark"
        );
        slots.insert(here);
    }
    assert!(
        slots.len() > 1,
        "sessions are spread over slots, not one hot slot"
    );
}

#[tokio::test]
async fn signing_out_everywhere_also_ends_a_session_stored_just_after() {
    // A sign-in joins its user's set first and stores the session next; signing out everywhere
    // in between must still end it.
    for mode in [ls_redis::Mode::Plain, ls_redis::Mode::Cluster] {
        let v = Valkey::start_in(mode).await;
        let s = v.sessions(KEY);
        let t = now();
        let mut c = v.conn().await;
        let id = s.create(U, b"x", t).await.unwrap();
        let key = s.session_key(&s.session_member(&id));
        let value: Vec<u8> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
        let _: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(s.end_all(U).await.unwrap(), 0);
        let _: () = redis::cmd("SET")
            .arg(&key)
            .arg(value)
            .query_async(&mut c)
            .await
            .unwrap();
        assert!(s.touch(&id, t).await.unwrap().is_none(), "{mode:?}");
    }
}

#[tokio::test]
async fn valkey_keeps_the_contract() {
    for mode in [ls_redis::Mode::Plain, ls_redis::Mode::Cluster] {
        let v = Valkey::start_in(mode).await;
        contract(&v.sessions(KEY)).await;
    }
}

#[tokio::test]
async fn valkey_holds_no_readable_id_user_or_payload() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    let t = now();
    let id = s.create(U, b"refresh-token-canary", t).await.unwrap();
    s.put_sign_in("state-canary", b"pkce-canary", t)
        .await
        .unwrap();
    let keys = v.keys().await;
    assert_eq!(keys.len(), 3, "{keys:?}");
    let mut c = v.conn().await;
    for k in &keys {
        assert!(k.starts_with("ls:v1:"), "{k}");
        assert!(!k.contains(id.cookie_value()) && !k.contains("state-canary"));
        assert!(!k.contains(&U.to_string()));
        let kind: String = redis::cmd("TYPE").arg(k).query_async(&mut c).await.unwrap();
        if kind == "string" {
            let value: Vec<u8> = redis::cmd("GET").arg(k).query_async(&mut c).await.unwrap();
            for canary in [&b"canary"[..], U.as_bytes(), id.cookie_value().as_bytes()] {
                assert!(!value.windows(canary.len()).any(|w| w == canary), "{k}");
            }
            let ttl: i64 = redis::cmd("PTTL").arg(k).query_async(&mut c).await.unwrap();
            assert!(ttl > 0, "every entry expires: {k}");
        }
    }
}

#[tokio::test]
async fn valkey_keeps_deployments_with_their_own_keys_apart() {
    // Each environment has a store of its own; two that share one anyway stay apart by key.
    let v = Valkey::start().await;
    let (dev, prod) = (v.sessions(KEY), v.sessions(OTHER_KEY));
    let t = now();
    let id = dev.create(U, b"x", t).await.unwrap();
    assert!(prod.touch(&id, t).await.unwrap().is_none());
    assert_eq!(prod.end_all(U).await.unwrap(), 0);
    assert!(dev.touch(&id, t).await.unwrap().is_some());
}

#[tokio::test]
async fn valkey_refuses_an_entry_moved_or_altered() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    let t = now();
    let a = s.create(U, b"user-u", t).await.unwrap();
    let b = s.create(V, b"user-v", t).await.unwrap();
    let mut c = v.conn().await;
    let (ka, kb) = (
        s.session_key(&s.session_member(&a)),
        s.session_key(&s.session_member(&b)),
    );
    // V's session copied under U's key does not open: U's cookie does not become V.
    let vb: Vec<u8> = redis::cmd("GET")
        .arg(&kb)
        .query_async(&mut c)
        .await
        .unwrap();
    let _: () = redis::cmd("SET")
        .arg(&ka)
        .arg(&vb)
        .query_async(&mut c)
        .await
        .unwrap();
    assert!(s.touch(&a, t).await.unwrap().is_none());
    // A later end written in plain text does not open either.
    let mut moved = vb.clone();
    moved[0] = b'9';
    let _: () = redis::cmd("SET")
        .arg(&kb)
        .arg(&moved)
        .query_async(&mut c)
        .await
        .unwrap();
    assert!(s.touch(&b, t).await.unwrap().is_none());
}

#[tokio::test]
async fn valkey_fails_safe_when_entries_are_evicted() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    let t = now();
    let id = s.create(U, b"x", t).await.unwrap();
    let read = s.touch(&id, t).await.unwrap().unwrap();
    s.put_sign_in("st", b"p", t).await.unwrap();
    let _: () = redis::cmd("FLUSHALL")
        .query_async(&mut v.conn().await)
        .await
        .unwrap();
    assert!(s.touch(&id, t).await.unwrap().is_none(), "sign in again");
    assert!(
        !s.update(&id, &read, b"y", t).await.unwrap(),
        "an update does not bring it back"
    );
    assert!(s.rotate(&id, &read, b"y", t).await.unwrap().is_none());
    assert!(
        s.take_sign_in("st", t).await.unwrap().is_none(),
        "start the sign-in again"
    );
    assert!(v.keys().await.is_empty(), "nothing written back");
}

#[tokio::test]
async fn valkey_caps_the_idle_time_at_the_end() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    // Signed in almost a week ago: the key lives only until the end, not another 12 hours.
    let signed_in = now() - ABSOLUTE + Duration::minutes(30);
    let id = s.create(U, b"x", signed_in).await.unwrap();
    assert!(s.touch(&id, now()).await.unwrap().is_some());
    let key = s.session_key(&s.session_member(&id));
    let ttl: i64 = redis::cmd("PTTL")
        .arg(&key)
        .query_async(&mut v.conn().await)
        .await
        .unwrap();
    assert!(ttl <= 30 * 60 * 1000 && ttl > 25 * 60 * 1000, "{ttl}");
    // Past the end, nothing.
    let old = s
        .create(U, b"x", now() - ABSOLUTE - Duration::minutes(1))
        .await;
    assert!(old.is_err() || s.touch(&old.unwrap(), now()).await.unwrap().is_none());
}

#[tokio::test]
async fn valkey_keeps_an_ended_session_dead_when_its_value_is_written_back() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    let t = now();
    let mut c = v.conn().await;
    let saved = |id: &SessionId| s.session_key(&s.session_member(id));
    let get = async |c: &mut ls_redis::Conn, k: &str| -> Vec<u8> {
        redis::cmd("GET").arg(k).query_async(c).await.unwrap()
    };
    let put = async |c: &mut ls_redis::Conn, k: &str, v: &[u8]| {
        let _: () = redis::cmd("SET")
            .arg(k)
            .arg(v)
            .query_async(c)
            .await
            .unwrap();
    };

    // Signed out.
    let a = s.create(U, b"a", t).await.unwrap();
    let ka = saved(&a);
    let va = get(&mut c, &ka).await;
    s.end(&a).await.unwrap();
    put(&mut c, &ka, &va).await;
    assert!(s.touch(&a, t).await.unwrap().is_none());

    // Signed out everywhere.
    let b = s.create(U, b"b", t).await.unwrap();
    let kb = saved(&b);
    let vb = get(&mut c, &kb).await;
    assert_eq!(s.end_all(U).await.unwrap(), 1);
    put(&mut c, &kb, &vb).await;
    assert!(s.touch(&b, t).await.unwrap().is_none());

    // Rotated: the id from before the 2FA code does not come back.
    let d = s.create(U, b"d", t).await.unwrap();
    let kd = saved(&d);
    let vd = get(&mut c, &kd).await;
    let read = s.touch(&d, t).await.unwrap().unwrap();
    let rotated = s.rotate(&d, &read, b"proven", t).await.unwrap().unwrap();
    put(&mut c, &kd, &vd).await;
    assert!(s.touch(&d, t).await.unwrap().is_none());
    assert!(s.touch(&rotated, t).await.unwrap().is_some());
}

#[tokio::test]
async fn valkey_keeps_no_mark_for_an_id_that_was_never_a_session() {
    let v = Valkey::start().await;
    let s = v.sessions(KEY);
    for _ in 0..5 {
        s.end(&SessionId::new().unwrap()).await.unwrap();
    }
    assert_eq!(s.end_all(U).await.unwrap(), 0);
    assert!(v.keys().await.is_empty(), "{:?}", v.keys().await);
}
