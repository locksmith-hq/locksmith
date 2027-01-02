//! The shared short-lived credential store: settings, the sealed entry layout, and the backend
//! against a real `valkey:8` over TLS (testcontainers, needs Docker).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use ls_proxy::aws::sigv4::hex;
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, CopyTargetOptions, GenericImage, ImageExt};
use time::Duration;

use super::*;
use crate::short_lived::{MAX_LIVE_PER_AGENT, ShortLivedStore};

const A: Uuid = Uuid::from_u128(1);
const B: Uuid = Uuid::from_u128(2);
const ORG: Uuid = Uuid::from_u128(3);
const S: Uuid = Uuid::from_u128(4);
const KEY: &str = "0123456789abcdef0123456789abcdef-test-only";
const PASSWORD: &str = "store-password-test-only";

fn lookup(vars: &[(&'static str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<&str, String> = vars.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
    move |k| m.get(k).cloned()
}

#[test]
fn settings_unset_is_none_and_a_store_needs_its_key() {
    assert!(StoreSettings::from_lookup(lookup(&[])).unwrap().is_none());
    let url = "rediss://default:pw@store.example:6379";
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[(ENV_URL, url)])).err(),
        Some(SettingsError::Missing(ENV_KEY))
    );
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[(ENV_URL, url), (ENV_KEY, "short")])).err(),
        Some(SettingsError::Invalid(ENV_KEY))
    );
    let s = StoreSettings::from_lookup(lookup(&[(ENV_URL, url), (ENV_KEY, KEY)]))
        .unwrap()
        .unwrap();
    assert_eq!(
        s.host(),
        "store.example:6379",
        "no user or password in the log form"
    );
}

#[test]
fn a_url_the_store_refuses_names_the_variable() {
    // The rules themselves are tested in ls-redis.
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[
            (ENV_URL, "redis://10.0.0.5:6379"),
            (ENV_KEY, KEY)
        ]))
        .err(),
        Some(SettingsError::Invalid(ENV_URL))
    );
    let url = "rediss://default:pw@store.example:6379";
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[
            (ENV_URL, url),
            (ENV_KEY, KEY),
            (ENV_CLUSTER, "yes")
        ]))
        .err(),
        Some(SettingsError::Invalid(ENV_CLUSTER))
    );
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[
            (ENV_URL, "rediss://store.example:6379/2"),
            (ENV_KEY, KEY),
            (ENV_CLUSTER, "true")
        ]))
        .err(),
        Some(SettingsError::Invalid(ENV_URL)),
        "a cluster has database 0 only"
    );
    let iam = [
        (ENV_URL, "rediss://locksmith-gateway@cache.example:6379"),
        (ENV_KEY, KEY),
        (ENV_IAM_CACHE, "locksmith-dev"),
    ];
    assert_eq!(
        StoreSettings::from_lookup(lookup(&iam)).err(),
        Some(SettingsError::Missing("AWS_REGION"))
    );
    let mut with_region = iam.to_vec();
    with_region.push(("AWS_REGION", "us-east-1"));
    assert!(StoreSettings::from_lookup(lookup(&with_region)).is_ok());
    with_region[0] = (ENV_URL, "rediss://u:pw@cache.example:6379");
    assert_eq!(
        StoreSettings::from_lookup(lookup(&with_region)).err(),
        Some(SettingsError::Invalid(ENV_URL)),
        "IAM signs in without the URL's password"
    );
}

#[test]
fn a_ca_bundle_must_hold_a_certificate() {
    let url = "rediss://default:pw@store.example:6379";
    assert_eq!(
        StoreSettings::from_lookup(lookup(&[
            (ENV_URL, url),
            (ENV_KEY, KEY),
            (ENV_CA_PEM, "not a pem")
        ]))
        .err(),
        Some(SettingsError::Invalid(ENV_CA_PEM))
    );
}

fn backend(url: &str, ca: Option<&str>) -> RedisTokens {
    backend_in(url, ca, false)
}

fn backend_in(url: &str, ca: Option<&str>, cluster: bool) -> RedisTokens {
    let mut vars = vec![(ENV_URL, url), (ENV_KEY, KEY)];
    if let Some(ca) = ca {
        vars.push((ENV_CA_PEM, ca));
    }
    if cluster {
        vars.push((ENV_CLUSTER, "true"));
    }
    RedisTokens::new(&StoreSettings::from_lookup(lookup(&vars)).unwrap().unwrap()).unwrap()
}

#[test]
fn entries_are_sealed_and_keyed_by_an_hmac_not_the_hash() {
    let b = backend("redis://127.0.0.1:1", None);
    let hash = [7u8; 32];
    let id = b.entry_id(&hash);
    assert_eq!(id.len(), 64);
    assert_ne!(id, hex(&hash), "the stored key is not the token's hash");
    let now = OffsetDateTime::now_utc();
    let scope = Scope {
        credential_id: Uuid::from_u128(9),
        agent_id: A,
        org_id: ORG,
        secret_id: S,
        expires_at: now + Duration::minutes(5),
    };
    let sealed = b.seal(&id, &encode(&scope, now));
    let (back, issued) = decode(&b.open(&id, &sealed).unwrap()).unwrap();
    assert_eq!(back, scope, "expiry kept to the nanosecond");
    assert_eq!(issued, millis(now));
    // Moved to another id, altered, or sealed with another key: nothing.
    assert!(b.open(&b.entry_id(&[8u8; 32]), &sealed).is_none());
    let mut altered = sealed.clone();
    altered[50] ^= 1;
    assert!(b.open(&id, &altered).is_none());
    let other = RedisTokens::new(
        &StoreSettings::from_lookup(lookup(&[
            (ENV_URL, "redis://127.0.0.1:1"),
            (ENV_KEY, "another-key-of-at-least-thirty-two-bytes"),
        ]))
        .unwrap()
        .unwrap(),
    )
    .unwrap();
    assert!(
        b.open(&id, &other.seal(&id, &encode(&scope, now)))
            .is_none()
    );
}

#[tokio::test]
async fn an_unreachable_store_fails_closed() {
    // Nothing listens on port 1.
    let store = ShortLivedStore::for_deployment(true)
        .with_backend(Arc::new(backend("redis://127.0.0.1:1", None)));
    let t = OffsetDateTime::now_utc();
    assert_eq!(
        store
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .err(),
        Some(StoreError::Unavailable)
    );
    let fake = format!("{}{}", crate::short_lived::PREFIX, "A".repeat(43));
    assert_eq!(store.resolve(&fake, t).await, Err(StoreError::Unavailable));
}

#[tokio::test]
async fn a_store_that_never_answers_fails_closed_within_the_limit() {
    // Accepts TCP (the kernel's backlog) and never says a word: a blackholed or hung store.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let store = ShortLivedStore::for_deployment(true).with_backend(Arc::new(backend(
        &format!("redis://127.0.0.1:{port}"),
        None,
    )));
    let t = OffsetDateTime::now_utc();
    let fake = format!("{}{}", crate::short_lived::PREFIX, "A".repeat(43));
    let started = std::time::Instant::now();
    assert_eq!(store.resolve(&fake, t).await, Err(StoreError::Unavailable));
    assert!(
        started.elapsed() < OP_TIMEOUT + StdDuration::from_millis(500),
        "refused in {:?}",
        started.elapsed()
    );
    // Calls right after a failed connection fail at once, even several at the same time.
    let started = std::time::Instant::now();
    let (a, b, c) = tokio::join!(
        store.resolve(&fake, t),
        store.resolve(&fake, t),
        store.mint(A, ORG, S, t + Duration::minutes(5), t),
    );
    assert_eq!(a, Err(StoreError::Unavailable));
    assert_eq!(b, Err(StoreError::Unavailable));
    assert_eq!(c.err(), Some(StoreError::Unavailable));
    assert!(
        started.elapsed() < StdDuration::from_millis(200),
        "refused in {:?}",
        started.elapsed()
    );
    drop(silent);
}

/// A throwaway CA and a `localhost` server certificate it signed: (CA PEM, cert PEM, key PEM).
fn tls_material() -> (String, String, String) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    (ca_cert.pem(), cert.pem(), key.serialize_pem())
}

struct Valkey {
    _container: ContainerAsync<GenericImage>,
    port: u16,
    ca: String,
    cluster: bool,
}

impl Valkey {
    /// `valkey:8` with TLS only and a password.
    async fn start() -> Self {
        Self::start_in(false).await
    }

    /// As [`Valkey::start`]; `cluster` makes it a one-node cluster spoken to in cluster mode.
    async fn start_in(cluster: bool) -> Self {
        let (ca, cert, key) = tls_material();
        let container = GenericImage::new("valkey/valkey", "8-alpine")
            .with_exposed_port(6380.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
            .with_copy_to(
                CopyTargetOptions::new("/tls/s.crt").with_mode(0o644),
                cert.into_bytes(),
            )
            .with_copy_to(
                CopyTargetOptions::new("/tls/s.key").with_mode(0o644),
                key.into_bytes(),
            )
            .with_copy_to(
                CopyTargetOptions::new("/tls/ca.crt").with_mode(0o644),
                ca.clone().into_bytes(),
            )
            .with_cmd([
                "valkey-server",
                "--port",
                "0",
                "--tls-port",
                "6380",
                "--tls-cert-file",
                "/tls/s.crt",
                "--tls-key-file",
                "/tls/s.key",
                "--tls-ca-cert-file",
                "/tls/ca.crt",
                "--tls-auth-clients",
                "no",
                "--requirepass",
                PASSWORD,
                "--cluster-enabled",
                if cluster { "yes" } else { "no" },
                "--tls-cluster",
                "yes",
                "--cluster-port",
                "16380",
            ])
            .with_startup_timeout(StdDuration::from_secs(120))
            .start()
            .await
            .expect("start valkey:8 (is Docker running?)");
        let port = container.get_host_port_ipv4(6380.tcp()).await.unwrap();
        let v = Self {
            _container: container,
            port,
            ca,
            cluster,
        };
        if cluster {
            let plain = ls_redis::Store::new(
                "test",
                &v.url(PASSWORD),
                Some(&v.ca),
                ls_redis::Mode::Plain,
                None,
            )
            .unwrap();
            ls_redis::form_test_cluster(&plain, "localhost", port)
                .await
                .expect("form a one-node cluster");
        }
        v
    }

    fn url(&self, password: &str) -> String {
        format!("rediss://default:{password}@localhost:{}", self.port)
    }

    fn backend(&self) -> Arc<RedisTokens> {
        Arc::new(backend_in(
            &self.url(PASSWORD),
            Some(&self.ca),
            self.cluster,
        ))
    }

    /// Two gateway instances: separate processes in production, separate stores here.
    fn instances(&self) -> (ShortLivedStore, ShortLivedStore) {
        (
            ShortLivedStore::for_deployment(true).with_backend(self.backend()),
            ShortLivedStore::for_deployment(true).with_backend(self.backend()),
        )
    }
}

#[tokio::test]
async fn valkey_over_tls_shares_credentials_between_instances() {
    for cluster in [false, true] {
        let v = Valkey::start_in(cluster).await;
        let (one, two) = v.instances();
        let t = OffsetDateTime::now_utc();
        let m = one
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        one.insert(&m, t).await.unwrap();
        let token = m.token().expose_secret().to_owned();
        assert_eq!(
            two.resolve(&token, t).await,
            Ok(Some(m.scope)),
            "honoured on another instance"
        );
        assert_eq!(two.live(t).await, Ok(1));
        // Past its minutes the credential is gone everywhere.
        assert_eq!(
            two.resolve(&token, t + Duration::minutes(6)).await,
            Ok(None)
        );
        assert_eq!(
            one.resolve(&token, t).await,
            Ok(None),
            "destroyed, not just hidden"
        );
    }
}

#[tokio::test]
async fn valkey_keeps_no_token_and_refuses_a_forged_entry() {
    let v = Valkey::start().await;
    let (one, _) = v.instances();
    let raw = v.backend();
    let t = OffsetDateTime::now_utc();
    let m = one
        .mint(A, ORG, S, t + Duration::minutes(5), t)
        .await
        .unwrap();
    one.insert(&m, t).await.unwrap();
    let token = m.token().expose_secret().to_owned();
    // Read everything the store holds: neither the token nor its SHA-256 is in it.
    let (_, mut c) = raw.store.connection().await.unwrap();
    let keys: Vec<String> = redis::cmd("KEYS")
        .arg("*")
        .query_async(&mut c)
        .await
        .unwrap();
    let mut dump = keys.join("\n").into_bytes();
    for k in &keys {
        if k.contains(":cred:") {
            let v: Vec<u8> = redis::cmd("GET").arg(k).query_async(&mut c).await.unwrap();
            dump.extend(v);
        }
    }
    let sha = {
        use sha2::Digest as _;
        Sha256::digest(token.as_bytes())
    };
    assert!(!dump.windows(token.len()).any(|w| w == token.as_bytes()));
    assert!(!dump.windows(32).any(|w| w == sha.as_slice()));
    assert!(!String::from_utf8_lossy(&dump).contains(&hex(&sha)));
    // Someone with write access swaps in another secret: the entry no longer resolves.
    let entry = keys.iter().find(|k| k.contains(":cred:")).unwrap().clone();
    let mut v_: Vec<u8> = redis::cmd("GET")
        .arg(&entry)
        .query_async(&mut c)
        .await
        .unwrap();
    v_[49..65].copy_from_slice(Uuid::from_u128(99).as_bytes());
    let _: () = redis::cmd("SET")
        .arg(&entry)
        .arg(v_)
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(one.resolve(&token, t).await, Ok(None));
}

#[tokio::test]
async fn valkey_limit_and_revoke_hold_across_instances() {
    for cluster in [false, true] {
        let v = Valkey::start_in(cluster).await;
        let (one, two) = v.instances();
        let t = OffsetDateTime::now_utc();
        for _ in 0..MAX_LIVE_PER_AGENT {
            let m = one
                .mint(A, ORG, S, t + Duration::minutes(5), t)
                .await
                .unwrap();
            one.insert(&m, t).await.unwrap();
        }
        assert_eq!(
            two.mint(A, ORG, S, t + Duration::minutes(5), t).await.err(),
            Some(StoreError::TooMany),
            "the per-agent limit counts every instance's credentials"
        );
        let theirs = two
            .mint(B, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        two.insert(&theirs, t).await.unwrap();
        assert_eq!(two.drop_agent(A).await, Ok(MAX_LIVE_PER_AGENT));
        assert_eq!(one.live(t).await, Ok(1), "only B's credential is left");
        assert_eq!(
            one.resolve(theirs.token().expose_secret(), t).await,
            Ok(Some(theirs.scope))
        );
        // A may issue again once the revoke has emptied its slots.
        assert!(
            one.mint(A, ORG, S, t + Duration::minutes(5), t)
                .await
                .is_ok()
        );
    }
}

#[tokio::test]
async fn a_revoke_also_refuses_an_entry_stored_just_after() {
    // An issue takes the agent's slot first and stores the entry next; a revoke in between must
    // still refuse it, whatever the gateways' clocks say.
    for cluster in [false, true] {
        let v = Valkey::start_in(cluster).await;
        let (one, two) = v.instances();
        let t = OffsetDateTime::now_utc();
        let m = one
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        one.insert(&m, t).await.unwrap();
        let mut c = one_connection(&v).await;
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(format!("{PREFIX}cred:*"))
            .query_async(&mut c)
            .await
            .unwrap();
        let [entry] = keys.as_slice() else {
            panic!("one entry: {keys:?}")
        };
        assert_keys_name_no_agent(&mut c, &["cred:", "agent:"]).await;
        let value: Vec<u8> = redis::cmd("GET")
            .arg(entry)
            .query_async(&mut c)
            .await
            .unwrap();
        let _: i64 = redis::cmd("DEL")
            .arg(entry)
            .query_async(&mut c)
            .await
            .unwrap();
        two.drop_agent(A).await.unwrap();
        let _: () = redis::cmd("SET")
            .arg(entry)
            .arg(value)
            .query_async(&mut c)
            .await
            .unwrap();
        assert_keys_name_no_agent(&mut c, &["cred:", "revoked:"]).await;
        assert_eq!(
            one.resolve(m.token().expose_secret(), t).await,
            Ok(None),
            "cluster: {cluster}"
        );
    }
}

#[tokio::test]
async fn valkey_refuses_a_copied_back_entry_after_a_revoke() {
    for cluster in [false, true] {
        let v = Valkey::start_in(cluster).await;
        let (one, two) = v.instances();
        let t = OffsetDateTime::now_utc();
        let m = one
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .unwrap();
        one.insert(&m, t).await.unwrap();
        let token = m.token().expose_secret().to_owned();
        let raw = v.backend();
        let (_, mut c) = raw.store.connection().await.unwrap();
        let keys: Vec<String> = redis::cmd("KEYS")
            .arg("*:cred:*")
            .query_async(&mut c)
            .await
            .unwrap();
        let saved: Vec<u8> = redis::cmd("GET")
            .arg(&keys[0])
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(two.drop_agent(A).await, Ok(1));
        assert_eq!(one.resolve(&token, t).await, Ok(None));
        let _: () = redis::cmd("SET")
            .arg(&keys[0])
            .arg(saved)
            .query_async(&mut c)
            .await
            .unwrap();
        assert_eq!(
            one.resolve(&token, t).await,
            Ok(None),
            "the revocation mark refuses it"
        );
        // A credential issued after the revoke works.
        let later = OffsetDateTime::now_utc() + Duration::milliseconds(5);
        let next = one
            .mint(A, ORG, S, later + Duration::minutes(5), later)
            .await
            .unwrap();
        one.insert(&next, later).await.unwrap();
        assert_eq!(
            two.resolve(next.token().expose_secret(), later).await,
            Ok(Some(next.scope))
        );
    }
}

#[tokio::test]
async fn valkey_with_a_wrong_password_or_untrusted_certificate_fails_closed() {
    let v = Valkey::start().await;
    let t = OffsetDateTime::now_utc();
    let wrong = ShortLivedStore::for_deployment(true)
        .with_backend(Arc::new(backend(&v.url("not-the-password"), Some(&v.ca))));
    assert_eq!(
        wrong
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .err(),
        Some(StoreError::Unavailable)
    );
    // The OS trust store does not know the test CA.
    let untrusted = ShortLivedStore::for_deployment(true)
        .with_backend(Arc::new(backend(&v.url(PASSWORD), None)));
    assert_eq!(
        untrusted
            .mint(A, ORG, S, t + Duration::minutes(5), t)
            .await
            .err(),
        Some(StoreError::Unavailable)
    );
}

#[tokio::test]
async fn valkey_replaces_a_dropped_connection() {
    let v = Valkey::start().await;
    let (one, _) = v.instances();
    let raw = v.backend();
    let store = ShortLivedStore::for_deployment(true).with_backend(raw.clone());
    let t = OffsetDateTime::now_utc();
    let m = store
        .mint(A, ORG, S, t + Duration::minutes(5), t)
        .await
        .unwrap();
    store.insert(&m, t).await.unwrap();
    // The server closes every client connection (as after a frozen Lambda's idle timeout).
    let mut c = one_connection(&v).await;
    let _: redis::Value = redis::cmd("CLIENT")
        .arg("KILL")
        .arg("TYPE")
        .arg("normal")
        .arg("SKIPME")
        .arg("yes")
        .query_async(&mut c)
        .await
        .unwrap();
    assert_eq!(
        store.resolve(m.token().expose_secret(), t).await,
        Ok(Some(m.scope)),
        "the next call reconnects"
    );
    drop(one);
}

/// Every key is the gateway's, none names agent `A`, and each of `kinds` is present.
async fn assert_keys_name_no_agent(c: &mut ls_redis::Conn, kinds: &[&str]) {
    let all: Vec<String> = redis::cmd("KEYS").arg("*").query_async(c).await.unwrap();
    assert!(
        all.iter()
            .all(|k| k.starts_with(PREFIX) && !k.contains(&A.to_string())),
        "every key is the gateway's and none names the agent: {all:?}"
    );
    for kind in kinds {
        let kind = format!("{PREFIX}{kind}");
        assert!(
            all.iter().any(|k| k.starts_with(&kind)),
            "{kind} in {all:?}"
        );
    }
}

async fn one_connection(v: &Valkey) -> ls_redis::Conn {
    v.backend().store.connection().await.unwrap().1
}
