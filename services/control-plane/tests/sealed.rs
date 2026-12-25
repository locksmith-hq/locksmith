//! Browser-sealed secret writes (t7): the environment seal key and sealed versions.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::entities;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyError, SealKeyFuture, SealKeySource};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

const SIGNING_KEY: &str = "seal-sign:0102030405060708";
// Test-only token value.
const GATEWAY_TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// Stands in for the core: counts the keys it made and can be switched off.
#[derive(Default)]
struct FakeCore {
    made: AtomicUsize,
    down: AtomicBool,
    asked: std::sync::Mutex<Vec<(Uuid, Uuid)>>,
    /// The signers it says are trusted; the first signs. Empty: it does not say, and [`SIGNING_KEY`] signs.
    signers: std::sync::Mutex<Vec<String>>,
}

impl FakeCore {
    fn sign_with(&self, signers: &[&str]) {
        *self.signers.lock().unwrap() = signers.iter().map(|s| (*s).to_owned()).collect();
    }
}

impl SealKeySource for FakeCore {
    fn provision(&self, org_id: Uuid, environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err(SealKeyError::Unavailable);
            }
            self.made.fetch_add(1, Ordering::SeqCst);
            self.asked.lock().unwrap().push((org_id, environment_id));
            Ok(ProvisionedSealKey {
                key_id: Uuid::now_v7(),
                public_key: vec![7; 1216],
                wrapped_private_key: vec![8; 80],
                wrap_key_id: "gateway:v1".to_owned(),
                signature: vec![9; 64 + 3309],
                signing_key_id: self
                    .trusted_signers()
                    .map_or(SIGNING_KEY.to_owned(), |s| s[0].clone()),
            })
        })
    }

    fn trusted_signers(&self) -> Option<Vec<String>> {
        Some(self.signers.lock().unwrap().clone()).filter(|s| !s.is_empty())
    }
}

struct Setup {
    w: World,
    core: Arc<FakeCore>,
    org: Uuid,
    other: Uuid,
    env_id: Uuid,
    secret: Uuid,
    /// `/v1/projects/{project}/environments/{environment}`.
    env: String,
}

impl Setup {
    fn sealed(&self) -> String {
        format!("{}/secrets/{}/sealed-versions", self.env, self.secret)
    }

    async fn key(&self) -> Value {
        let r = self.w.anonymous().dev(self.org);
        r.get(&format!("{}/seal-key", self.env))
            .await
            .expect(StatusCode::OK)
            .body
    }

    async fn post(&self, body: Value) -> common::people::Reply {
        let call = self.w.anonymous().dev(self.org);
        call.post(&self.sealed(), body).await
    }
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

async fn setup(name: &str) -> Setup {
    let core = Arc::new(FakeCore::default());
    let source: Arc<dyn SealKeySource> = core.clone();
    let w = World::start_with(|s| {
        s.with_seal_keys(source)
            .with_service_token(ServiceToken::new(SecretString::from(GATEWAY_TOKEN)))
    })
    .await;
    let org = new_org(&w, name).await;
    let other = new_org(&w, &format!("{name}-other")).await;
    let mut m = w.pg.make(org).await;
    let entities::Place {
        project,
        env: env_id,
    } = m.place("p", "e").await;
    let secret = m.secret(env_id, "API_KEY").await;
    Setup {
        w,
        core,
        org,
        other,
        env_id,
        secret,
        env: format!("/v1/projects/{project}/environments/{env_id}"),
    }
}

/// An A0-7 blob of `len` bytes: magic, format 1, the algorithm and a key id.
fn blob(alg: u8, key: &str, len: usize) -> String {
    let mut b = vec![0x4c, 0x53, 1, alg];
    b.extend_from_slice(key.parse::<Uuid>().unwrap().as_bytes());
    b.resize(len, 0xab);
    B64.encode(b)
}

/// The opaque ref of a uuid (`public_id::to_ref`).
fn ref_of(id: &str) -> String {
    ls_control_plane::public_id::to_ref(id.parse().unwrap())
}

/// The uuid inside a seal key's `key_ref`, as text.
fn key_uuid(k: &Value) -> String {
    ls_control_plane::public_id::from_ref(k["key_ref"].as_str().unwrap())
        .unwrap()
        .to_string()
}

/// A body sealed to `key` for `version`. The payload's own key id is a data key's.
fn sealed(key: &str, version: u32) -> Value {
    json!({
        "version": version,
        "key_ref": ref_of(key),
        "ciphertext": blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72),
        "wrapped_dek": blob(4, key, 1188),
    })
}

fn with(mut body: Value, field: &str, value: Value) -> Value {
    body[field] = value;
    body
}

#[tokio::test]
async fn a_seal_key_is_made_once_per_environment_and_returned_without_the_private_half() {
    let s = setup("seal-key").await;
    let k = s.key().await;
    let mut fields: Vec<_> = k.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "environment_id",
            "environment_ref",
            "key_ref",
            "org_ref",
            "public_key",
            "signature",
            "signing_key_id"
        ]
    );
    assert_eq!(k["org_ref"], ref_of(&s.org.to_string()));
    assert_eq!(k["environment_id"], s.env_id.to_string());
    assert_eq!(k["environment_ref"], ref_of(&s.env_id.to_string()));
    assert_eq!(k["signing_key_id"], SIGNING_KEY);
    assert_eq!(k["public_key"], B64.encode([7u8; 1216]));
    assert_eq!(k["signature"], B64.encode([9u8; 64 + 3309]));

    assert_eq!(s.key().await, k);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 1);
    assert_eq!(*s.core.asked.lock().unwrap(), [(s.org, s.env_id)]);

    let uri = format!("{}/seal-key", s.env);
    let other = s.w.anonymous().dev(s.other).get(&uri).await;
    other.expect(StatusCode::NOT_FOUND);
    let nobody = s.w.anonymous().get(&uri).await;
    nobody.expect(StatusCode::UNAUTHORIZED);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 1);
}

/// An environment whose active key predates X-Wing (an X25519 key, Ed25519-only signature) gets a
/// new X-Wing key on its next read; the old key is retired, not deleted, so versions sealed to it
/// still open at the gateway, and a write still naming it is told to re-seal.
#[tokio::test]
async fn an_x25519_seal_key_is_replaced_on_next_read() {
    let s = setup("seal-rotate").await;
    let old = s.key().await;
    let old_id: Uuid = key_uuid(&old).parse().unwrap();
    s.w.exec(
        "UPDATE environment_seal_keys SET public_key = decode(repeat('07', 32), 'hex'), \
         signature = decode(repeat('09', 64), 'hex') WHERE id = $1",
        &[old_id],
    )
    .await;

    let new = s.key().await;
    assert_ne!(new["key_ref"], old["key_ref"]);
    assert_eq!(new["public_key"], B64.encode([7u8; 1216]));
    assert_eq!(s.core.made.load(Ordering::SeqCst), 2);
    assert_eq!(
        s.w.count("environment_seal_keys", s.org, "status = 'active'")
            .await,
        1
    );
    assert_eq!(
        s.w.count("environment_seal_keys", s.org, "status = 'retired'")
            .await,
        1
    );
    // Stable from now on: the X-Wing key is not replaced again.
    assert_eq!(s.key().await, new);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 2);

    // A client still holding the old key id is told the key changed.
    let r = s
        .post(json!({
            "version": 1,
            "key_ref": ref_of(&old_id.to_string()),
            "ciphertext": blob(1, &Uuid::now_v7().to_string(), 64),
            "wrapped_dek": blob(4, &old_id.to_string(), 1188),
        }))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
}

/// While the signing key is being replaced, seal keys the old one signed stay in use. Once it is dropped, each is
/// replaced on its next read by one the new key signed, and retired, so versions sealed to it still open.
#[tokio::test]
async fn a_seal_key_is_replaced_once_its_signer_is_no_longer_trusted() {
    let s = setup("seal-signer").await;
    let old = s.key().await;
    let workspace = || async {
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/integrations/seal-key")
            .await
            .expect(StatusCode::OK)
            .body
    };
    let old_workspace = workspace().await;
    for both in [[SIGNING_KEY, "new-signer"], ["new-signer", SIGNING_KEY]] {
        s.core.sign_with(&both);
        assert_eq!(s.key().await, old);
        assert_eq!(workspace().await, old_workspace);
    }

    s.core.sign_with(&["new-signer"]);
    let new = s.key().await;
    assert_eq!(new["signing_key_id"], "new-signer");
    assert_ne!(new["key_ref"], old["key_ref"]);
    assert_eq!(workspace().await["signing_key_id"], "new-signer");
    assert_eq!(s.key().await, new);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 4);
    for (status, count) in [("active", 2), ("retired", 2)] {
        assert_eq!(
            s.w.count(
                "environment_seal_keys",
                s.org,
                &format!("status = '{status}'")
            )
            .await,
            count
        );
    }
}

#[tokio::test]
async fn no_key_service_is_a_503_and_stores_nothing() {
    let s = setup("seal-down").await;
    s.core.down.store(true, Ordering::SeqCst);
    let uri = format!("{}/seal-key", s.env);
    let r = s.w.anonymous().dev(s.org).get(&uri).await;
    let r = r.expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.body["detail"], "the key service is unavailable");
    assert_eq!(s.w.count("environment_seal_keys", s.org, "true").await, 0);

    // A build with no core configured answers the same.
    let bare = World::start().await;
    let org = new_org(&bare, "seal-unconfigured").await;
    let created = bare.anonymous().dev(org);
    let project = created
        .post("/v1/projects", json!({ "name": "p" }))
        .await
        .expect(StatusCode::CREATED)
        .body["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let envs = bare.anonymous().dev(org);
    let envs = envs
        .get(&format!("/v1/projects/{project}/environments"))
        .await
        .expect(StatusCode::OK);
    let env = envs.body["items"][0]["id"].as_str().unwrap();
    let r = bare.anonymous().dev(org);
    r.get(&format!(
        "/v1/projects/{project}/environments/{env}/seal-key"
    ))
    .await
    .expect(StatusCode::SERVICE_UNAVAILABLE);
}

/// A dynamic secret has no stored value, so a browser-sealed one is refused too.
#[tokio::test]
async fn a_dynamic_secret_takes_no_sealed_version() {
    let s = setup("sealed-dynamic").await;
    let key = &key_uuid(&s.key().await);
    let mut c = s.w.pg.admin().await;
    sql::query("UPDATE secrets SET kind = 'dynamic' WHERE id = $1")
        .bind(s.secret)
        .execute(&mut c)
        .await
        .unwrap();
    s.post(sealed(key, 1)).await.expect(StatusCode::CONFLICT);
    let stored: i64 = sql::query_scalar("SELECT count(*) FROM secret_versions")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
async fn consecutive_versions_sealed_to_the_active_key_are_stored_and_listed() {
    let s = setup("sealed-versions").await;
    let k = s.key().await;
    let key = &key_uuid(&k);

    let r = s.post(sealed(key, 1)).await.expect(StatusCode::CREATED);
    assert_eq!(
        r.headers["location"],
        format!("{}/secrets/{}/versions", s.env, s.secret)
    );
    assert_eq!(r.body["secret_id"], s.secret.to_string());
    assert_eq!(r.body["version"], 1);
    assert_eq!(r.body["key_id"], format!("seal:{}", ref_of(key)));
    let mut fields: Vec<_> = r.body.as_object().unwrap().keys().cloned().collect();
    fields.sort();
    assert_eq!(fields, ["created_at", "key_id", "secret_id", "version"]);

    // The same version again, or one that skips ahead, is not the next one.
    for version in [1, 3] {
        let r = s.post(sealed(key, version)).await;
        r.expect(StatusCode::CONFLICT);
    }
    s.post(sealed(key, 2)).await.expect(StatusCode::CREATED);

    let list = s.w.anonymous().dev(s.org);
    let list = list
        .get(&format!("{}/secrets/{}/versions", s.env, s.secret))
        .await
        .expect(StatusCode::OK);
    let versions: Vec<_> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["version"].as_u64().unwrap(),
                v["key_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        versions,
        [
            (1, format!("seal:{}", ref_of(key))),
            (2, format!("seal:{}", ref_of(key)))
        ]
    );

    // Another org cannot write to it.
    let other = s.w.anonymous().dev(s.other);
    other
        .post(&s.sealed(), sealed(key, 3))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_known_service_gets_its_binding_and_only_a_catalog_binding_is_replaced() {
    let s = setup("sealed-catalog").await;
    let k = s.key().await;
    let key = &key_uuid(&k);
    let bindings = async || {
        let call = s.w.anonymous().dev(s.org);
        let r = call
            .get("/v1/gateway-bindings")
            .await
            .expect(StatusCode::OK);
        r.body["items"].as_array().unwrap().clone()
    };

    let unknown = with(sealed(key, 1), "service", json!("nope"));
    s.post(unknown).await.expect(StatusCode::BAD_REQUEST);
    assert!(bindings().await.is_empty());

    let github = with(sealed(key, 1), "service", json!("github"));
    s.post(github).await.expect(StatusCode::CREATED);
    let made = bindings().await;
    assert_eq!(made.len(), 1);
    assert_eq!(made[0]["kind"], "http");
    assert_eq!(made[0]["source"], "catalog");
    assert_eq!(
        made[0]["name"],
        format!("github-{}", &s.secret.simple().to_string()[26..])
    );
    assert_eq!(
        made[0]["spec"],
        json!({
            "secret_id": s.secret.to_string(),
            "origin": "https://api.github.com",
            "header": "Authorization",
            "template": "Bearer {secret}",
        })
    );

    // The same service again changes nothing; another service replaces the catalog binding.
    s.post(with(sealed(key, 2), "service", json!("github")))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(bindings().await, made);
    s.post(with(sealed(key, 3), "service", json!("gitlab")))
        .await
        .expect(StatusCode::CREATED);
    let replaced = bindings().await;
    assert_eq!(replaced.len(), 1);
    assert_eq!(replaced[0]["id"], made[0]["id"]);
    assert_eq!(replaced[0]["spec"]["origin"], "https://gitlab.com");
    assert_eq!(replaced[0]["spec"]["header"], "PRIVATE-TOKEN");

    // A person's edit makes it theirs: a later detected service leaves it alone.
    let id = replaced[0]["id"].as_str().unwrap();
    let mine = json!({
        "name": "mine",
        "spec": {
            "secret_id": s.secret.to_string(),
            "origin": "https://git.example.com",
            "header": "PRIVATE-TOKEN",
            "template": "{secret}",
        },
    });
    let edit = s.w.anonymous().dev(s.org);
    edit.put(&format!("/v1/gateway-bindings/{id}"), mine)
        .await
        .expect(StatusCode::OK);
    s.post(with(sealed(key, 4), "service", json!("github")))
        .await
        .expect(StatusCode::CREATED);
    let kept = bindings().await;
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0]["source"], "manual");
    assert_eq!(kept[0]["spec"]["origin"], "https://git.example.com");

    let kinds: Vec<_> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    let bound: Vec<_> = kinds.iter().filter(|k| k.starts_with("binding.")).collect();
    assert_eq!(
        bound,
        ["binding.created", "binding.updated", "binding.updated"]
    );
}

#[tokio::test]
async fn each_saved_version_is_in_the_ledger_with_ids_and_the_version_only() {
    let s = setup("sealed-ledger").await;
    let k = s.key().await;
    let key = &key_uuid(&k);
    s.post(sealed(key, 1)).await.expect(StatusCode::CREATED);
    s.post(sealed(key, 2)).await.expect(StatusCode::CREATED);
    // A refused write records nothing.
    s.post(sealed(key, 2)).await.expect(StatusCode::CONFLICT);

    let saved: Vec<_> =
        s.w.ledger(s.org)
            .await
            .into_iter()
            .filter(|e| e.0 == "secret.version_created")
            .collect();
    assert_eq!(saved.len(), 2);
    for (n, (_, actor, target, attrs)) in saved.iter().enumerate() {
        assert_eq!(actor, "service:dev_auth");
        assert_eq!(
            target.as_deref(),
            Some(format!("secret:{}", s.secret).as_str())
        );
        let attrs: Value = serde_json::from_str(attrs).unwrap();
        assert_eq!(attrs, json!({ "version": { "int": n + 1 } }));
    }
    let text = format!("{saved:?}");
    assert!(!text.contains(key));
}

/// A client that stopped before it heard the answer sends the write again: it gets the first one's version, and an old
/// write never comes back over a newer value.
#[tokio::test]
async fn a_write_repeated_under_its_own_name_is_saved_once() {
    let s = setup("sealed-named").await;
    let key = &key_uuid(&s.key().await);
    let named = |version, name: &str| with(sealed(key, version), "client_ref", json!(name));
    let write = async |org, name: &str| {
        let path = format!("{}/secrets/{}/writes/{name}", s.env, s.secret);
        s.w.anonymous().dev(org).get(&path).await
    };
    write(s.org, "2026-12").await.expect(StatusCode::NOT_FOUND);

    let first = s.post(named(1, "2026-12")).await;
    let first = first.expect(StatusCode::CREATED).body;
    s.post(sealed(key, 2)).await.expect(StatusCode::CREATED);
    for version in [1, 3] {
        let again = s.post(named(version, "2026-12")).await;
        assert_eq!(again.expect(StatusCode::OK).body, first);
    }
    assert_eq!(s.w.count("secret_versions", s.org, "true").await, 2);
    let r = write(s.org, "2026-12").await.expect(StatusCode::OK);
    assert_eq!(
        r.body,
        json!({ "client_ref": "2026-12", "state": "saved", "version": 1 })
    );
    write(s.other, "2026-12")
        .await
        .expect(StatusCode::NOT_FOUND);

    s.post(named(3, "2027-01"))
        .await
        .expect(StatusCode::CREATED);
    for bad in ["", "two words", "é", &"x".repeat(65)] {
        s.post(named(4, bad)).await.expect(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn a_plaintext_value_malformed_blobs_and_another_key_are_refused() {
    let s = setup("sealed-refused").await;
    let k = s.key().await;
    let key = &key_uuid(&k);
    let stranger = "0198c0de-0000-7000-8000-00000000beef";
    let good = sealed(key, 1);

    let bad = [
        // A value in a field the route does not have.
        with(good.clone(), "value", json!("hunter2")),
        json!({ "value": "hunter2" }),
        // Plaintext where a sealed payload goes.
        with(
            good.clone(),
            "ciphertext",
            json!(B64.encode("hunter2 is not sealed at all, not even a little bit........")),
        ),
        with(good.clone(), "ciphertext", json!("not base64")),
        // A payload shorter than a header, nonce and tag.
        with(good.clone(), "ciphertext", json!(blob(1, key, 47))),
        // A data key that is not an X-Wing HPKE wrap, or not 1188 bytes.
        with(good.clone(), "wrapped_dek", json!(blob(1, key, 1188))),
        with(good.clone(), "wrapped_dek", json!(blob(4, key, 100))),
        // Sealed to an X25519 key (alg_id 3), the pre-X-Wing format.
        with(good.clone(), "wrapped_dek", json!(blob(3, key, 100))),
        // Sealed to another key than the one named.
        with(good.clone(), "wrapped_dek", json!(blob(4, stranger, 1188))),
        with(good.clone(), "version", json!(0)),
        with(good.clone(), "version", json!("1")),
    ];
    for body in bad {
        let shown = body.to_string();
        let r = s.post(body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{shown}: {}", r.body);
        assert!(!r.body.to_string().contains("hunter2"), "{}", r.body);
    }

    // Well formed, but sealed to a key that is not this environment's: re-seal.
    s.post(sealed(stranger, 1))
        .await
        .expect(StatusCode::CONFLICT);
    // A secret that does not exist.
    let missing = format!(
        "{}/secrets/00000000-0000-4000-8000-000000000000/sealed-versions",
        s.env
    );
    let call = s.w.anonymous().dev(s.org);
    call.post(&missing, good)
        .await
        .expect(StatusCode::NOT_FOUND);
    assert_eq!(s.w.count("secret_versions", s.org, "true").await, 0);
}

impl Setup {
    /// A gateway call (service token) for `org`.
    fn gateway(&self, org: Uuid) -> common::people::Call<'_> {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {GATEWAY_TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    }

    /// Store version 1 as the browser sealed it before X-Wing: `alg_id` 3, 100 bytes.
    async fn plant_x25519_version(&self, old_key: Uuid) {
        let mut c = self.w.pg.admin().await;
        sql::query(
            "INSERT INTO secret_versions (org_id, secret_id, version, ciphertext, wrapped_dek, key_id) \
             VALUES ($1, $2, 1, $3, $4, $5)",
        )
        .bind(self.org)
        .bind(self.secret)
        .bind(B64.decode(blob(1, "0198c0de-0000-7000-8000-00000000d0d0", 72)).unwrap())
        .bind(B64.decode(blob(3, &old_key.to_string(), 100)).unwrap())
        .bind(format!("seal:{old_key}"))
        .execute(&mut c)
        .await
        .unwrap();
    }
}

/// The gateway re-seals an X25519-sealed data key: it lists the pending versions, gets the
/// environment's X-Wing key (private half KMS-wrapped) and stores the new blob in place. Only an
/// `alg_id` 4 blob sealed to the active key replaces an `alg_id` 3 one, once.
#[tokio::test]
async fn an_x25519_sealed_data_key_is_resealed_to_the_xwing_key_once() {
    let s = setup("reseal").await;
    let old_key = Uuid::now_v7();
    s.plant_x25519_version(old_key).await;

    let pending = s.gateway(s.org).get("/internal/v1/reseal/pending").await;
    let pending = pending.expect(StatusCode::OK).body;
    assert_eq!(
        pending,
        json!({ "items": [{ "secret_id": s.secret.to_string(), "version": 1 }] })
    );
    let other = s.gateway(s.other).get("/internal/v1/reseal/pending").await;
    assert_eq!(other.expect(StatusCode::OK).body, json!({ "items": [] }));
    let nobody = s.w.anonymous().get("/internal/v1/reseal/pending").await;
    nobody.expect(StatusCode::UNAUTHORIZED);

    // No key yet: the core makes one. Asked again, the same key.
    let key_uri = format!("/internal/v1/environments/{}/reseal-key", s.env_id);
    let key = s
        .gateway(s.org)
        .get(&key_uri)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(key["environment_id"], s.env_id.to_string());
    assert_eq!(key["wrap_key_id"], "gateway:v1");
    assert_eq!(key["wrapped_key"], B64.encode([8u8; 80]));
    assert_eq!(s.gateway(s.org).get(&key_uri).await.body, key);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 1);
    assert_eq!(
        s.key().await["key_ref"],
        ref_of(key["key_id"].as_str().unwrap())
    );
    s.gateway(s.other)
        .get(&key_uri)
        .await
        .expect(StatusCode::NOT_FOUND);
    let key_id = key["key_id"].as_str().unwrap().to_owned();

    let uri = format!("/internal/v1/secrets/{}/versions/1/wrapped-dek", s.secret);
    let put = |org: Uuid, key: &str, wrapped: String| {
        let call = s.gateway(org);
        let body = json!({ "key_id": key, "wrapped_dek": wrapped });
        let uri = uri.clone();
        async move { call.put(&uri, body).await }
    };
    // Malformed: X25519 again, the wrong length, another key in the header.
    for wrapped in [
        blob(3, &key_id, 100),
        blob(4, &key_id, 1187),
        blob(4, &Uuid::now_v7().to_string(), 1188),
    ] {
        let r = put(s.org, &key_id, wrapped).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    // Not the environment's active key.
    let stranger = Uuid::now_v7().to_string();
    let r = put(s.org, &stranger, blob(4, &stranger, 1188)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    // Another org cannot see the version.
    let r = put(s.other, &key_id, blob(4, &key_id, 1188)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);

    let r = put(s.org, &key_id, blob(4, &key_id, 1188)).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let row =
        s.w.row(
            "SELECT get_byte(wrapped_dek, 3) AS alg, octet_length(wrapped_dek) AS len, key_id \
             FROM secret_versions WHERE secret_id = $1::uuid",
            &s.secret.to_string(),
        )
        .await;
    use sqlx_core::row::Row as _;
    assert_eq!(row.get::<i32, _>("alg"), 4);
    assert_eq!(row.get::<i32, _>("len"), 1188);
    assert_eq!(row.get::<String, _>("key_id"), format!("seal:{key_id}"));
    let pending = s.gateway(s.org).get("/internal/v1/reseal/pending").await;
    assert_eq!(pending.expect(StatusCode::OK).body, json!({ "items": [] }));

    // Once: an X-Wing blob is never replaced.
    let r = put(s.org, &key_id, blob(4, &key_id, 1188)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
}

/// An environment whose active key is still X25519 gets an X-Wing key from the core first.
#[tokio::test]
async fn the_reseal_key_of_an_x25519_environment_is_a_new_xwing_key() {
    let s = setup("reseal-rotate").await;
    let old = s.key().await;
    let old_id: Uuid = key_uuid(&old).parse().unwrap();
    s.w.exec(
        "UPDATE environment_seal_keys SET public_key = decode(repeat('07', 32), 'hex'), \
         signature = decode(repeat('09', 64), 'hex') WHERE id = $1",
        &[old_id],
    )
    .await;
    let key_uri = format!("/internal/v1/environments/{}/reseal-key", s.env_id);
    let key = s
        .gateway(s.org)
        .get(&key_uri)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_ne!(key["key_id"].as_str().unwrap(), old_id.to_string());
    assert_eq!(s.core.made.load(Ordering::SeqCst), 2);
    assert_eq!(
        s.w.count("environment_seal_keys", s.org, "status = 'retired'")
            .await,
        1
    );
    s.core.down.store(true, Ordering::SeqCst);
    assert_eq!(s.gateway(s.org).get(&key_uri).await.body, key);
}

/// The database refuses any other change to a version, even from the app role's own UPDATE.
#[tokio::test]
async fn only_an_x25519_data_key_may_be_replaced_in_the_database() {
    let s = setup("reseal-guard").await;
    let old_key = Uuid::now_v7();
    s.plant_x25519_version(old_key).await;
    let db = s.w.pg.app_db(Default::default());
    let (org, secret) = (s.org, s.secret);
    for (stmt, wrapped) in [
        // Another X25519 blob, a wrong-length X-Wing blob, and a key id that is not a seal key.
        (
            "UPDATE secret_versions SET wrapped_dek = $2 WHERE secret_id = $1",
            blob(3, &old_key.to_string(), 100),
        ),
        (
            "UPDATE secret_versions SET wrapped_dek = $2 WHERE secret_id = $1",
            blob(4, &old_key.to_string(), 1187),
        ),
        (
            "UPDATE secret_versions SET wrapped_dek = $2, key_id = 'gateway:v1' WHERE secret_id = $1",
            blob(4, &old_key.to_string(), 1188),
        ),
    ] {
        let wrapped = B64.decode(wrapped).unwrap();
        let err = db
            .with_org(org, move |c| {
                Box::pin(
                    async move { sql::query(stmt).bind(secret).bind(wrapped).execute(c).await },
                )
            })
            .await
            .expect_err(stmt);
        assert!(err.to_string().contains("append-only"), "{stmt}: {err}");
    }
}

/// The workspace's own seal key, for connections with no project: owners and admins read it, the core binds it to the
/// org's id, and the gateway gets the same key under that id. It is never an environment's key.
#[tokio::test]
async fn the_workspace_has_a_seal_key_of_its_own_bound_to_the_org() {
    let s = setup("seal-workspace").await;
    let read = || s.w.anonymous().dev(s.org).get("/v1/integrations/seal-key");
    let key = read().await.expect(StatusCode::OK).body;
    assert_eq!(key["environment_ref"], ref_of(&s.org.to_string()));
    assert_eq!(key["environment_ref"], key["org_ref"]);
    assert_eq!(*s.core.asked.lock().unwrap(), [(s.org, s.org)]);
    // Made once, and apart from the environment's.
    assert_eq!(read().await.expect(StatusCode::OK).body, key);
    assert_eq!(s.core.made.load(Ordering::SeqCst), 1);
    assert_ne!(s.key().await["key_ref"], key["key_ref"]);
    let reseal = async |org: Uuid, id: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {GATEWAY_TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
            .get(&format!("/internal/v1/environments/{id}/reseal-key"))
            .await
    };
    let got = reseal(s.org, s.org).await.expect(StatusCode::OK).body;
    assert_eq!(got["key_id"], key_uuid(&key));
    assert_eq!(got["environment_id"], s.org.to_string());
    // Another org cannot name it, and an old key is replaced like an environment's.
    reseal(s.other, s.org).await.expect(StatusCode::NOT_FOUND);
    s.w.exec(
        "UPDATE environment_seal_keys SET public_key = decode(repeat('07', 32), 'hex'), \
         signature = decode(repeat('09', 64), 'hex') WHERE id = $1",
        &[key_uuid(&key).parse().unwrap()],
    )
    .await;
    assert_ne!(
        read().await.expect(StatusCode::OK).body["key_ref"],
        key["key_ref"]
    );
    let of_workspace = "environment_id IS NULL AND status =";
    for status in ["'active'", "'retired'"] {
        let n =
            s.w.count(
                "environment_seal_keys",
                s.org,
                &format!("{of_workspace} {status}"),
            )
            .await;
        assert_eq!(n, 1, "{status}");
    }

    // A member who is neither owner nor admin gets none.
    let mia = s.w.person("mia").await;
    s.w.plant(s.org, mia.id, "member").await;
    s.w.as_("mia")
        .org(s.org)
        .get("/v1/integrations/seal-key")
        .await
        .expect(StatusCode::FORBIDDEN);
}
