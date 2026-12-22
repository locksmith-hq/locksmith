//! Key management (crates/ls-kms/README.md): keys, versions, grants, the gateway's material and use routes, against a
//! throwaway `postgres:18` container (testcontainers; needs Docker). The key service is the local wrapper, so the
//! tests can unwrap what the control plane stored and prove the material works, the way the gateway would.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::kms::DekWrapper;
use ls_envelope::{
    Binding, KeyWrapper, LocalKeyWrapper, Purpose, SecretKey32, WrapKeyId, WrappedDek,
};
use ls_kms::{KeyMaterial, KeyRing, KeySpec};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

// Test-only values.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const KEK: [u8; 32] = [0x42; 32];

fn wrapper() -> LocalKeyWrapper {
    LocalKeyWrapper::new(
        SecretKey32::from_bytes(KEK),
        WrapKeyId::new("gateway", 1).unwrap(),
    )
}

struct T {
    w: World,
    org: Uuid,
    project: Uuid,
    agent: Uuid,
}

async fn start_with(kms: bool) -> T {
    let w = World::start_with(|s| {
        let s = s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)));
        if kms {
            let k: Arc<dyn DekWrapper> = Arc::new(wrapper());
            s.with_kms(k)
        } else {
            s
        }
    })
    .await;
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": "keys" }))
        .await
        .expect(StatusCode::CREATED);
    let org = w.internal_id(r.body["id"].as_str().unwrap()).await;
    let mut c = w.pg.admin().await;
    let project: Uuid = sql::query_scalar(
        "INSERT INTO projects (org_id, name) VALUES ($1, 'payments') RETURNING id",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let agent: Uuid = sql::query_scalar(
        "INSERT INTO agents (org_id, name) VALUES ($1, 'billing-bot') RETURNING id",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    T {
        w,
        org,
        project,
        agent,
    }
}

async fn start() -> T {
    start_with(true).await
}

/// A response id as a uuid, whether the edge returned the uuid or a public id.
async fn id_of(t: &T, v: &Value) -> Uuid {
    let s = v.as_str().unwrap();
    match Uuid::parse_str(s) {
        Ok(u) => u,
        Err(_) => t.w.internal_id(s).await,
    }
}

async fn create(t: &T, name: &str, spec: &str) -> (Uuid, Value) {
    let r =
        t.w.anonymous()
            .dev(t.org)
            .post(
                "/v1/kms/keys",
                json!({ "project_id": t.project, "name": name, "spec": spec }),
            )
            .await
            .expect(StatusCode::CREATED);
    (id_of(t, &r.body["id"]).await, r.body)
}

async fn grant(t: &T, key: Uuid, ops: &[&str]) -> Value {
    t.w.anonymous()
        .dev(t.org)
        .post(
            &format!("/v1/kms/keys/{key}/grants"),
            json!({ "agent_id": t.agent, "operations": ops }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body
}

async fn material(t: &T, key: Uuid) -> Value {
    material_at(t, key, None).await
}

/// The material, asking also for `version` (the one a ciphertext names), as the gateway does.
async fn material_at(t: &T, key: Uuid, version: Option<u32>) -> Value {
    let extra = version.map(|v| format!("&version={v}")).unwrap_or_default();
    t.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &t.org.to_string())
        .get(&format!(
            "/internal/v1/kms/keys/{key}/material?agent_id={}{extra}",
            t.agent
        ))
        .await
        .expect(StatusCode::OK)
        .body
}

/// A version of a material answer once its seed is unwrapped: an RSA version also has its private key.
fn stored(spec: KeySpec, seed: ls_kms::SecretKey32, v: &Value) -> KeyMaterial {
    let sealed = v["sealed_private_key"]
        .as_str()
        .map(|s| B64.decode(s).unwrap());
    KeyMaterial::from_stored(spec, seed, sealed.as_deref()).unwrap()
}

/// Unwrap every version in a material answer with the key service and build the key ring the gateway would.
async fn ring(t: &T, m: &Value) -> KeyRing {
    let key = Uuid::parse_str(m["key_id"].as_str().unwrap()).unwrap();
    let spec = KeySpec::parse(m["spec"].as_str().unwrap()).unwrap();
    let primary = m["primary_version"].as_u64().unwrap() as u32;
    let min = m["min_version"].as_u64().unwrap() as u32;
    // As the gateway builds it: new tokens name the id made from the public id.
    let public_id = m["public_id"].as_str().unwrap();
    assert!(public_id.starts_with("kms_"), "{public_id}");
    let mut ring = KeyRing::new(ls_kms::token_key_id(public_id), spec, primary, min)
        .also_reading(*key.as_bytes());
    let w = wrapper();
    for v in m["versions"].as_array().unwrap() {
        let version = v["version"].as_u64().unwrap() as u32;
        let blob = B64.decode(v["wrapped_key"].as_str().unwrap()).unwrap();
        let wrapped = WrappedDek::from_bytes(blob).unwrap();
        let binding = Binding {
            org_id: *t.org.as_bytes(),
            secret_id: *key.as_bytes(),
            version,
            purpose: Purpose::DekWrap,
        };
        let seed = KeyWrapper::unwrap(&w, &wrapped, &binding).await.unwrap();
        ring.insert(version, stored(spec, seed, v)).unwrap();
    }
    ring
}

/// Create, read, list, rotate and retire a key; the material the gateway reads works and lines up with versions.
#[tokio::test]
async fn a_key_lives_through_versions_and_its_material_works() {
    let t = start().await;
    let (key, body) = create(&t, "orders-at-rest", "aes-256-gcm").await;
    assert_eq!(body["spec"], "aes-256-gcm");
    assert_eq!(body["usage"], "encrypt_decrypt");
    assert!(body.get("quantum_safety").is_none());
    assert_eq!(body["state"], "enabled");
    assert_eq!(body["primary_version"], 1);
    for field in ["wrapped_key", "seed", "public_key", "sealed_private_key"] {
        assert!(body.get(field).is_none(), "{field} in {body}");
    }

    // A second key with the same name in the project is a conflict.
    t.w.anonymous()
        .dev(t.org)
        .post(
            "/v1/kms/keys",
            json!({ "project_id": t.project, "name": "orders-at-rest" }),
        )
        .await
        .expect(StatusCode::CONFLICT);

    let list =
        t.w.anonymous()
            .dev(t.org)
            .get(&format!("/v1/projects/{}/kms/keys", t.project))
            .await
            .expect(StatusCode::OK);
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);

    // No grant yet: the gateway learns the key's state but gets no versions.
    let m = material(&t, key).await;
    assert_eq!(m["operations"], json!([]));
    assert_eq!(m["versions"], json!([]));

    grant(&t, key, &["encrypt", "decrypt"]).await;
    let m = material(&t, key).await;
    assert_eq!(m["operations"], json!(["encrypt", "decrypt"]));
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    let r1 = ring(&t, &m).await;
    let old = r1.encrypt(b"order 1042", b"tenant=7").unwrap();

    let rotated =
        t.w.anonymous()
            .dev(t.org)
            .post(&format!("/v1/kms/keys/{key}/rotate"), json!({}))
            .await
            .expect(StatusCode::OK);
    assert_eq!(rotated.body["primary_version"], 2);
    // Without a version asked, only the primary comes: the answer never grows with history.
    let m = material(&t, key).await;
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    assert_eq!(m["versions"][0]["version"], 2);
    // Asking for version 1 (what an old ciphertext names) adds it, and only it.
    let m = material_at(&t, key, Some(1)).await;
    assert_eq!(m["versions"].as_array().unwrap().len(), 2);
    // A version that does not exist adds nothing.
    let none = material_at(&t, key, Some(7)).await;
    assert_eq!(none["versions"].as_array().unwrap().len(), 1);
    let r2 = ring(&t, &m).await;
    // The old version still decrypts; new tokens use version 2.
    let out = r2.decrypt(&old, b"tenant=7").unwrap();
    assert_eq!(out.plaintext.expose(), b"order 1042");
    assert_eq!(out.key_version, 1);
    let new = r2.encrypt(b"order 1043", b"").unwrap();
    assert_eq!(r2.decrypt(&new, b"").unwrap().key_version, 2);
    assert!(r2.decrypt(&old, b"tenant=8").is_err(), "context is bound");

    let versions =
        t.w.anonymous()
            .dev(t.org)
            .get(&format!("/v1/kms/keys/{key}/versions"))
            .await
            .expect(StatusCode::OK);
    assert_eq!(versions.body["items"][0]["version"], 2);
    assert_eq!(versions.body["items"][1]["retired"], false);

    // Retire version 1: the gateway gets only version 2, and old tokens fail.
    t.w.anonymous()
        .dev(t.org)
        .patch(&format!("/v1/kms/keys/{key}"), json!({ "min_version": 2 }))
        .await
        .expect(StatusCode::OK);
    let m = material_at(&t, key, Some(1)).await;
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    assert!(ring(&t, &m).await.decrypt(&old, b"tenant=7").is_err());
    // Retiring only goes up.
    t.w.anonymous()
        .dev(t.org)
        .patch(&format!("/v1/kms/keys/{key}"), json!({ "min_version": 1 }))
        .await
        .expect(StatusCode::BAD_REQUEST);

    let ledger = t.w.ledger(t.org).await;
    let kinds: Vec<&str> = ledger.iter().map(|(k, ..)| k.as_str()).collect();
    for k in [
        "kms.key_created",
        "kms.grant_given",
        "kms.key_rotated",
        "kms.key_changed",
    ] {
        assert!(kinds.contains(&k), "{k} missing from {kinds:?}");
    }
    // The ledger holds ids and codes, never key material.
    let all = format!("{ledger:?}");
    assert!(!all.contains(m["versions"][0]["wrapped_key"].as_str().unwrap()));
}

/// Signing keys: the API's public key matches the seed the gateway unwraps, and a person can verify what an
/// agent signed without any secret. Every post-quantum spec works on the free build.
/// Version `version`'s material from a material answer, unwrapped as the gateway does.
async fn uuid_material(t: &T, m: &Value, version: u32) -> KeyMaterial {
    let key = Uuid::parse_str(m["key_id"].as_str().unwrap()).unwrap();
    let spec = KeySpec::parse(m["spec"].as_str().unwrap()).unwrap();
    let v = m["versions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["version"].as_u64() == Some(u64::from(version)))
        .unwrap();
    let blob = B64.decode(v["wrapped_key"].as_str().unwrap()).unwrap();
    let wrapped = WrappedDek::from_bytes(blob).unwrap();
    let binding = Binding {
        org_id: *t.org.as_bytes(),
        secret_id: *key.as_bytes(),
        version,
        purpose: Purpose::DekWrap,
    };
    let seed = KeyWrapper::unwrap(&wrapper(), &wrapped, &binding)
        .await
        .unwrap();
    stored(spec, seed, v)
}

async fn material_by(t: &T, key: &str, status: StatusCode) -> Value {
    t.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &t.org.to_string())
        .get(&format!(
            "/internal/v1/kms/keys/{key}/material?agent_id={}",
            t.agent
        ))
        .await
        .expect(status)
        .body
}

/// The gateway asks for a key by the public id agents are given (`kms_...`); the uuid still works, and another
/// org's or an unknown public id is a plain 404.
#[tokio::test]
async fn material_is_found_by_the_public_id() {
    let t = start().await;
    let (key, _) = create(&t, "by-public-id", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    let by_uuid = material_by(&t, &key.to_string(), StatusCode::OK).await;
    let public = by_uuid["public_id"].as_str().unwrap().to_owned();
    assert!(public.starts_with("kms_"), "{public}");
    assert_eq!(t.w.internal_id(&public).await, key);
    let by_public = material_by(&t, &public, StatusCode::OK).await;
    assert_eq!(by_public["key_id"], key.to_string());
    assert_eq!(by_public["public_id"], public);
    assert_eq!(by_public["versions"].as_array().unwrap().len(), 1);
    material_by(&t, "kms_ZzZzZzZzZzZzZz", StatusCode::NOT_FOUND).await;
    material_by(&t, "sec_ZzZzZzZzZzZzZz", StatusCode::NOT_FOUND).await;
}

#[tokio::test]
async fn signatures_verify_with_the_public_key() {
    let t = start().await;
    for spec in [
        "ml-dsa-65",
        "ml-dsa-87",
        "ed25519+ml-dsa-65",
        "ed25519",
        "ecdsa-p256",
        "rsa-3072",
    ] {
        let (key, body) = create(&t, &format!("sign-{}", spec.replace('+', "-")), spec).await;
        assert_eq!(body["usage"], "sign_verify");
        grant(&t, key, &["sign"]).await;
        let m = material(&t, key).await;
        let r = ring(&t, &m).await;

        let pk =
            t.w.anonymous()
                .dev(t.org)
                .get(&format!("/v1/kms/keys/{key}/public-key"))
                .await
                .expect(StatusCode::OK);
        assert_eq!(
            B64.decode(pk.body["public_key"].as_str().unwrap()).unwrap(),
            r.public_key(1).unwrap(),
            "{spec}"
        );

        let msg = b"release v2.4.0 sha256:9f2c";
        let sig = r.sign(msg).unwrap();
        let check = |message: &[u8], signature: &[u8]| json!({ "message": B64.encode(message), "signature": B64.encode(signature) });
        let ok =
            t.w.anonymous()
                .dev(t.org)
                .post(&format!("/v1/kms/keys/{key}/verify"), check(msg, &sig))
                .await
                .expect(StatusCode::OK);
        assert_eq!(ok.body["valid"], true, "{spec}");
        assert_eq!(ok.body["key_version"], 1);
        let bad =
            t.w.anonymous()
                .dev(t.org)
                .post(
                    &format!("/v1/kms/keys/{key}/verify"),
                    check(b"release v2.4.1", &sig),
                )
                .await
                .expect(StatusCode::OK);
        assert_eq!(bad.body["valid"], false, "{spec}");
        // A signature made while tokens named the key's uuid still verifies.
        let mut legacy = KeyRing::new(*key.as_bytes(), r.spec(), 1, 1);
        legacy.insert(1, uuid_material(&t, &m, 1).await).unwrap();
        let old = legacy.sign(msg).unwrap();
        let ok =
            t.w.anonymous()
                .dev(t.org)
                .post(&format!("/v1/kms/keys/{key}/verify"), check(msg, &old))
                .await
                .expect(StatusCode::OK);
        assert_eq!(ok.body["valid"], true, "{spec}");
    }
    // An encryption key has a public key too (X-Wing) but does not verify.
    let (xw, _) = create(&t, "inbox", "x-wing").await;
    t.w.anonymous()
        .dev(t.org)
        .get(&format!("/v1/kms/keys/{xw}/public-key"))
        .await
        .expect(StatusCode::OK);
    // A symmetric key has none.
    let (aes, _) = create(&t, "plain", "aes-256-gcm").await;
    t.w.anonymous()
        .dev(t.org)
        .get(&format!("/v1/kms/keys/{aes}/public-key"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

/// Grants: operations must fit the spec, one per agent and key, expired ones give nothing, removal stops use.
#[tokio::test]
async fn grants_decide_what_an_agent_gets() {
    let t = start().await;
    let (key, _) = create(&t, "macs", "hmac-sha-256").await;
    let uri = format!("/v1/kms/keys/{key}/grants");
    let dev = || t.w.anonymous().dev(t.org);

    dev()
        .post(
            &uri,
            json!({ "agent_id": t.agent, "operations": ["encrypt"] }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    dev()
        .post(&uri, json!({ "agent_id": t.agent, "operations": [] }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    dev()
        .post(
            &uri,
            json!({ "agent_id": Uuid::now_v7(), "operations": ["generate_mac"] }),
        )
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let g = grant(&t, key, &["generate_mac"]).await;
    let gid = id_of(&t, &g["id"]).await;
    dev()
        .post(
            &uri,
            json!({ "agent_id": t.agent, "operations": ["verify_mac"] }),
        )
        .await
        .expect(StatusCode::CONFLICT);

    let changed = dev()
        .patch(
            &format!("{uri}/{gid}"),
            json!({ "operations": ["verify_mac", "generate_mac"] }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        changed.body["operations"],
        json!(["generate_mac", "verify_mac"])
    );

    // An expired grant gives nothing.
    t.w.exec(
        "UPDATE kms_key_grants SET expires_at = now() - interval '1 minute' WHERE id = $1",
        &[gid],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations"], json!([]));
    assert_eq!(m["versions"], json!([]));
    dev()
        .patch(&format!("{uri}/{gid}"), json!({ "clear_expiry": true }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        material(&t, key).await["versions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    dev()
        .delete(&format!("{uri}/{gid}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(material(&t, key).await["versions"], json!([]));
    // The row moved to deleted_rows, it was not dropped.
    assert_eq!(t.w.count("kms_key_grants", t.org, "true").await, 0);
    let mut c = t.w.pg.admin().await;
    let kept: i64 =
        sql::query_scalar("SELECT count(*) FROM deleted_rows WHERE table_name = 'kms_key_grants'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(kept, 1);
}

/// Off, pending deletion, cancelled: the gateway gets versions only while the key is enabled.
#[tokio::test]
async fn disabled_and_deleted_keys_serve_nothing() {
    let t = start().await;
    let (key, _) = create(&t, "archive", "aes-256-gcm").await;
    grant(&t, key, &["decrypt"]).await;
    let dev = || t.w.anonymous().dev(t.org);
    let uri = format!("/v1/kms/keys/{key}");

    let off = dev()
        .patch(&uri, json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(off.body["state"], "disabled");
    let m = material(&t, key).await;
    assert_eq!(m["state"], "disabled");
    assert_eq!(m["versions"], json!([]));
    dev()
        .patch(&uri, json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);

    dev()
        .post(&format!("{uri}/deletion"), json!({ "waiting_days": 3 }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let pending = dev()
        .post(&format!("{uri}/deletion"), json!({ "waiting_days": 7 }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(pending.body["state"], "pending_deletion");
    assert!(pending.body["deletion_at"].is_string());
    assert_eq!(material(&t, key).await["versions"], json!([]));
    // Pending deletion takes no on/off and no rotation.
    dev()
        .patch(&uri, json!({ "enabled": true }))
        .await
        .expect(StatusCode::CONFLICT);
    dev()
        .post(&format!("{uri}/rotate"), json!({}))
        .await
        .expect(StatusCode::CONFLICT);

    let back = dev()
        .delete(&format!("{uri}/deletion"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(back.body["state"], "disabled");
    dev()
        .patch(&uri, json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        material(&t, key).await["versions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Past its date a deletion cannot be taken back.
    dev()
        .post(&format!("{uri}/deletion"), json!({}))
        .await
        .expect(StatusCode::OK);
    t.w.exec(
        "UPDATE kms_keys SET deletion_at = now() - interval '1 second' WHERE id = $1",
        &[key],
    )
    .await;
    dev()
        .delete(&format!("{uri}/deletion"))
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(material(&t, key).await["versions"], json!([]));
}

/// A key due for rotation gets its next version the next time the gateway reads it, with a ledger entry.
#[tokio::test]
async fn scheduled_rotation_happens_on_read() {
    let t = start().await;
    let r =
        t.w.anonymous()
            .dev(t.org)
            .post(
                "/v1/kms/keys",
                json!({ "project_id": t.project, "name": "rolling", "rotation_days": 90 }),
            )
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(r.body["rotation_days"], 90);
    assert!(r.body["next_rotation_at"].is_string());
    let key = id_of(&t, &r.body["id"]).await;
    grant(&t, key, &["encrypt"]).await;
    assert_eq!(material(&t, key).await["primary_version"], 1);

    t.w.exec(
        "UPDATE kms_keys SET next_rotation_at = now() - interval '1 second' WHERE id = $1",
        &[key],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["primary_version"], 2);
    assert_eq!(
        material(&t, key).await["primary_version"],
        2,
        "once per period"
    );
    let rotations: Vec<_> =
        t.w.ledger(t.org)
            .await
            .into_iter()
            .filter(|(k, ..)| k == "kms.key_rotated")
            .collect();
    assert_eq!(rotations.len(), 1);
    assert!(
        rotations[0].1.contains("kms_rotation"),
        "{:?}",
        rotations[0]
    );

    // Turning the schedule off clears the date.
    let off =
        t.w.anonymous()
            .dev(t.org)
            .patch(
                &format!("/v1/kms/keys/{key}"),
                json!({ "rotation_days": 0 }),
            )
            .await
            .expect(StatusCode::OK);
    assert!(off.body["rotation_days"].is_null());
    assert!(off.body["next_rotation_at"].is_null());
}

/// The gateway records each use; a refusal needs a reason from the closed list; the routes need the token.
#[tokio::test]
async fn uses_are_recorded() {
    let t = start().await;
    let (key, _) = create(&t, "tokens", "aes-256-gcm").await;
    let gw = || {
        t.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &t.org.to_string())
    };
    let ok = gw()
        .post(
            "/internal/v1/kms/events",
            json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": "ok", "key_version": 1 }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert!(ok.body["seq"].is_number());
    gw().post(
        "/internal/v1/kms/events",
        json!({ "agent_id": t.agent, "key_id": key, "operation": "decrypt", "outcome": "denied", "reason": "no_grant" }),
    )
    .await
    .expect(StatusCode::CREATED);
    gw().post(
        "/internal/v1/kms/events",
        json!({ "agent_id": t.agent, "key_id": key, "operation": "decrypt", "outcome": "denied" }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    gw().post(
        "/internal/v1/kms/events",
        json!({ "agent_id": t.agent, "key_id": key, "operation": "decrypt", "outcome": "denied", "reason": "because" }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);
    gw().post(
        "/internal/v1/kms/events",
        json!({ "agent_id": t.agent, "key_id": key, "operation": "launch", "outcome": "ok" }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    let used: Vec<_> =
        t.w.ledger(t.org)
            .await
            .into_iter()
            .filter(|(k, ..)| k == "kms.used")
            .collect();
    assert_eq!(used.len(), 2);
    assert!(used[0].3.contains("encrypt"), "{:?}", used[0]);
    assert!(used[1].3.contains("no_grant"), "{:?}", used[1]);

    // Without the service token: 401, before anything else.
    t.w.anonymous()
        .header("x-locksmith-org", &t.org.to_string())
        .get(&format!(
            "/internal/v1/kms/keys/{key}/material?agent_id={}",
            t.agent
        ))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    t.w.anonymous()
        .dev(t.org)
        .post(
            "/internal/v1/kms/events",
            json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": "ok" }),
        )
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

/// Members see keys and cannot manage them; another workspace sees nothing; without a key service, no key.
#[tokio::test]
async fn who_sees_and_who_manages() {
    let t = start().await;
    let (key, _) = create(&t, "shared", "ml-dsa-65").await;

    let mia = t.w.person("mia").await;
    t.w.plant(t.org, mia.id, "member").await;
    let as_mia = || t.w.as_("mia").org(t.org);
    let seen = as_mia().get(&format!("/v1/kms/keys/{key}")).await;
    assert_eq!(seen.status, StatusCode::OK, "{}", seen.body);
    as_mia()
        .post(&format!("/v1/kms/keys/{key}/rotate"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let refused = as_mia()
        .post(
            "/v1/kms/keys",
            json!({ "project_id": t.project, "name": "mine" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    // In the open build every member is an admin of every project, which does not let her manage
    // keys: the refusal names who does, not "the project's admins".
    assert_eq!(
        refused.body["detail"],
        "Only workspace owners and admins manage this project's keys."
    );
    as_mia()
        .post(
            &format!("/v1/kms/keys/{key}/grants"),
            json!({ "agent_id": t.agent, "operations": ["sign"] }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);

    // Another workspace: the key does not exist there, nor does the gateway find it.
    let other =
        t.w.anonymous()
            .post("/v1/orgs", json!({ "name": "elsewhere" }))
            .await
            .expect(StatusCode::CREATED);
    let other = t.w.internal_id(other.body["id"].as_str().unwrap()).await;
    t.w.anonymous()
        .dev(other)
        .get(&format!("/v1/kms/keys/{key}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    t.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &other.to_string())
        .get(&format!(
            "/internal/v1/kms/keys/{key}/material?agent_id={}",
            t.agent
        ))
        .await
        .expect(StatusCode::NOT_FOUND);

    let bare = start_with(false).await;
    bare.w
        .anonymous()
        .dev(bare.org)
        .post(
            "/v1/kms/keys",
            json!({ "project_id": bare.project, "name": "nope" }),
        )
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(bare.w.count("kms_keys", bare.org, "true").await, 0);
}

#[tokio::test]
async fn an_unknown_spec_is_answered_with_every_spec_there_is() {
    let t = start().await;
    let refused =
        t.w.anonymous()
            .dev(t.org)
            .post(
                "/v1/kms/keys",
                json!({ "project_id": t.project, "name": "k", "spec": "rsa-2048" }),
            )
            .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let detail = refused.body["detail"].as_str().unwrap();
    for spec in KeySpec::ALL {
        assert!(detail.contains(spec.as_str()), "{detail}");
    }
}

/// A plan may cap how many keys a workspace keeps; a key past its deletion date no longer counts. Every spec is on
/// every plan.
#[tokio::test]
async fn a_plan_limit_counts_live_keys() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_keys": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "only", "ed25519+ml-dsa-65").await;
    let over =
        t.w.anonymous()
            .dev(t.org)
            .post(
                "/v1/kms/keys",
                json!({ "project_id": t.project, "name": "second", "spec": "x-wing" }),
            )
            .await;
    assert_eq!(over.status, StatusCode::FORBIDDEN, "{}", over.body);
    assert!(
        over.body["type"].as_str().unwrap().contains("plan"),
        "{}",
        over.body
    );

    // Pending deletion still counts until its date; after it, the slot is free.
    t.w.anonymous()
        .dev(t.org)
        .post(&format!("/v1/kms/keys/{key}/deletion"), json!({}))
        .await
        .expect(StatusCode::OK);
    t.w.anonymous()
        .dev(t.org)
        .post(
            "/v1/kms/keys",
            json!({ "project_id": t.project, "name": "second", "spec": "x-wing" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.exec(
        "UPDATE kms_keys SET deletion_at = now() - interval '1 second' WHERE id = $1",
        &[key],
    )
    .await;
    create(&t, "second", "x-wing").await;
    let e =
        t.w.anonymous()
            .dev(t.org)
            .get("/v1/entitlements")
            .await
            .expect(StatusCode::OK);
    assert_eq!(e.body["usage"]["kms_keys"], 1);
    assert_eq!(e.body["limits"]["kms_keys"], 1);
}

/// A monthly cap on operations: only uses that went through count, and once the month's
/// count reaches the cap the gateway gets no versions and a flag saying why.
#[tokio::test]
async fn a_plan_limit_caps_operations_a_month() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_operations_per_month": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "capped", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    let event = |outcome: &str| {
        let mut body = json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": outcome });
        if outcome == "ok" {
            body["key_version"] = json!(1);
        } else {
            body["reason"] = json!("no_grant");
        }
        body
    };
    let gw = || {
        t.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &t.org.to_string())
    };

    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);

    // A refusal is recorded but does not count.
    gw().post("/internal/v1/kms/events", event("denied"))
        .await
        .expect(StatusCode::CREATED);
    gw().post("/internal/v1/kms/events", event("ok"))
        .await
        .expect(StatusCode::CREATED);
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);

    gw().post("/internal/v1/kms/events", event("ok"))
        .await
        .expect(StatusCode::CREATED);
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], true, "{m}");
    assert_eq!(m["versions"], json!([]));
    // Reaching the limit placed one workspace hold that stops key operations, and the ledger says so.
    let live = "key = 'kms.ops' AND stops = ARRAY['kms_ops'] AND lifted_at IS NULL";
    assert_eq!(t.w.count("workspace_holds", t.org, live).await, 1);
    assert_eq!(
        t.w.count("audit_events", t.org, "kind = 'workspace.held'")
            .await,
        1
    );

    let e =
        t.w.anonymous()
            .dev(t.org)
            .get("/v1/entitlements")
            .await
            .expect(StatusCode::OK);
    assert_eq!(e.body["usage"]["kms_operations_this_month"], 2);
    assert_eq!(e.body["limits"]["kms_operations_per_month"], 2);

    // A new month starts the count again.
    t.w.exec(
        "UPDATE kms_usage SET month = (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month')::date",
        &[],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    // ... and lifts the hold.
    assert_eq!(t.w.count("workspace_holds", t.org, live).await, 0);
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'kms.ops' AND lifted_at IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        t.w.count("audit_events", t.org, "kind = 'workspace.released'")
            .await,
        1
    );
}

#[tokio::test]
async fn a_higher_plan_lifts_the_operations_hold() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_operations_per_month": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "upgraded", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    t.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &t.org.to_string())
        .post(
            "/internal/v1/kms/events",
            json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": "ok", "key_version": 1 }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(material(&t, key).await["operations_limit_reached"], true);
    // The plan now has no operations limit: the next read lifts the hold and hands out the key.
    t.w.exec("UPDATE plans SET limits = '{}' WHERE id = 'free'", &[])
        .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'kms.ops' AND lifted_at IS NULL"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn any_hold_that_stops_key_operations_refuses_them() {
    let t = start().await;
    let (key, _) = create(&t, "quarantined", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    // A hold another owner placed, as a security quarantine would: it names the KMS stop.
    t.w.exec(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'security.quarantine', ARRAY['kms_ops'], 'Quarantined', 'service:control_plane')",
        &[t.org],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], true, "{m}");
    assert_eq!(m["versions"], json!([]));
    // The KMS lifts only its own hold.
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'security.quarantine' AND lifted_at IS NULL"
        )
        .await,
        1
    );
}

/// The workspace's defaults: a new key without `rotation_days` takes the default rotation, a deletion without
/// `waiting_days` the default wait; only owners and admins change them, and a change is on the ledger.
#[tokio::test]
async fn workspace_defaults_shape_new_keys_and_deletions() {
    let t = start().await;
    let dev = || t.w.anonymous().dev(t.org);

    let d = dev().get("/v1/kms/defaults").await.expect(StatusCode::OK);
    assert_eq!(d.body, json!({ "rotation_days": 90, "deletion_days": 30 }));
    let (_, first) = create(&t, "first", "aes-256-gcm").await;
    assert_eq!(first["rotation_days"], json!(90));

    // Out of range is refused and changes nothing.
    dev()
        .put("/v1/kms/defaults", json!({ "rotation_days": 4000 }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    dev()
        .put("/v1/kms/defaults", json!({ "deletion_days": 3 }))
        .await
        .expect(StatusCode::BAD_REQUEST);

    let set = dev()
        .put(
            "/v1/kms/defaults",
            json!({ "rotation_days": 0, "deletion_days": 7 }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        set.body,
        json!({ "rotation_days": null, "deletion_days": 7 })
    );
    // A field left out keeps its value.
    let kept = dev()
        .put("/v1/kms/defaults", json!({ "rotation_days": 180 }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        kept.body,
        json!({ "rotation_days": 180, "deletion_days": 7 })
    );

    let (key, second) = create(&t, "second", "aes-256-gcm").await;
    assert_eq!(second["rotation_days"], json!(180));
    // The request still decides when it says: 0 is manual only.
    let manual = dev()
        .post(
            "/v1/kms/keys",
            json!({ "project_id": t.project, "name": "manual", "rotation_days": 0 }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert!(manual.body["rotation_days"].is_null());
    assert!(manual.body["next_rotation_at"].is_null());

    // The deletion waits the default 7 days.
    dev()
        .post(&format!("/v1/kms/keys/{key}/deletion"), json!({}))
        .await
        .expect(StatusCode::OK);
    let mut c = t.w.pg.admin().await;
    let wait: f64 = sql::query_scalar(
        "SELECT (extract(epoch FROM deletion_at - now()) / 86400)::float8 FROM kms_keys WHERE id = $1",
    )
    .bind(key)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!((6.9..=7.0).contains(&wait), "{wait}");

    // A member reads the defaults but does not change them.
    let mia = t.w.person("mia").await;
    t.w.plant(t.org, mia.id, "member").await;
    let as_mia = || t.w.as_("mia").org(t.org);
    as_mia()
        .get("/v1/kms/defaults")
        .await
        .expect(StatusCode::OK);
    as_mia()
        .put("/v1/kms/defaults", json!({ "rotation_days": 30 }))
        .await
        .expect(StatusCode::FORBIDDEN);

    let changes: Vec<_> =
        t.w.ledger(t.org)
            .await
            .into_iter()
            .filter(|(k, ..)| k == "kms.defaults_changed")
            .collect();
    assert_eq!(
        changes.len(),
        2,
        "one entry per change that changed something"
    );
}
