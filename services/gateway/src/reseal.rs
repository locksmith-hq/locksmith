//! Re-sealing browser-sealed data keys to post-quantum seal keys.
//!
//! A version sealed in the browser before X-Wing holds its data key as an A0-7 `alg_id` 3 blob:
//! HPKE with X25519 to the environment's old seal key. A copy of the database taken today could be
//! opened by a quantum computer later, so the gateway, the only service whose KMS credential may
//! unwrap a seal private key, moves each one to the environment's X-Wing key:
//!
//! 1. list the org's pending versions (`GET /internal/v1/reseal/pending`);
//! 2. for each, unwrap the old seal private key (KMS binding: org, environment, version 0) and open
//!    the data key, exactly as a read does;
//! 3. get the environment's X-Wing key with its private half KMS-wrapped
//!    (`GET /internal/v1/environments/{id}/reseal-key`) and unwrap it under the same binding. The
//!    public key is derived from that private key, so a control plane cannot slip in a key of its
//!    own: a key not wrapped by the KMS for this environment does not unwrap;
//! 4. seal the data key to it (`alg_id` 4), check the new blob opens to the same key, and store it
//!    (`PUT /internal/v1/secrets/{id}/versions/{n}/wrapped-dek`).
//!
//! The ciphertext never changes. [`sweep`] runs once when an org's app is built (each cold start of
//! a Lambda, each start of a long-running gateway), so every org that uses the gateway is moved
//! over; a version that fails is tried again on the next run. Nothing here logs or returns key
//! material: counts and ids only.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{
    Binding, DataKey, KeyId, Purpose, SealKeyKind, SealPrivateKey, WrappedDek, open_dek_hpke,
    seal_dek_hpke,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decrypt::{BoxFuture, ControlPlane, Internal, MaterialSource, Unwrapper};

/// Largest answer read from the re-seal routes (100 ids, or one wrapped key).
const MAX_RESPONSE: usize = 64 * 1024;
/// At most this many rounds per sweep (100 versions each).
const MAX_ROUNDS: usize = 20;
/// Longest one control-plane read of the pending list, or one version's re-seal, may take. A step
/// that runs over is given up (that version counts as failed and is tried again next run), so a
/// stalled control plane or KMS never holds the sweep, and the task it runs in, forever.
const STEP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The environment's X-Wing seal key, private half still KMS-wrapped.
pub struct Target {
    pub key_id: Uuid,
    pub wrapped: WrappedDek,
}

/// What the control plane did with a re-sealed data key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    Stored,
    /// Already re-sealed, or the environment's key changed meanwhile: tried again next run.
    Conflict,
}

/// The control plane's re-seal routes, as the gateway uses them.
pub trait ResealStore: MaterialSource {
    fn pending(&self) -> BoxFuture<'_, Result<Vec<(Uuid, u32)>, Internal>>;
    fn target(&self, environment_id: Uuid) -> BoxFuture<'_, Result<Target, Internal>>;
    fn store(
        &self,
        secret_id: Uuid,
        version: u32,
        key_id: Uuid,
        blob: Vec<u8>,
    ) -> BoxFuture<'_, Result<Stored, Internal>>;
}

#[derive(Deserialize)]
struct PendingJson {
    items: Vec<VersionJson>,
}

#[derive(Deserialize)]
struct VersionJson {
    secret_id: Uuid,
    version: u32,
}

#[derive(Deserialize)]
struct TargetJson {
    key_id: Uuid,
    environment_id: Uuid,
    wrap_key_id: String,
    wrapped_key: String,
}

#[derive(Serialize)]
struct StoreJson {
    key_id: Uuid,
    wrapped_dek: String,
}

impl ResealStore for ControlPlane {
    fn pending(&self) -> BoxFuture<'_, Result<Vec<(Uuid, u32)>, Internal>> {
        Box::pin(async move {
            let body = self
                .internal_get("internal/v1/reseal/pending", MAX_RESPONSE)
                .await?;
            let p: PendingJson =
                serde_json::from_slice(&body).map_err(|_| Internal::BadResponse)?;
            Ok(p.items
                .into_iter()
                .map(|v| (v.secret_id, v.version))
                .collect())
        })
    }

    fn target(&self, environment_id: Uuid) -> BoxFuture<'_, Result<Target, Internal>> {
        Box::pin(async move {
            let path = format!("internal/v1/environments/{environment_id}/reseal-key");
            let body = self.internal_get(&path, MAX_RESPONSE).await?;
            parse_target(&body, environment_id)
        })
    }

    fn store(
        &self,
        secret_id: Uuid,
        version: u32,
        key_id: Uuid,
        blob: Vec<u8>,
    ) -> BoxFuture<'_, Result<Stored, Internal>> {
        Box::pin(async move {
            let path = format!("internal/v1/secrets/{secret_id}/versions/{version}/wrapped-dek");
            let body = serde_json::to_vec(&StoreJson {
                key_id,
                wrapped_dek: B64.encode(blob),
            })
            .map_err(|_| Internal::BadResponse)?;
            let (status, _) = self.internal_put_json(&path, body, MAX_RESPONSE).await?;
            match status {
                204 => Ok(Stored::Stored),
                409 => Ok(Stored::Conflict),
                404 => Err(Internal::NotFound),
                401 | 403 => Err(Internal::Denied),
                400 => Err(Internal::BadResponse),
                _ => Err(Internal::Unavailable),
            }
        })
    }
}

/// Parse the reseal-key answer and check it names the environment asked about.
fn parse_target(body: &[u8], environment_id: Uuid) -> Result<Target, Internal> {
    let t: TargetJson = serde_json::from_slice(body).map_err(|_| Internal::BadResponse)?;
    if t.environment_id != environment_id {
        return Err(Internal::BadResponse);
    }
    let blob = B64
        .decode(&t.wrapped_key)
        .map_err(|_| Internal::BadResponse)?;
    let wrapped = WrappedDek::from_bytes(blob).map_err(|_| Internal::BadResponse)?;
    if wrapped.key_id().to_string() != t.wrap_key_id {
        return Err(Internal::BadResponse);
    }
    Ok(Target {
        key_id: t.key_id,
        wrapped,
    })
}

/// What re-sealing one version did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Resealed,
    /// Not an X25519-sealed version (any more), or the control plane said it changed meanwhile.
    Skipped,
}

/// Why a version was not re-sealed. Carries no key material and no response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResealError {
    /// The version's material could not be fetched.
    Material,
    /// The KMS refused to unwrap the old or the new seal key.
    Unwrap,
    /// The data key did not open, or the new blob did not open to it.
    Open,
    /// The environment's X-Wing key could not be fetched.
    Target,
    /// The control plane did not store the new blob.
    Store,
    /// The re-seal took longer than its time limit and was given up.
    Timeout,
}

/// Re-seal one version of `org` (see the module docs).
pub async fn reseal_version(
    org: Uuid,
    store: &dyn ResealStore,
    unwrapper: &dyn Unwrapper,
    secret_id: Uuid,
    version: u32,
) -> Result<Outcome, ResealError> {
    let material = store
        .fetch(secret_id, version)
        .await
        .map_err(|_| ResealError::Material)?;
    let Some(sealed) = material.sealed else {
        return Ok(Outcome::Skipped);
    };
    if sealed
        .blob
        .get(3)
        .copied()
        .and_then(SealKeyKind::from_alg_id)
        != Some(SealKeyKind::X25519)
    {
        return Ok(Outcome::Skipped);
    }
    let dek_binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *secret_id.as_bytes(),
        version,
        purpose: Purpose::DekWrap,
    };
    // Both seal keys' private halves are wrapped for (org, environment, version 0).
    let env_binding = Binding {
        secret_id: *sealed.environment_id.as_bytes(),
        version: 0,
        ..dek_binding
    };
    let old = unwrapper
        .unwrap_dek(&material.wrapped_dek, &env_binding)
        .await
        .map_err(|_| ResealError::Unwrap)?;
    let old = SealPrivateKey::from_secret(SealKeyKind::X25519, old);
    let dek = open_dek_hpke(&old, &dek_binding, &sealed.blob).map_err(|_| ResealError::Open)?;
    drop(old);

    let target = store
        .target(sealed.environment_id)
        .await
        .map_err(|_| ResealError::Target)?;
    let new = unwrapper
        .unwrap_dek(&target.wrapped, &env_binding)
        .await
        .map_err(|_| ResealError::Unwrap)?;
    let new = SealPrivateKey::from_secret(SealKeyKind::XWing, new);
    let key_id = KeyId(*target.key_id.as_bytes());
    let dek = DataKey::from_parts(key_id, dek);
    let blob = seal_dek_hpke(&dek, &new.public_key(), key_id, &dek_binding)
        .map_err(|_| ResealError::Open)?;
    // Never replace a key that opens with one that does not.
    let check = open_dek_hpke(&new, &dek_binding, &blob).map_err(|_| ResealError::Open)?;
    if check.expose() != dek.expose() {
        return Err(ResealError::Open);
    }
    drop((check, dek, new));

    match store.store(secret_id, version, target.key_id, blob).await {
        Ok(Stored::Stored) => Ok(Outcome::Resealed),
        Ok(Stored::Conflict) => Ok(Outcome::Skipped),
        Err(_) => Err(ResealError::Store),
    }
}

/// What one sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub resealed: usize,
    pub skipped: usize,
    pub failed: usize,
}

/// Re-seal every pending version of `org`, 100 at a time, until none is left, a round re-seals
/// nothing (the rest keep failing: tried again on the next run) or [`MAX_ROUNDS`] passed.
pub async fn sweep(
    org: Uuid,
    store: Arc<dyn ResealStore>,
    unwrapper: Arc<dyn Unwrapper>,
) -> Counts {
    sweep_with_timeout(org, store, unwrapper, STEP_TIMEOUT).await
}

/// [`sweep`], each step (the pending list, one version) bounded by `step`.
async fn sweep_with_timeout(
    org: Uuid,
    store: Arc<dyn ResealStore>,
    unwrapper: Arc<dyn Unwrapper>,
    step: std::time::Duration,
) -> Counts {
    let mut counts = Counts::default();
    for _ in 0..MAX_ROUNDS {
        let pending = match tokio::time::timeout(step, store.pending()).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::warn!(org.id = %org, reason = ?e, "re-seal: pending versions unavailable");
                break;
            }
            Err(_) => {
                tracing::warn!(org.id = %org, "re-seal: pending versions timed out");
                break;
            }
        };
        if pending.is_empty() {
            break;
        }
        let before = counts.resealed;
        for (secret_id, version) in pending {
            let one = reseal_version(org, store.as_ref(), unwrapper.as_ref(), secret_id, version);
            match tokio::time::timeout(step, one)
                .await
                .unwrap_or(Err(ResealError::Timeout))
            {
                Ok(Outcome::Resealed) => counts.resealed += 1,
                Ok(Outcome::Skipped) => counts.skipped += 1,
                Err(e) => {
                    counts.failed += 1;
                    tracing::warn!(
                        org.id = %org,
                        secret.id = %secret_id,
                        secret.version = version,
                        reason = ?e,
                        "re-seal: version not re-sealed"
                    );
                }
            }
        }
        if counts.resealed == before {
            break;
        }
    }
    if counts != Counts::default() {
        tracing::info!(
            org.id = %org,
            resealed = counts.resealed,
            skipped = counts.skipped,
            failed = counts.failed,
            "re-seal: X25519-sealed data keys moved to X-Wing"
        );
    }
    counts
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use ls_envelope::{SecretBytes, SecretKey32, WrapError, seal_dek_hpke, seal_version};

    use super::*;
    use crate::decrypt::testkit::seal;
    use crate::decrypt::{CacheSettings, Decryptor, DekCache, Material, MaterialError, SealedDek};

    const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
    const ENV: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000e1);
    const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b1);
    const OLD_KEY: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000c3);
    const NEW_KEY: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000c4);
    const OLD_PRIVATE: [u8; 32] = [3; 32];
    const NEW_PRIVATE: [u8; 32] = [4; 32];
    const VALUE: &[u8] = b"canary-reseal-77c1";

    /// The KMS-wrapped private halves: distinct blobs the fake KMS tells apart.
    fn wrapped_old() -> Vec<u8> {
        seal(ORG, OLD_KEY, 0, b"x").wrapped
    }
    fn wrapped_new() -> Vec<u8> {
        seal(ORG, NEW_KEY, 0, b"x").wrapped
    }

    fn binding(version: u32, purpose: Purpose) -> Binding {
        Binding {
            org_id: *ORG.as_bytes(),
            secret_id: *SECRET.as_bytes(),
            version,
            purpose,
        }
    }

    /// Hands back a seal private key, only for (org, environment, 0).
    struct Kms {
        calls: AtomicUsize,
    }

    impl Unwrapper for Kms {
        fn unwrap_dek<'a>(
            &'a self,
            w: &'a WrappedDek,
            b: &'a Binding,
        ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let env_ok = b.org_id == *ORG.as_bytes()
                && b.secret_id == *ENV.as_bytes()
                && b.version == 0
                && b.purpose == Purpose::DekWrap;
            let bytes = w.as_bytes().to_vec();
            Box::pin(async move {
                if !env_ok {
                    return Err(WrapError::Rejected { status: 400 });
                }
                if bytes == wrapped_old() {
                    Ok(SecretKey32::from_bytes(OLD_PRIVATE))
                } else if bytes == wrapped_new() {
                    Ok(SecretKey32::from_bytes(NEW_PRIVATE))
                } else {
                    Err(WrapError::Rejected { status: 400 })
                }
            })
        }
    }

    /// A stored version: ciphertext and the sealed data key.
    type Row = (Vec<u8>, Vec<u8>);

    /// One environment's versions as the control plane stores them, with its re-seal routes.
    struct Store {
        rows: Mutex<HashMap<(Uuid, u32), Row>>,
        target: Mutex<Vec<u8>>,
        conflict: AtomicBool,
        stores: AtomicUsize,
        /// Material fetches never answer (a stalled control plane).
        stall: AtomicBool,
    }

    impl Store {
        /// Version `version` of SECRET, sealed in the browser to the X25519 key.
        fn new(versions: u32) -> Self {
            let old = SealPrivateKey::from_secret(
                SealKeyKind::X25519,
                SecretKey32::from_bytes(OLD_PRIVATE),
            )
            .public_key();
            let mut rows = HashMap::new();
            for version in 1..=versions {
                let (ciphertext, dek) = seal_version(
                    &binding(version, Purpose::SecretPayload),
                    &SecretBytes::new(VALUE.to_vec()),
                )
                .unwrap()
                .into_parts();
                let blob = seal_dek_hpke(
                    &dek,
                    &old,
                    KeyId(*OLD_KEY.as_bytes()),
                    &binding(version, Purpose::DekWrap),
                )
                .unwrap();
                assert_eq!(blob.len(), 100);
                rows.insert((SECRET, version), (ciphertext, blob));
            }
            Self {
                rows: Mutex::new(rows),
                target: Mutex::new(wrapped_new()),
                conflict: AtomicBool::new(false),
                stores: AtomicUsize::new(0),
                stall: AtomicBool::new(false),
            }
        }

        fn alg(&self, version: u32) -> u8 {
            self.rows.lock().unwrap()[&(SECRET, version)].1[3]
        }
    }

    impl MaterialSource for Store {
        fn fetch(&self, s: Uuid, v: u32) -> BoxFuture<'_, Result<Material, MaterialError>> {
            let row = self.rows.lock().unwrap().get(&(s, v)).cloned();
            let stall = self.stall.load(Ordering::SeqCst);
            Box::pin(async move {
                if stall {
                    std::future::pending::<()>().await;
                }
                let (ciphertext, blob) = row.ok_or(MaterialError::NotFound)?;
                let private = if blob[3] == 3 {
                    wrapped_old()
                } else {
                    wrapped_new()
                };
                Ok(Material {
                    ciphertext,
                    wrapped_dek: WrappedDek::from_bytes(private).unwrap(),
                    sealed: Some(SealedDek {
                        environment_id: ENV,
                        blob,
                    }),
                })
            })
        }
    }

    impl ResealStore for Store {
        fn pending(&self) -> BoxFuture<'_, Result<Vec<(Uuid, u32)>, Internal>> {
            let mut p: Vec<_> = self
                .rows
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, (_, blob))| blob[3] == 3)
                .map(|(k, _)| *k)
                .collect();
            p.sort();
            Box::pin(async move { Ok(p) })
        }

        fn target(&self, environment_id: Uuid) -> BoxFuture<'_, Result<Target, Internal>> {
            let wrapped = self.target.lock().unwrap().clone();
            Box::pin(async move {
                assert_eq!(environment_id, ENV);
                Ok(Target {
                    key_id: NEW_KEY,
                    wrapped: WrappedDek::from_bytes(wrapped).unwrap(),
                })
            })
        }

        fn store(
            &self,
            secret_id: Uuid,
            version: u32,
            key_id: Uuid,
            blob: Vec<u8>,
        ) -> BoxFuture<'_, Result<Stored, Internal>> {
            self.stores.fetch_add(1, Ordering::SeqCst);
            let conflict = self.conflict.load(Ordering::SeqCst);
            Box::pin(async move {
                assert_eq!(key_id, NEW_KEY);
                assert_eq!(blob.len(), 1188);
                assert_eq!(blob[3], 4);
                assert_eq!(&blob[4..20], NEW_KEY.as_bytes());
                if conflict {
                    return Ok(Stored::Conflict);
                }
                let mut rows = self.rows.lock().unwrap();
                let row = rows.get_mut(&(secret_id, version)).unwrap();
                row.1 = blob;
                Ok(Stored::Stored)
            })
        }
    }

    async fn read(store: Arc<Store>, kms: Arc<Kms>, version: u32) -> Vec<u8> {
        let d = Decryptor::new(
            ORG,
            store,
            kms,
            Arc::new(DekCache::new(CacheSettings {
                ttl: std::time::Duration::ZERO,
                max_entries: 0,
            })),
        );
        d.decrypt(SECRET, version).await.unwrap().expose().to_vec()
    }

    #[tokio::test]
    async fn x25519_sealed_data_keys_move_to_xwing_and_still_open() {
        let store = Arc::new(Store::new(3));
        let kms = Arc::new(Kms {
            calls: AtomicUsize::new(0),
        });
        assert_eq!(read(store.clone(), kms.clone(), 2).await, VALUE);

        let counts = sweep(ORG, store.clone(), kms.clone()).await;
        assert_eq!(
            counts,
            Counts {
                resealed: 3,
                skipped: 0,
                failed: 0
            }
        );
        for version in 1..=3 {
            assert_eq!(store.alg(version), 4);
            assert_eq!(read(store.clone(), kms.clone(), version).await, VALUE);
        }
        // Nothing left: a second run stores nothing.
        assert_eq!(sweep(ORG, store.clone(), kms).await, Counts::default());
        assert_eq!(store.stores.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_stalled_version_times_out_as_failed_and_the_sweep_ends() {
        let store = Arc::new(Store::new(2));
        store.stall.store(true, Ordering::SeqCst);
        let kms = Arc::new(Kms {
            calls: AtomicUsize::new(0),
        });
        let counts = sweep_with_timeout(
            ORG,
            store.clone(),
            kms,
            std::time::Duration::from_millis(20),
        )
        .await;
        assert_eq!(
            counts,
            Counts {
                resealed: 0,
                skipped: 0,
                failed: 2
            }
        );
        assert_eq!(store.alg(1), 3, "left as it was, tried again next run");
    }

    /// A key the KMS did not wrap for this environment (one a control plane made up) does not
    /// unwrap, so nothing is sealed to it and the version keeps its X25519 blob.
    #[tokio::test]
    async fn a_key_the_kms_did_not_wrap_for_the_environment_is_never_used() {
        let store = Arc::new(Store::new(1));
        *store.target.lock().unwrap() = seal(ORG, Uuid::now_v7(), 0, b"x").wrapped;
        let kms = Arc::new(Kms {
            calls: AtomicUsize::new(0),
        });
        let r = reseal_version(ORG, store.as_ref(), kms.as_ref(), SECRET, 1).await;
        assert_eq!(r, Err(ResealError::Unwrap));
        let counts = sweep(ORG, store.clone(), kms.clone()).await;
        assert_eq!(counts.failed, 1);
        assert_eq!(counts.resealed, 0);
        assert_eq!(store.stores.load(Ordering::SeqCst), 0);
        assert_eq!(store.alg(1), 3);
        assert_eq!(read(store, kms, 1).await, VALUE);
    }

    /// Another org's binding opens nothing: the data key is bound to (org, secret, version).
    #[tokio::test]
    async fn another_org_cannot_reseal() {
        let store = Store::new(1);
        let kms = Kms {
            calls: AtomicUsize::new(0),
        };
        let r = reseal_version(Uuid::now_v7(), &store, &kms, SECRET, 1).await;
        assert_eq!(r, Err(ResealError::Unwrap));
        assert_eq!(store.stores.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_conflict_is_skipped_and_an_xwing_version_is_left_alone() {
        let store = Arc::new(Store::new(1));
        let kms = Arc::new(Kms {
            calls: AtomicUsize::new(0),
        });
        store.conflict.store(true, Ordering::SeqCst);
        let r = reseal_version(ORG, store.as_ref(), kms.as_ref(), SECRET, 1).await;
        assert_eq!(r, Ok(Outcome::Skipped));
        assert_eq!(store.alg(1), 3);

        store.conflict.store(false, Ordering::SeqCst);
        let r = reseal_version(ORG, store.as_ref(), kms.as_ref(), SECRET, 1).await;
        assert_eq!(r, Ok(Outcome::Resealed));
        let calls = kms.calls.load(Ordering::SeqCst);
        let r = reseal_version(ORG, store.as_ref(), kms.as_ref(), SECRET, 1).await;
        assert_eq!(r, Ok(Outcome::Skipped));
        assert_eq!(
            kms.calls.load(Ordering::SeqCst),
            calls,
            "no unwrap for an X-Wing version"
        );
    }

    #[test]
    fn the_target_must_name_the_environment_and_its_wrap_key() {
        let body = |env: Uuid, wrap: &str| {
            serde_json::json!({
                "key_id": NEW_KEY,
                "environment_id": env,
                "wrap_key_id": wrap,
                "wrapped_key": B64.encode(wrapped_new()),
            })
            .to_string()
        };
        let wrap = crate::decrypt::testkit::key().to_string();
        let t = parse_target(body(ENV, &wrap).as_bytes(), ENV).unwrap();
        assert_eq!(t.key_id, NEW_KEY);
        assert!(parse_target(body(Uuid::now_v7(), &wrap).as_bytes(), ENV).is_err());
        assert!(parse_target(body(ENV, "gateway:v9").as_bytes(), ENV).is_err());
        assert!(parse_target(b"{}", ENV).is_err());
    }
}
