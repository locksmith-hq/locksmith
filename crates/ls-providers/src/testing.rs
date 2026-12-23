//! Test support (feature `testing`): an in-memory provider and the conformance suite every adapter runs.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::Manifest;
use crate::model::{Item, PutResult, RemoteKey, Scope, SecretBytes};

/// A provider that keeps entries in memory. Its capabilities are the manifest's, so a test can play a write-only
/// or no-delete provider.
pub struct MemoryProvider {
    manifest: Arc<Manifest>,
    store: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
    next_id: Mutex<u64>,
    /// Calls fail with this kind while it is set (to test retries and reporting).
    pub fail_with: Mutex<Option<(ProviderError, u32)>>,
}

impl MemoryProvider {
    pub fn new(manifest: Arc<Manifest>) -> Self {
        Self {
            manifest,
            store: Mutex::new(BTreeMap::new()),
            next_id: Mutex::new(1),
            fail_with: Mutex::new(None),
        }
    }

    /// Put an entry directly (an entry that existed before Locksmith).
    pub fn seed(&self, name: &str, value: &str) {
        let id = self.id();
        self.store
            .lock()
            .unwrap()
            .insert(name.to_owned(), (id, value.as_bytes().to_vec()));
    }

    /// An entry's value, for assertions.
    pub fn value(&self, name: &str) -> Option<String> {
        self.store
            .lock()
            .unwrap()
            .get(name)
            .map(|(_, v)| String::from_utf8(v.clone()).unwrap())
    }

    pub fn names(&self) -> Vec<String> {
        self.store.lock().unwrap().keys().cloned().collect()
    }

    /// Fail the next `times` calls with `e`.
    pub fn fail_next(&self, e: ProviderError, times: u32) {
        *self.fail_with.lock().unwrap() = Some((e, times));
    }

    fn id(&self) -> String {
        let mut n = self.next_id.lock().unwrap();
        *n += 1;
        format!("id-{n}")
    }

    fn maybe_fail(&self) -> Result<(), ProviderError> {
        let mut f = self.fail_with.lock().unwrap();
        if let Some((e, n)) = *f {
            *f = if n > 1 { Some((e, n - 1)) } else { None };
            return Err(e);
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for MemoryProvider {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    async fn list(&self, _scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        self.maybe_fail()?;
        Ok(self
            .store
            .lock()
            .unwrap()
            .iter()
            .map(|(k, (id, _))| RemoteKey {
                name: k.clone(),
                remote_id: Some(id.clone()),
                metadata: BTreeMap::new(),
            })
            .collect())
    }

    async fn get(&self, _scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        if self.manifest.capabilities.write_only {
            return Err(ProviderError::Unsupported);
        }
        self.maybe_fail()?;
        let s = self.store.lock().unwrap();
        Ok(keys
            .iter()
            .filter_map(|k| {
                s.get(&k.name)
                    .map(|(_, v)| Item::new(k.clone(), SecretBytes::new(v.clone())))
            })
            .collect())
    }

    async fn put(&self, _scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        if !self.manifest.capabilities.sync_out {
            return Err(ProviderError::Unsupported);
        }
        self.maybe_fail()?;
        let mut out = Vec::new();
        for i in items {
            let existing = self
                .store
                .lock()
                .unwrap()
                .get(&i.key.name)
                .map(|(id, _)| id.clone());
            let id = existing.unwrap_or_else(|| self.id());
            self.store
                .lock()
                .unwrap()
                .insert(i.key.name.clone(), (id.clone(), i.value.expose().to_vec()));
            out.push(PutResult {
                name: i.key.name.clone(),
                remote_id: Some(id),
            });
        }
        Ok(out)
    }

    async fn put_new(
        &self,
        scope: &Scope,
        items: Vec<Item>,
    ) -> Result<Vec<PutResult>, ProviderError> {
        self.maybe_fail()?;
        if items.iter().any(|i| self.value(&i.key.name).is_some()) {
            return Err(ProviderError::Conflict);
        }
        self.put(scope, items).await
    }

    async fn delete(&self, _scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        if !self.manifest.capabilities.delete {
            return Err(ProviderError::Unsupported);
        }
        self.maybe_fail()?;
        let mut s = self.store.lock().unwrap();
        for k in keys {
            s.remove(&k.name);
        }
        Ok(())
    }
}

/// The conformance suite: what every adapter must do, whatever its provider. Runs against an empty scope.
/// Panics with the name of the step that failed.
pub async fn conformance(p: &dyn Provider, scope: &Scope) {
    let caps = p.manifest().capabilities.clone();
    // As a sync spells it: a provider may not take `_`.
    let naming = &p.manifest().naming;
    let name = &naming.spell("LS_CONFORMANCE_KEY");
    let missing = &naming.spell("LS_CONFORMANCE_MISSING");
    let value = "conformance-value-1";

    let before = p.list(scope).await.expect("list on an empty scope");
    assert!(
        before.iter().all(|k| k.name != *name),
        "list: scope is not empty"
    );

    if caps.sync_out {
        let out = p
            .put(
                scope,
                vec![Item::new(
                    RemoteKey::named(name),
                    SecretBytes::new(value.as_bytes().to_vec()),
                )],
            )
            .await
            .expect("put a new key");
        assert_eq!(out.len(), 1, "put answers one result per item");
        let listed = p.list(scope).await.expect("list after put");
        let key = listed
            .iter()
            .find(|k| k.name == *name)
            .expect("list shows the key put")
            .clone();

        if !caps.write_only && (caps.import || caps.reference) {
            let got = p
                .get(scope, std::slice::from_ref(&key))
                .await
                .expect("get the key put");
            assert_eq!(got.len(), 1, "get answers the key");
            assert_eq!(got[0].value_str(), Some(value), "get answers the value put");
        }

        let mut again = key.clone();
        if again.remote_id.is_none() {
            again.remote_id = out[0].remote_id.clone();
        }
        p.put(
            scope,
            vec![Item::new(
                again,
                SecretBytes::new(b"conformance-value-2".to_vec()),
            )],
        )
        .await
        .expect("put an existing key (update)");
        if !caps.write_only && (caps.import || caps.reference) {
            let got = p
                .get(scope, std::slice::from_ref(&key))
                .await
                .expect("get after update");
            assert_eq!(
                got[0].value_str(),
                Some("conformance-value-2"),
                "update changed the value"
            );
        }

        if caps.delete {
            let listed = p.list(scope).await.expect("list before delete");
            let key = listed
                .iter()
                .find(|k| k.name == *name)
                .expect("key still listed")
                .clone();
            p.delete(scope, std::slice::from_ref(&key))
                .await
                .expect("delete");
            let after = p.list(scope).await.expect("list after delete");
            assert!(
                after.iter().all(|k| k.name != *name),
                "delete removed the key"
            );
            p.delete(scope, std::slice::from_ref(&key))
                .await
                .expect("deleting a missing key is not an error");
        }
    }

    if caps.import || caps.reference {
        let missing = p
            .get(scope, &[RemoteKey::named(missing)])
            .await
            .expect("get a missing key");
        assert!(
            missing.is_empty(),
            "get leaves out keys the provider does not have"
        );
    }
}
