//! Import from the other system (easier integrations S6c-2): a person copies the keys a sync's place holds into its
//! environment.
//!
//! The control plane marks the sync as importing and calls the sync's own run route; the spec then carries `import`
//! (`skip` or `overwrite`) and the environment's id, and [`crate::sync_run`] hands over here once it has signed in. This
//! module:
//!
//! 1. lists the provider's keys and keeps those whose names carry the sync's prefix and suffix (all of them when it has
//!    none), named without them;
//! 2. reads their values, and opens the environment's value of each name it already has, to tell an unchanged one;
//! 3. seals each value to write under a fresh data key bound to its secret and version (a new secret gets an id chosen
//!    here, version 1; a replaced one its next version), and the data key to the environment's X-Wing key, unwrapped
//!    with the KMS under the environment's binding as [`crate::version_restore`] does, so a control plane cannot slip
//!    in a key of its own;
//! 4. stores them all at once (`PUT /internal/v1/syncs/{sync_id}/imported`), which the control plane accepts only while
//!    the import runs, all or nothing.
//!
//! Values live in zeroizing types for the length of one request and never leave this process except sealed; the
//! answer and the logs carry counts only.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_envelope::{
    Binding, KeyId, Purpose, SealKeyKind, SealPrivateKey, open_dek_hpke, seal_dek_hpke,
    seal_version,
};
use ls_providers::manifest::{Manifest, Naming};
use ls_providers::{Provider, RemoteKey, Scope, SecretBytes};
use serde::Serialize;
use uuid::Uuid;

use crate::decrypt::{ControlPlane, Decryptor, Unwrapper};
use crate::reseal::ResealStore;

/// Most keys read in one import (the control plane stores at most as many).
pub const MAX_IMPORT: usize = 500;
/// Longest key name the environment takes (the control plane's `MAX_NAME_CHARS`).
const MAX_NAME_CHARS: usize = 200;
/// Largest answer read from the store route.
const MAX_RESPONSE: usize = 4 * 1024;

/// What an import is asked to do and where.
pub struct ImportJob<'a> {
    pub org: Uuid,
    pub sync_id: Uuid,
    pub environment_id: Uuid,
    /// Replace a key the environment already has (`overwrite`), or keep it (`skip`).
    pub overwrite: bool,
    pub prefix: &'a str,
    pub suffix: &'a str,
    /// `{env}` and `{project}` in the prefix and suffix.
    pub env_name: &'a str,
    pub project_name: &'a str,
    /// The environment's keys now: name, secret and latest version.
    pub existing: Vec<(String, Uuid, u32)>,
}

/// Counts, as the sync's report carries them.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Imported {
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub skipped: usize,
}

#[derive(Serialize)]
struct Stored {
    name: String,
    secret_id: Uuid,
    version: u32,
    key_id: Uuid,
    ciphertext: String,
    wrapped_dek: String,
}

#[derive(Serialize)]
struct StoredSet {
    entries: Vec<Stored>,
}

/// The environment's name for a remote key: without the prefix and suffix, or `None` when it does not carry them or
/// what is left cannot be a key name.
pub fn local_name(manifest: &Manifest, prefix: &str, suffix: &str, remote: &str) -> Option<String> {
    let naming = &manifest.naming;
    let (prefix, suffix) = (naming.spell(prefix), naming.spell(suffix));
    // Split by length, so an affix the provider holds in another case is still the affix.
    let same = |part: &str, affix: &str| naming.canonical(part) == naming.canonical(affix);
    let (head, rest) = remote.split_at_checked(prefix.len())?;
    let (local, tail) = rest.split_at_checked(rest.len().checked_sub(suffix.len())?)?;
    if !same(head, &prefix) || !same(tail, &suffix) {
        return None;
    }
    (!local.trim().is_empty() && local.chars().count() <= MAX_NAME_CHARS).then(|| {
        match naming.underscore {
            Some(c) => local.replace(c, "_"),
            None => local.to_owned(),
        }
    })
}

/// The environment's keys by the remote name each has. Of two that share one the first counts, as when a sync writes.
fn known_names<'a>(
    naming: &Naming,
    prefix: &str,
    suffix: &str,
    names: impl Iterator<Item = &'a str>,
) -> BTreeMap<String, &'a str> {
    let mut known = BTreeMap::new();
    for n in names {
        let remote = naming.spell(&format!("{prefix}{n}{suffix}"));
        known.entry(naming.canonical(&remote)).or_insert(n);
    }
    known
}

fn fill(s: &str, job: &ImportJob<'_>) -> String {
    s.replace("{env}", job.env_name)
        .replace("{project}", job.project_name)
}

/// Steps 1 to 4 of the module docs. Errors are short codes.
pub async fn import(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    decryptor: &Decryptor,
    provider: &dyn Provider,
    scope: &Scope,
    job: ImportJob<'_>,
    why: &(dyn Fn(&'static str) -> &'static str + Sync),
) -> Result<Imported, &'static str> {
    let manifest = provider.manifest();
    if !manifest.capabilities.import {
        return Err("unsupported");
    }
    let (prefix, suffix) = (fill(job.prefix, &job), fill(job.suffix, &job));

    // 1. The keys carrying the prefix and suffix, one per local name.
    let remote = provider.list(scope).await.map_err(|e| why(e.slug()))?;
    let mut picked: Vec<(String, RemoteKey)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut out = Imported::default();
    // A key we have comes back under our own name, whatever its spelling there (`my-key` or `my_key` for `my-key`).
    let naming = &manifest.naming;
    let known = known_names(
        naming,
        &prefix,
        &suffix,
        job.existing.iter().map(|(n, ..)| n.as_str()),
    );
    for k in remote {
        let local = known
            .get(&naming.canonical(&k.name))
            .map(|n| (*n).to_owned())
            .or_else(|| local_name(manifest, &prefix, &suffix, &k.name));
        match local {
            Some(local) if seen.insert(local.clone()) => picked.push((local, k)),
            Some(_) => out.skipped += 1,
            None => {}
        }
    }
    if picked.len() > MAX_IMPORT {
        return Err("too_many");
    }
    if picked.is_empty() {
        return Ok(out);
    }

    // 2. Their values, and ours for the names we already have.
    let keys: Vec<RemoteKey> = picked.iter().map(|(_, k)| k.clone()).collect();
    let local_of: BTreeMap<String, String> = picked
        .into_iter()
        .map(|(local, k)| (k.name, local))
        .collect();
    let items = provider
        .get(scope, &keys)
        .await
        .map_err(|e| why(e.slug()))?;
    let ours: BTreeMap<&str, (Uuid, u32)> = job
        .existing
        .iter()
        .map(|(n, id, v)| (n.as_str(), (*id, *v)))
        .collect();
    let mut writes: Vec<(String, Uuid, u32, SecretBytes)> = Vec::new();
    for item in items {
        let Some(local) = local_of.get(&item.key.name) else {
            continue;
        };
        match ours.get(local.as_str()) {
            None => writes.push((local.clone(), Uuid::now_v7(), 1, item.value)),
            Some(&(id, version)) => {
                let now = decryptor
                    .decrypt(id, version)
                    .await
                    .map_err(|_| "decrypt")?;
                if now.expose() == item.value.expose() {
                    out.unchanged += 1;
                } else if job.overwrite {
                    writes.push((local.clone(), id, version + 1, item.value));
                } else {
                    out.skipped += 1;
                }
            }
        }
    }
    if writes.is_empty() {
        return Ok(out);
    }

    // 3. Sealed for the environment.
    let seal_key = cp
        .target(job.environment_id)
        .await
        .map_err(|_| "seal_key")?;
    let env_binding = Binding {
        org_id: *job.org.as_bytes(),
        secret_id: *job.environment_id.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let private = unwrapper
        .unwrap_dek(&seal_key.wrapped, &env_binding)
        .await
        .map_err(|_| "seal_key")?;
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, private);
    let public = private.public_key();
    let key_id = KeyId(*seal_key.key_id.as_bytes());
    let bound = |secret: Uuid, version: u32, purpose: Purpose| Binding {
        org_id: *job.org.as_bytes(),
        secret_id: *secret.as_bytes(),
        version,
        purpose,
    };
    let mut entries = Vec::with_capacity(writes.len());
    for (name, secret_id, version, value) in writes {
        let sealed = seal_version(&bound(secret_id, version, Purpose::SecretPayload), &value)
            .map_err(|_| "seal")?;
        drop(value);
        let (ciphertext, dek) = sealed.into_parts();
        let wrap = bound(secret_id, version, Purpose::DekWrap);
        let wrapped = seal_dek_hpke(&dek, &public, key_id, &wrap).map_err(|_| "seal")?;
        let check = open_dek_hpke(&private, &wrap, &wrapped).map_err(|_| "seal")?;
        if check.expose() != dek.expose() {
            return Err("seal");
        }
        if version == 1 {
            out.created += 1;
        } else {
            out.updated += 1;
        }
        entries.push(Stored {
            name,
            secret_id,
            version,
            key_id: seal_key.key_id,
            ciphertext: B64.encode(ciphertext),
            wrapped_dek: B64.encode(wrapped),
        });
    }
    drop(private);

    // 4. Stored, all or nothing.
    let body = serde_json::to_vec(&StoredSet { entries }).map_err(|_| "store")?;
    let (status, _) = cp
        .internal_put_json(
            &format!("internal/v1/syncs/{}/imported", job.sync_id),
            body,
            MAX_RESPONSE,
        )
        .await
        .map_err(|_| "store")?;
    match status {
        204 => Ok(out),
        409 => Err("conflict"),
        404 => Err("expired"),
        _ => Err("store"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(case: &str) -> Manifest {
        Manifest::parse(&format!(
            r#"
id = "fake"
name = "Fake"
category = "hosting"
base_url = "https://example.test"
egress = ["example.test"]

[capabilities]
sync_out = true
import = true

[naming]
case = "{case}"

[[auth]]
method = "api-key"
fields = [{{ name = "token", label = "Token", secret = true }}]

[ops.check]
request = {{ path = "/me" }}

[ops.list]
request = {{ path = "/env" }}
items = "$[*]"
key = "$.name"
value = "$.value"

[ops.put]
request = {{ method = "PUT", path = "/env/{{{{key}}}}", body = {{ value = "{{{{value}}}}" }} }}
"#
        ))
        .unwrap()
    }

    #[test]
    fn a_key_is_named_without_the_prefix_and_suffix_and_others_are_left_out() {
        let any = manifest("any");
        assert_eq!(
            local_name(&any, "", "", "API_KEY").as_deref(),
            Some("API_KEY")
        );
        assert_eq!(
            local_name(&any, "PROD_", "", "PROD_API_KEY").as_deref(),
            Some("API_KEY")
        );
        assert_eq!(
            local_name(&any, "PROD_", "_V2", "PROD_API_KEY_V2").as_deref(),
            Some("API_KEY")
        );
        let vault = ls_providers::registry::find("azure-key-vault").unwrap();
        assert_eq!(
            local_name(&vault, "PROD_", "", "PROD-API-KEY").as_deref(),
            Some("API_KEY")
        );
        // Key Vault reads names in any case as the same, the affixes too.
        assert_eq!(
            local_name(&vault, "PROD_", "_V2", "prod-api-key-v2").as_deref(),
            Some("api_key")
        );
        assert_eq!(local_name(&any, "PROD_", "", "prod_API_KEY"), None);
        // Of two keys that share a remote name the first counts, as in a sync.
        let known = known_names(
            &vault.naming,
            "PROD_",
            "",
            ["DATABASE_URL", "DATABASE-URL"].into_iter(),
        );
        assert_eq!(
            known,
            BTreeMap::from([("prod-database-url".to_owned(), "DATABASE_URL")])
        );
        assert_eq!(local_name(&any, "PROD_", "", "DEV_API_KEY"), None);
        assert_eq!(local_name(&any, "PROD_", "", "PROD_"), None);
        assert_eq!(
            local_name(&any, "", "", &"K".repeat(MAX_NAME_CHARS + 1)),
            None
        );
        // A provider that keeps names in upper case has the prefix the sync wrote in upper case too.
        let upper = manifest("upper");
        assert_eq!(
            local_name(&upper, "prod_", "", "PROD_API_KEY").as_deref(),
            Some("API_KEY")
        );
    }
}
