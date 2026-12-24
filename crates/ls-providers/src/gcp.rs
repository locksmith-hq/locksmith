//! Google Cloud Secret Manager (https://cloud.google.com/secret-manager/docs/reference/rest). A native adapter, because
//! a write is two calls (the secret, then a version of it) and a regional secret lives on another host.
//!
//! The scope is one project and, for regional secrets, one location. The sign-in is a Google access token, which the
//! gateway gets for the connection's service account. A new value is a new version; the older ones stay, so a value can
//! be brought back in Google Cloud. A deleted secret is gone at once with all its versions.

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Method;
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::Manifest;
use crate::model::{AuthContext, Item, PutResult, RemoteKey, Scope, SecretBytes};
use crate::rest::{Refused, Rest, body, field, wipe};

const GLOBAL_HOST: &str = "secretmanager.googleapis.com";
/// Entries asked for in one page.
const PER_PAGE: &str = "1000";
/// The largest value of a version.
const MAX_VALUE: usize = 64 * 1024;
/// Pages a listing follows at most.
const MAX_PAGES: usize = 50;

/// The sign-in without a key, as the manifest names it: the gateway acts as a service account of the customer's.
pub const IMPERSONATION: &str = "gcp-impersonation";
/// Its one field: that account's address.
pub const ACCOUNT_FIELD: &str = "service_account_email";

/// What the name of a service account that signs a workspace in without a key must end with (`-<suffix>`). Google has
/// no external id, so the name says which workspace the account is for: ten hex digits of a hash of its public id.
pub fn account_suffix(org_public_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(format!("locksmith-gcp:{org_public_id}"));
    hex::encode(&hash[..5])
}

/// `name@project.iam.gserviceaccount.com`, whose name ends with `-<suffix>`.
pub fn is_workspace_account(email: &str, suffix: &str) -> bool {
    let Some((name, project)) = email
        .strip_suffix(".iam.gserviceaccount.com")
        .and_then(|e| e.split_once('@'))
    else {
        return false;
    };
    let plain = |s: &str, more: &[u8]| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || more.contains(&b))
    };
    plain(name, b"-")
        && plain(project, b"-.")
        && !suffix.is_empty()
        && name
            .strip_suffix(suffix)
            .is_some_and(|n| n.len() > 1 && n.ends_with('-'))
}

/// Secret Manager for one connection's token.
pub struct GcpSecretManagerProvider {
    rest: Rest,
}

impl GcpSecretManagerProvider {
    /// `client` should come from `ls-http` (and, in the gateway, carry its private-address guard).
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            rest: Rest::new(manifest, client, auth)?,
        })
    }

    /// Allow plain `http` (local tests against a mock server only).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.rest.allow_http = true;
        self
    }

    /// `/v1/projects/<project>[/locations/<location>]/secrets/<tail>` on the host the scope's secrets live on.
    fn url(&self, scope: &Scope, tail: &[&str]) -> Result<Url, ProviderError> {
        let project = field(scope, "project_id").ok_or(ProviderError::Invalid)?;
        let mut url = self.rest.base(scope)?;
        let location = field(scope, "location");
        if let Some(l) = location {
            // It becomes part of the host.
            if !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Err(ProviderError::Invalid);
            }
            if url.host_str() == Some(GLOBAL_HOST) {
                url.set_host(Some(&format!("secretmanager.{l}.rep.googleapis.com")))
                    .map_err(|_| ProviderError::Invalid)?;
            }
        }
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| ProviderError::Invalid)?;
            path.pop_if_empty().extend(["v1", "projects", project]);
            if let Some(l) = location {
                path.extend(["locations", l]);
            }
            path.push("secrets").extend(tail);
        }
        Ok(url)
    }

    async fn add_version(
        &self,
        scope: &Scope,
        name: &str,
        value: &SecretBytes,
    ) -> Result<(), Refused> {
        let url = self.url(scope, &[&format!("{name}:addVersion")])?;
        let payload = json!({"payload": {"data": STANDARD.encode(value.expose())}});
        self.rest
            .call(Method::POST, url, Some(body(payload)?))
            .await?;
        Ok(())
    }

    /// The value of the latest version, or `None` when there is none to read.
    async fn latest(
        &self,
        scope: &Scope,
        name: &str,
    ) -> Result<Option<SecretBytes>, ProviderError> {
        let url = self.url(scope, &[name, "versions", "latest:access"])?;
        match self.rest.call(Method::GET, url, None).await {
            Ok(mut v) => {
                let value = STANDARD
                    .decode(v["payload"]["data"].as_str().unwrap_or_default())
                    .map(Zeroizing::new);
                wipe(&mut v);
                let mut value = value.map_err(|_| ProviderError::Invalid)?;
                Ok(Some(SecretBytes::new(std::mem::take(&mut *value))))
            }
            // No version yet.
            Err(e) if e.kind == ProviderError::NotFound => Ok(None),
            // The latest version is disabled or destroyed: the secret is there, but has no value to read.
            Err(e) if e.answer["error"]["status"] == "FAILED_PRECONDITION" => Ok(None),
            Err(e) => Err(e.kind),
        }
    }

    async fn create(&self, scope: &Scope, name: &str) -> Result<(), Refused> {
        let mut url = self.url(scope, &[])?;
        url.query_pairs_mut().append_pair("secretId", name);
        // A regional secret is kept in its region; a global one where Google chooses.
        let secret = match field(scope, "location") {
            Some(_) => json!({}),
            None => json!({"replication": {"automatic": {}}}),
        };
        self.rest
            .call(Method::POST, url, Some(body(secret)?))
            .await?;
        Ok(())
    }

    /// Adds a version, making the secret first when there is none. A value that is already the latest version is left:
    /// each version is billed, and a sync writes the keys it could not compare on every run.
    async fn put_one(
        &self,
        scope: &Scope,
        name: &str,
        value: &SecretBytes,
    ) -> Result<(), ProviderError> {
        if value.expose().len() > MAX_VALUE {
            return Err(ProviderError::Invalid);
        }
        // An account that may not read still writes.
        if let Ok(Some(now)) = self.latest(scope, name).await
            && now.expose() == value.expose()
        {
            return Ok(());
        }
        match self.add_version(scope, name, value).await {
            Err(e) if e.kind == ProviderError::NotFound => {}
            other => return other.map_err(Into::into),
        }
        match self.create(scope, name).await {
            // Made by someone else since.
            Err(e) if e.kind == ProviderError::Conflict => {
                Ok(self.add_version(scope, name, value).await?)
            }
            other => self.first_version(scope, name, value, other).await,
        }
    }

    /// Adds the first version to the secret `created` answered for.
    async fn first_version(
        &self,
        scope: &Scope,
        name: &str,
        value: &SecretBytes,
        created: Result<(), Refused>,
    ) -> Result<(), ProviderError> {
        match created {
            // It may have gone through.
            Err(e) if e.kind == ProviderError::Transient => return Err(ProviderError::Unfinished),
            other => other?,
        }
        // From here on there is an empty secret of ours.
        self.add_version(scope, name, value)
            .await
            .map_err(|_| ProviderError::Unfinished)
    }
}

#[async_trait]
impl Provider for GcpSecretManagerProvider {
    fn manifest(&self) -> &Manifest {
        &self.rest.manifest
    }

    /// Lists one secret: proves the token, the project and the list permission.
    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        // A connection no sync uses yet names no project: that Google gave the token is the proof.
        if field(scope, "project_id").is_none() && field(scope, "location").is_none() {
            return Ok(());
        }
        let mut url = self.url(scope, &[])?;
        url.query_pairs_mut().append_pair("pageSize", "1");
        self.rest.call(Method::GET, url, None).await?;
        Ok(())
    }

    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        let mut out = Vec::new();
        let mut page: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut url = self.url(scope, &[])?;
            url.query_pairs_mut().append_pair("pageSize", PER_PAGE);
            if let Some(p) = &page {
                url.query_pairs_mut().append_pair("pageToken", p);
            }
            let v = self.rest.call(Method::GET, url, None).await?;
            // `projects/<number>/secrets/<name>`; an empty project answers `{}`.
            out.extend(
                v["secrets"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|s| s["name"].as_str()?.rsplit('/').next())
                    .filter(|n| !n.is_empty())
                    .map(RemoteKey::named),
            );
            match v["nextPageToken"].as_str().filter(|t| !t.is_empty()) {
                Some(t) => page = Some(t.to_owned()),
                None => return Ok(out),
            }
        }
        Err(ProviderError::TooManyEntries)
    }

    async fn get(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            if let Some(value) = self.latest(scope, &k.name).await? {
                out.push(Item::new(k.clone(), value));
            }
        }
        Ok(out)
    }

    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            self.put_one(scope, &item.key.name, &item.value).await?;
            out.push(PutResult {
                name: item.key.name.clone(),
                remote_id: None,
            });
        }
        Ok(out)
    }

    async fn put_new(
        &self,
        scope: &Scope,
        items: Vec<Item>,
    ) -> Result<Vec<PutResult>, ProviderError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let name = &item.key.name;
            if item.value.expose().len() > MAX_VALUE {
                return Err(ProviderError::Invalid);
            }
            let created = self.create(scope, name).await;
            self.first_version(scope, name, &item.value, created)
                .await?;
            out.push(PutResult {
                name: name.clone(),
                remote_id: None,
            });
        }
        Ok(out)
    }

    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        for k in keys {
            match self
                .rest
                .call(Method::DELETE, self.url(scope, &[&k.name])?, None)
                .await
            {
                Ok(_) => {}
                Err(e) if e.kind == ProviderError::NotFound => {}
                Err(e) => return Err(e.kind),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_the_workspace_s_only_with_its_suffix() {
        let suffix = account_suffix("org_7Hq2Lm");
        assert_eq!(suffix.len(), 10);
        assert_ne!(suffix, account_suffix("org_other"));
        let ours = format!("locksmith-{suffix}@acme-production.iam.gserviceaccount.com");
        assert!(is_workspace_account(&ours, &suffix));
        for wrong in [
            format!("{suffix}@acme.iam.gserviceaccount.com"),
            format!("-{suffix}@acme.iam.gserviceaccount.com"),
            format!("x{suffix}@acme.iam.gserviceaccount.com"),
            format!("sync@x-{suffix}.iam.gserviceaccount.com"),
            format!("sync-{suffix}@evil.test"),
            format!("sync-{suffix}@a/../b.iam.gserviceaccount.com"),
            format!("other@acme.iam.gserviceaccount.com/sync-{suffix}@a.iam.gserviceaccount.com"),
        ] {
            assert!(!is_workspace_account(&wrong, &suffix), "{wrong}");
        }
        assert!(!is_workspace_account(
            "sync-@acme.iam.gserviceaccount.com",
            ""
        ));
    }
}
