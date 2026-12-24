//! Azure Key Vault secrets (https://learn.microsoft.com/rest/api/keyvault/secrets/). A native adapter, because Key
//! Vault names an entry only by its URL and keeps a deleted secret's name taken until it is recovered or purged, which
//! a manifest's templates cannot follow.
//!
//! The scope is one vault. The sign-in is a Microsoft Entra ID access token for `https://vault.azure.net`, which the
//! gateway gets with the connection's app registration or its OAuth sign-in. A deleted secret stays recoverable for
//! the vault's retention period; writing its name again recovers it first.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Method;
use serde_json::json;
use url::Url;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::Manifest;
use crate::model::{AuthContext, Item, PutResult, RemoteKey, Scope, SecretBytes};
use crate::rest::{Refused, Rest, body, field, wipe};

/// The Key Vault data plane version this adapter is written against.
const API_VERSION: &str = "7.6";
/// Key Vault's largest page.
const PER_PAGE: usize = 25;
/// Pages a listing follows at most.
const MAX_PAGES: usize = 200;
/// How often one write waits for the vault to finish recovering the secret, and how long. The runtime tries the write
/// again after that while the run has time left.
const RECOVER_TRIES: usize = 2;
const RECOVER_WAIT: Duration = Duration::from_millis(1500);
/// Set in a listed key's metadata when the secret backs a certificate: Key Vault manages it, so it is not read.
const MANAGED: &str = "managed";

/// Key Vault for one connection's token.
pub struct AzureKeyVaultProvider {
    rest: Rest,
    recover_wait: Duration,
}

/// The fixed code of a Key Vault error: the inner one (`ObjectIsDeletedButRecoverable`) when there is one.
fn code(r: &Refused) -> &str {
    let e = &r.answer["error"];
    e["innererror"]["code"]
        .as_str()
        .or_else(|| e["code"].as_str())
        .unwrap_or_default()
}

/// The name in a secret's id, `https://<vault>.vault.azure.net/secrets/<name>[/<version>]`.
fn name_of(id: &str) -> Option<String> {
    let url = Url::parse(id).ok()?;
    let mut parts = url.path_segments()?;
    (parts.next() == Some("secrets"))
        .then(|| parts.next())
        .flatten()
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
}

impl AzureKeyVaultProvider {
    /// `client` should come from `ls-http` (and, in the gateway, carry its private-address guard).
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            rest: Rest::new(manifest, client, auth)?,
            recover_wait: RECOVER_WAIT,
        })
    }

    /// Allow plain `http`, and do not wait between tries (local tests against a mock server only).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.rest.allow_http = true;
        self.recover_wait = Duration::from_millis(1);
        self
    }

    /// `/<segments>?api-version=...` on the scope's vault.
    fn url(&self, scope: &Scope, segments: &[&str]) -> Result<Url, ProviderError> {
        field(scope, "vault").ok_or(ProviderError::Invalid)?;
        let mut url = self.rest.base(scope)?;
        url.path_segments_mut()
            .map_err(|()| ProviderError::Invalid)?
            .pop_if_empty()
            .extend(segments);
        url.query_pairs_mut()
            .append_pair("api-version", API_VERSION);
        Ok(url)
    }

    async fn write(&self, scope: &Scope, name: &str, value: &str) -> Result<(), Refused> {
        let url = self.url(scope, &["secrets", name])?;
        let mut answer = self
            .rest
            .call(Method::PUT, url, Some(body(json!({"value": value}))?))
            .await?;
        // The answer repeats the value.
        wipe(&mut answer);
        Ok(())
    }

    /// Writes one secret; a deleted one of that name is recovered first, which the vault finishes in the background.
    /// From then on the old value is back under this sync's name, so a write that cannot follow is `Unfinished`.
    async fn put_one(&self, scope: &Scope, name: &str, value: &str) -> Result<(), ProviderError> {
        match self.write(scope, name, value).await {
            Err(e) if code(&e) == "ObjectIsDeletedButRecoverable" => {
                let url = self.url(scope, &["deletedsecrets", name, "recover"])?;
                match self.rest.call(Method::POST, url, None).await {
                    // It may have gone through.
                    Err(e) if e.kind == ProviderError::Transient => {
                        return Err(ProviderError::Unfinished);
                    }
                    other => other?,
                };
            }
            // The recovery an earlier try of this write started.
            Err(e) if code(&e) == "ObjectIsBeingRecovered" => {}
            other => return other.map_err(Into::into),
        }
        for _ in 0..RECOVER_TRIES {
            tokio::time::sleep(self.recover_wait).await;
            if self.write(scope, name, value).await.is_ok() {
                return Ok(());
            }
        }
        Err(ProviderError::Unfinished)
    }
}

#[async_trait]
impl Provider for AzureKeyVaultProvider {
    fn manifest(&self) -> &Manifest {
        &self.rest.manifest
    }

    /// Lists one entry of the vault: proves the token, the vault's name and the list permission. Without a
    /// vault (a connection no sync uses yet) there is nothing to call: that Microsoft gave the token is the proof.
    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        if field(scope, "vault").is_none() {
            return Ok(());
        }
        let mut url = self.url(scope, &["secrets"])?;
        url.query_pairs_mut().append_pair("maxresults", "1");
        self.rest.call(Method::GET, url, None).await?;
        Ok(())
    }

    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        let mut url = self.url(scope, &["secrets"])?;
        url.query_pairs_mut()
            .append_pair("maxresults", &PER_PAGE.to_string());
        let origin = url.origin();
        let mut out = Vec::new();
        for _ in 0..MAX_PAGES {
            let v = self.rest.call(Method::GET, url, None).await?;
            // An empty page can answer `value: null` and still have a next one.
            for s in v["value"].as_array().into_iter().flatten() {
                let Some(name) = s["id"].as_str().and_then(name_of) else {
                    continue;
                };
                let mut key = RemoteKey::named(&name);
                if s["managed"].as_bool() == Some(true) {
                    key.metadata.insert(MANAGED.to_owned(), "true".to_owned());
                }
                out.push(key);
            }
            let Some(next) = v["nextLink"].as_str().filter(|n| !n.is_empty()) else {
                return Ok(out);
            };
            url = Url::parse(next).map_err(|_| ProviderError::Invalid)?;
            // The token goes to the scope's own vault only.
            if url.origin() != origin {
                return Err(ProviderError::EgressDenied);
            }
        }
        Err(ProviderError::TooManyEntries)
    }

    async fn get(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        let mut out = Vec::with_capacity(keys.len());
        for k in keys.iter().filter(|k| !k.metadata.contains_key(MANAGED)) {
            let url = self.url(scope, &["secrets", &k.name])?;
            match self.rest.call(Method::GET, url, None).await {
                Ok(mut v) => {
                    let value = v["value"]
                        .as_str()
                        .map(|s| SecretBytes::new(s.as_bytes().to_vec()));
                    wipe(&mut v);
                    if let Some(value) = value {
                        out.push(Item::new(k.clone(), value));
                    }
                }
                Err(e) if e.kind == ProviderError::NotFound => {}
                // A disabled secret is there, but cannot be read.
                Err(e) if code(&e) == "SecretDisabled" => {}
                Err(e) => return Err(e.kind),
            }
        }
        Ok(out)
    }

    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            // Key Vault keeps text only.
            let value = item.value_str().ok_or(ProviderError::Invalid)?;
            self.put_one(scope, &item.key.name, value).await?;
            out.push(PutResult {
                name: item.key.name.clone(),
                remote_id: None,
            });
        }
        Ok(out)
    }

    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        for k in keys {
            let url = self.url(scope, &["secrets", &k.name])?;
            match self.rest.call(Method::DELETE, url, None).await {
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
    use serde_json::Value;

    use super::*;

    #[test]
    fn names_come_from_the_secret_id() {
        for (id, want) in [
            ("https://v.vault.azure.net/secrets/DB-URL", Some("DB-URL")),
            (
                "https://v.vault.azure.net/secrets/DB-URL/0a1b",
                Some("DB-URL"),
            ),
            ("https://v.vault.azure.net/keys/DB-URL", None),
            ("https://v.vault.azure.net/secrets/", None),
            ("DB-URL", None),
        ] {
            assert_eq!(name_of(id).as_deref(), want, "{id}");
        }
    }

    #[test]
    fn the_inner_code_wins() {
        let refused = |answer: Value| Refused {
            kind: ProviderError::Conflict,
            answer,
        };
        assert_eq!(
            code(&refused(json!({"error": {"code": "Conflict",
                "innererror": {"code": "ObjectIsDeletedButRecoverable"}}}))),
            "ObjectIsDeletedButRecoverable"
        );
        assert_eq!(
            code(&refused(json!({"error": {"code": "Conflict"}}))),
            "Conflict"
        );
        assert_eq!(code(&refused(Value::Null)), "");
    }
}
