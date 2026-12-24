//! Google Cloud calls an agent makes through `/v1/relay` with a cloud role: no key is stored, and the agent gets no
//! Google credential (roadmap `keyless-cloud-access.md`, slice K3).
//!
//! After the relay's own checks (grant, limits, approval, address, attempt event), the gateway signs an identity token
//! for the cloud role ([`crate::workload_issuer`]), trades it at Google's Security Token Service for an access token of
//! the customer's project and, when the binding names one, for a token of that service account. The token is added to the
//! call, whose host must be one of Google's API addresses, and it is taken out of the answer if it comes back.
//!
//! Google cannot narrow the token to what a grant allows, so the relay's limits do that by method, host and path, and
//! [`refused`] keeps out the calls that would answer a credential or carry other calls inside them. A token is kept in
//! this process's memory only, for one workspace and binding, until shortly before it ends. The grant is checked again
//! for every call, so a paused agent or an ended grant stops at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use reqwest::Method;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::gcp_key::{GoogleEndpoints, SCOPE};
use crate::gcp_trust::LIFETIME_SECS;
use crate::workload_issuer::Issuer;

/// Where a Google binding's calls go, as an agent reads it.
pub(crate) const ORIGIN: &str = "https://*.googleapis.com";
/// A token is not used in its last two minutes, so a call sent with it ends before it does.
const MARGIN_SECS: i64 = 120;
/// Most tokens kept at once.
const MAX_TOKENS: usize = 4096;

/// A Google Cloud binding (`[[gcp_binding]]`): which project's provider trusts the workspace, and who to act as. Holds
/// no secret: `secret_id` is a cloud role.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpBinding {
    pub secret_id: Uuid,
    /// `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub provider: String,
    /// The service account to act as; none when the provider's subject has access itself.
    #[serde(default)]
    pub service_account: Option<String>,
    /// Off by default: the binding must opt in to handing tokens to the agent ([`crate::gcp_credentials`]).
    #[serde(default)]
    pub vend: bool,
    /// The workspace's public id, which names the issuer. Always the control plane's.
    pub workspace: String,
    /// The cloud role's own public id, the token's subject. Always the control plane's: whoever knows another cloud
    /// role's provider cannot use it with one of their own.
    pub subject: String,
}

/// `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
fn valid_provider(p: &str) -> bool {
    let id = |s: &str| {
        (1..=63).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let parts: Vec<&str> = p.split('/').collect();
    matches!(parts.as_slice(),
        ["projects", number, "locations", "global", "workloadIdentityPools", pool, "providers", provider]
            if number.len() <= 20 && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
                && id(pool) && id(provider))
}

/// `<name>@<project>.iam.gserviceaccount.com`, or one Google made (`...@developer.gserviceaccount.com`).
fn valid_account(email: &str) -> bool {
    let word = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
    };
    email.len() <= 254
        && email
            .strip_suffix(".gserviceaccount.com")
            .and_then(|rest| rest.split_once('@'))
            .is_some_and(|(name, domain)| word(name) && word(domain))
}

impl GcpBinding {
    /// Name of the first invalid field, for the config error.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !valid_provider(&self.provider) {
            return Err("gcp_binding.provider");
        }
        if self
            .service_account
            .as_deref()
            .is_some_and(|a| !valid_account(a))
        {
            return Err("gcp_binding.service_account");
        }
        if self.workspace.is_empty() {
            return Err("gcp_binding.workspace");
        }
        if self.subject.is_empty() {
            return Err("gcp_binding.subject");
        }
        Ok(())
    }
}

/// Why a call is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Not an `https` address of a Google API.
    Address,
    /// It would answer a credential, which an agent never gets.
    Credential,
    /// A header asks Google to run another method than the one that was checked.
    Method,
    /// It names an RPC method instead of a REST address, where the checks and limits cannot tell what it does.
    Rpc,
    /// It carries other calls inside it, where neither limits nor an approver see them.
    Batch,
}

/// Google APIs whose answers are credentials.
const CREDENTIAL_APIS: [&str; 5] = ["iamcredentials", "sts", "oauth2", "securetoken", "apikeys"];

/// Whether the token may go with this call; `Some` says why not.
pub(crate) fn refused(method: &Method, url: &Url, headers: &HeaderMap) -> Option<Refusal> {
    let host = url.host_str().unwrap_or("");
    let api = match host.strip_suffix(".googleapis.com") {
        Some(api) if url.scheme() == "https" && url.port().is_none() && !api.is_empty() => api,
        _ => return Some(Refusal::Address),
    };
    if crate::approvals::method_override(headers).is_some() {
        return Some(Refusal::Method);
    }
    // The API's name stands beside a region, `mtls` or the name of a private endpoint: `us-central1-sts`,
    // `sts.us-east1.rep`, `sts-office.p`. Before `storage` is a bucket's name, which says nothing.
    let api = if api.ends_with(".storage") {
        "storage"
    } else {
        api
    };
    let serves = |name: &str| api.split(['.', '-']).any(|part| part == name);
    if CREDENTIAL_APIS.iter().any(|name| serves(name)) {
        return Some(Refusal::Credential);
    }
    // Decoded, so an encoded letter hides nothing.
    let path = ls_proxy::aws::model::decode(url.path(), false).to_ascii_lowercase();
    let path = path.trim_start_matches('/');
    if path == "batch" || path.starts_with("batch/") {
        return Some(Refusal::Batch);
    }
    // Google's libraries can also call a method by its RPC name (`/$rpc/google.iam.admin.v1.IAM/SignJwt`), always with
    // `POST`. Neither the checks below nor a limit on methods and paths would know what such a call does.
    if path.contains("$rpc/") || path.starts_with("google.") {
        return Some(Refusal::Rpc);
    }
    let reads = matches!(*method, Method::GET | Method::HEAD);
    let makes_one = !reads
        // Keys of a service account, and tokens signed in its name.
        && ((serves("iam") && (path.contains("key") || path.contains("sign")))
            // The same calls, should a host that serves several APIs answer them too.
            || (path.contains("serviceaccounts/")
                && ["/keys", ":sign", ":generate"].iter().any(|call| path.contains(call)))
            // Keys of a storage user: the JSON API's path, and the XML API's `POST /?Action=CreateAccessKey`.
            || path.contains("hmackey")
            || (*method == Method::POST && serves("storage") && path.is_empty()));
    makes_one.then_some(Refusal::Credential)
}

/// The tokens of this process and when each ends. No `Debug`: it holds credentials.
type Tokens = Mutex<HashMap<(Uuid, GcpBinding), (Arc<Zeroizing<String>>, i64)>>;

/// How the gateway gets Google access tokens, the same for every workspace this process serves.
#[derive(Clone)]
pub struct GcpAccess {
    issuer: Arc<Issuer>,
    http: reqwest::Client,
    google: GoogleEndpoints,
    tokens: Arc<Tokens>,
    /// Where calls go in tests, in place of the Google address they name.
    #[cfg(test)]
    pub service_endpoint: Option<String>,
}

impl GcpAccess {
    pub fn new(issuer: Arc<Issuer>, http: reqwest::Client, google: GoogleEndpoints) -> Self {
        Self {
            issuer,
            http,
            google,
            tokens: Arc::default(),
            #[cfg(test)]
            service_endpoint: None,
        }
    }

    /// The access token of `binding`: the one in memory, or a new one. An error is a fixed slug: `transient` when Google
    /// did not answer, anything else when it refused.
    pub(crate) async fn token(
        &self,
        org_id: Uuid,
        binding: &GcpBinding,
    ) -> Result<Arc<Zeroizing<String>>, &'static str> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let key = (org_id, binding.clone());
        if let Ok(mut all) = self.tokens.lock() {
            all.retain(|_, (_, ends)| *ends - MARGIN_SECS > now);
            if let Some((token, _)) = all.get(&key) {
                return Ok(token.clone());
            }
        }
        let (token, ends) = self.make(binding, now, LIFETIME_SECS).await?;
        let token = Arc::new(token);
        if let Ok(mut all) = self.tokens.lock() {
            if all.len() >= MAX_TOKENS {
                all.clear();
            }
            all.insert(key, (token.clone(), ends));
        }
        Ok(token)
    }

    /// Signs in once, as an agent's first call would, and drops the token. `account` when Google let the gateway in but
    /// not as the service account.
    pub(crate) async fn check(&self, binding: &GcpBinding) -> Result<(), &'static str> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let direct = GcpBinding {
            service_account: None,
            ..binding.clone()
        };
        self.make(&direct, now, LIFETIME_SECS).await?;
        if binding.service_account.is_some() {
            self.make(binding, now, LIFETIME_SECS)
                .await
                .map_err(|reason| match reason {
                    "transient" | "rate_limited" => reason,
                    _ => "account",
                })?;
        }
        Ok(())
    }

    /// A new token of the binding's service account for an agent to hold, never one the gateway uses itself, and when
    /// it ends (Unix seconds).
    pub(crate) async fn issue(
        &self,
        binding: &GcpBinding,
        lifetime_secs: u32,
    ) -> Result<(Zeroizing<String>, i64), &'static str> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.make(binding, now, i64::from(lifetime_secs)).await
    }

    /// `lifetime_secs` is for a service account's token; Google decides how long the provider's own lasts.
    async fn make(
        &self,
        binding: &GcpBinding,
        now: i64,
        lifetime_secs: i64,
    ) -> Result<(Zeroizing<String>, i64), &'static str> {
        // What a provider expects unless it is told otherwise; the exchange names it without the scheme.
        let audience = format!("//iam.googleapis.com/{}", binding.provider);
        let identity = self.issuer.token(
            &binding.workspace,
            &binding.subject,
            &format!("https:{audience}"),
            now,
        )?;
        let form = [
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("audience", audience.as_str()),
            ("scope", SCOPE),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ("subject_token", &identity),
        ];
        let federated =
            crate::oauth_broker::token_request(&self.http, &self.google.sts_url, None, &form, None)
                .await?;
        let Some(account) = &binding.service_account else {
            let ends = federated.expires_at().unwrap_or(now);
            return Ok((federated.into_access_token(), ends));
        };
        let token = crate::gcp_trust::impersonate(
            &self.http,
            &self.google,
            &federated.into_access_token(),
            account,
            lifetime_secs,
        )
        .await?;
        Ok((token, now + lifetime_secs))
    }
}

#[cfg(test)]
#[path = "gcp_calls_tests.rs"]
mod tests;
