//! The accounts agents use at MCP servers whose users sign in with OAuth.
//!
//! An agent acts for the user it belongs to, so it uses that user's own account at the server: the one the user
//! picked for it, else their default. The control plane says which ([`McpAccounts::sign_in`], remembered at most
//! [`MAX_CACHE_TTL`]) and never sees a token; this gateway opens the sealed token set, refreshes the access token when
//! it is about to expire or the server turned it down ([`SignIn::renew`]), and tells the control plane when a sign-in
//! has ended for good, so its user is asked to sign in again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ls_envelope::SecretBytes;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::decrypt::{ControlPlane, DecryptError, Decryptor, MaterialError, Unwrapper};
use crate::mcp_apps::McpApps;
use crate::mcp_oauth::Client;
use crate::oauth_broker::{Holder, Refresher, Vendor, client_secret, signed, to_ref};
use crate::ttl::MAX_CACHE_TTL;

/// Largest answer read from the control plane.
const MAX_ANSWER: usize = 64 * 1024;
/// Most agents' accounts remembered at once.
const MAX_SEEN: usize = 1024;

/// Why an agent has no account to use right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// The agent belongs to no user.
    NoUser,
    /// Its user has not connected an account to this server.
    NotConnected,
    /// The account's sign-in ended.
    NeedsSignIn,
    /// It could not be found out, or the token not renewed, this time.
    Unavailable,
}

/// The sign-in to use at a server, as the control plane tells it.
#[derive(Debug, Clone, Deserialize)]
pub struct Account {
    /// None for a sign-in that is not saved yet (a server being added).
    pub account_id: Option<Uuid>,
    pub credential_id: Uuid,
    pub client: Client,
}

#[derive(Deserialize)]
struct Answer {
    status: Status,
    account: Option<Account>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Connected,
    NeedsSignIn,
    NotConnected,
    NoUser,
}

type Seen = HashMap<(Uuid, Uuid), (Instant, Arc<Account>)>;

/// One org's accounts. No `Debug`: the control-plane client holds the service token.
pub struct McpAccounts {
    org: Uuid,
    cp: Arc<ControlPlane>,
    unwrapper: Arc<dyn Unwrapper>,
    decryptor: Decryptor,
    /// For the token endpoints: public addresses only.
    http: reqwest::Client,
    apps: Arc<McpApps>,
    seen: Mutex<Seen>,
}

#[derive(Serialize)]
struct Ended<'a> {
    credential_ref: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    client_refused: bool,
}

impl McpAccounts {
    pub fn new(
        org: Uuid,
        cp: Arc<ControlPlane>,
        unwrapper: Arc<dyn Unwrapper>,
        decryptor: Decryptor,
        http: reqwest::Client,
        apps: Arc<McpApps>,
    ) -> Self {
        Self {
            org,
            cp,
            unwrapper,
            decryptor,
            http,
            apps,
            seen: Mutex::default(),
        }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Only a working account is remembered: one just connected is used at once.
    async fn account(&self, server: Uuid, agent: Uuid) -> Result<Arc<Account>, Gap> {
        let key = (server, agent);
        if let Some((at, account)) = self.seen().get(&key)
            && at.elapsed() < MAX_CACHE_TTL
        {
            return Ok(account.clone());
        }
        let asked = Instant::now();
        let path = format!("internal/v1/gateway/mcp-servers/{server}/agents/{agent}/account");
        let raw = self
            .cp
            .internal_get(&path, MAX_ANSWER)
            .await
            .map_err(|_| Gap::Unavailable)?;
        let answer: Answer = serde_json::from_slice(&raw).map_err(|_| Gap::Unavailable)?;
        match (answer.status, answer.account) {
            (Status::Connected, Some(account)) => {
                let account = Arc::new(account);
                let mut seen = self.seen();
                if seen.len() >= MAX_SEEN {
                    seen.retain(|_, (at, _)| at.elapsed() < MAX_CACHE_TTL);
                }
                if seen.len() < MAX_SEEN {
                    seen.insert(key, (asked, account.clone()));
                }
                Ok(account)
            }
            (Status::Connected, None) => Err(Gap::Unavailable),
            (Status::NeedsSignIn, _) => Err(Gap::NeedsSignIn),
            (Status::NotConnected, _) => Err(Gap::NotConnected),
            (Status::NoUser, _) => Err(Gap::NoUser),
        }
    }

    /// The agent's sign-in at `server`, its access token fresh.
    pub async fn sign_in(&self, server: Uuid, agent: Uuid) -> Result<SignIn<'_>, Gap> {
        let account = self.account(server, agent).await?;
        match self.open(&account).await {
            // The remembered token set was replaced or removed meanwhile: ask again, once.
            Err(Fault::Gone) => {
                self.seen().remove(&(server, agent));
                let account = self.account(server, agent).await?;
                self.open(&account).await
            }
            opened => opened,
        }
        .map_err(|f| self.gap(server, agent, f))
    }

    fn gap(&self, server: Uuid, agent: Uuid, fault: Fault) -> Gap {
        self.seen().remove(&(server, agent));
        match fault {
            Fault::Ended => Gap::NeedsSignIn,
            Fault::Gone | Fault::Passing => Gap::Unavailable,
        }
    }

    /// Opens one sign-in ([`crate::mcp_check`] names it itself).
    pub async fn open(&self, account: &Account) -> Result<SignIn<'_>, Fault> {
        let signed = self.token(account, account.credential_id, false).await?;
        Ok(SignIn {
            accounts: self,
            account: account.clone(),
            current: tokio::sync::Mutex::new(signed),
        })
    }

    async fn token(
        &self,
        account: &Account,
        credential_id: Uuid,
        refused: bool,
    ) -> Result<Current, Fault> {
        let raw: SecretBytes = match self.decryptor.decrypt(credential_id, 1).await {
            Ok(raw) => raw,
            Err(DecryptError::Material(MaterialError::NotFound)) => return Err(Fault::Gone),
            Err(_) => return Err(Fault::Passing),
        };
        let secret = match client_secret(&self.decryptor, &self.apps, &account.client).await {
            Ok(secret) => secret,
            // Only a refresh needs the app: an access token that still works goes on working without it.
            Err("client_refused") => None,
            Err(_) => return Err(Fault::Passing),
        };
        let refresher = Refresher {
            cp: &self.cp,
            unwrapper: self.unwrapper.as_ref(),
            decryptor: &self.decryptor,
            vendor: Vendor::Mcp {
                client: &account.client,
                secret: secret.as_ref(),
            },
            org: self.org,
            holder: account.account_id.map(Holder::McpAccount),
            http: &self.http,
        };
        match signed(&refresher, credential_id, raw, refused).await {
            Ok(s) => Ok(Current {
                token: s.access_token,
                credential_id: s.credential_id,
            }),
            Err(why @ ("auth" | "client_refused")) => {
                self.ended(account, credential_id, why == "client_refused")
                    .await;
                Err(Fault::Ended)
            }
            Err("not_found") => Err(Fault::Gone),
            Err(why) => {
                tracing::warn!(org_id = %self.org, reason = why, "mcp account sign-in not renewed");
                Err(Fault::Passing)
            }
        }
    }

    /// Best effort: the next call finds the same out again.
    async fn ended(&self, account: &Account, credential_id: Uuid, client_refused: bool) {
        let Some(id) = account.account_id else {
            return;
        };
        let body = serde_json::to_vec(&Ended {
            credential_ref: &to_ref(credential_id),
            client_refused,
        });
        let Ok(body) = body else { return };
        let path = format!("internal/v1/mcp-accounts/{id}/sign-in-ended");
        match self.cp.internal_post_json(&path, body, MAX_ANSWER).await {
            Ok((204, _)) => {}
            _ => {
                tracing::warn!(org_id = %self.org, mcp_account_id = %id, "ended mcp sign-in not reported")
            }
        }
    }
}

/// Why a token set gave no access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The vendor no longer takes it.
    Ended,
    /// The token set is not there any more.
    Gone,
    /// Something that may work next time.
    Passing,
}

struct Current {
    token: Zeroizing<String>,
    credential_id: Uuid,
}

/// One account's sign-in for the calls of one request. No `Debug`/`Clone`: it holds an access token.
pub struct SignIn<'a> {
    accounts: &'a McpAccounts,
    account: Account,
    current: tokio::sync::Mutex<Current>,
}

impl SignIn<'_> {
    /// Tells one account from another: what a server offers can differ between them.
    pub fn account_id(&self) -> Option<Uuid> {
        self.account.account_id
    }

    /// The access token to send.
    pub async fn token(&self) -> Zeroizing<String> {
        self.current.lock().await.token.clone()
    }

    /// Another access token, after the server answered `401` to `refused`.
    pub async fn renew(&self, refused: &str) -> Result<Zeroizing<String>, Fault> {
        let mut current = self.current.lock().await;
        if current.token.as_str() != refused {
            return Ok(current.token.clone());
        }
        *current = self
            .accounts
            .token(&self.account, current.credential_id, true)
            .await?;
        Ok(current.token.clone())
    }

    /// The server refuses even a token it just gave: its user has to sign in again.
    pub async fn end(&self) {
        let credential_id = self.current.lock().await.credential_id;
        self.accounts
            .ended(&self.account, credential_id, false)
            .await;
    }
}
