//! A token that is about to expire is refreshed by one caller at a time.

use super::*;

/// What a run needs to refresh an OAuth sign-in.
pub struct Refresher<'a> {
    pub cp: &'a ControlPlane,
    pub unwrapper: &'a dyn Unwrapper,
    pub decryptor: &'a Decryptor,
    pub vendor: Vendor<'a>,
    pub org: Uuid,
    /// What signs in with the token set, when it is saved; without it an expired token is used as it is.
    pub holder: Option<Holder>,
    pub http: &'a reqwest::Client,
}

/// What a token set belongs to: where the control plane gives its refresh lease and takes the new one.
#[derive(Debug, Clone, Copy)]
pub enum Holder {
    Connection(Uuid),
    /// One user's account at an MCP server.
    McpAccount(Uuid),
}

impl Holder {
    fn path(self, what: &str) -> String {
        match self {
            Self::Connection(id) => format!("internal/v1/connections/{id}/{what}"),
            Self::McpAccount(id) => format!("internal/v1/mcp-accounts/{id}/{what}"),
        }
    }

    fn id(self) -> Uuid {
        match self {
            Self::Connection(id) | Self::McpAccount(id) => id,
        }
    }
}

/// A working access token, and the id of the token set it is from. No `Debug`.
pub struct Signed {
    pub access_token: Zeroizing<String>,
    pub credential_id: Uuid,
}

#[derive(Serialize)]
struct LeaseAsk<'a> {
    credential_ref: &'a str,
}

#[derive(Deserialize)]
struct Lease {
    status: String,
    #[serde(default)]
    credential_ref: Option<String>,
    #[serde(default)]
    environment_id: Option<Uuid>,
}

#[derive(Serialize)]
struct LeaseRelease<'a> {
    credential_ref: &'a str,
    release: bool,
}

/// How often, and after how long, a refreshed token set is offered again when storing it failed: the provider has
/// already turned the old refresh token in, so losing the new one breaks the connection until someone signs in again.
const STORE_TRIES: [Duration; 3] = [
    Duration::from_millis(0),
    Duration::from_millis(500),
    Duration::from_secs(2),
];

#[derive(Serialize)]
struct Refreshed<'a> {
    replaces: &'a str,
    token_set: &'a SealedSet,
}

/// The access token of the token set `raw` (sealed as `credential_id`), refreshed first when it is about to expire
/// (see the module docs).
pub async fn access_token(
    r: &Refresher<'_>,
    credential_id: Uuid,
    raw: SecretBytes,
) -> Result<Zeroizing<String>, &'static str> {
    signed(r, credential_id, raw, false)
        .await
        .map(|s| s.access_token)
}

/// [`access_token`] with the id of its token set. `refused`: the server turned this access token down, so it is
/// refreshed whatever its expiry says, unless another run already did.
pub async fn signed(
    r: &Refresher<'_>,
    credential_id: Uuid,
    raw: SecretBytes,
    mut refused: bool,
) -> Result<Signed, &'static str> {
    let mut set = TokenSet::parse(raw.expose()).ok_or("invalid")?;
    drop(raw);
    let mut current = credential_id;
    for _ in 0..LEASE_WAITS {
        let (Some(holder), true) = (r.holder, set.refresh_token.is_some()) else {
            // Nothing to refresh with.
            return if refused {
                Err("auth")
            } else {
                Ok(Signed {
                    access_token: set.access_token,
                    credential_id: current,
                })
            };
        };
        if !refused && !set.expiring(now_secs()) {
            return Ok(Signed {
                access_token: set.access_token,
                credential_id: current,
            });
        }
        let current_ref = to_ref(current);
        let body = serde_json::to_vec(&LeaseAsk {
            credential_ref: &current_ref,
        })
        .map_err(|_| "spec")?;
        let lease: Lease = match r
            .cp
            .internal_post_json(&holder.path("oauth-refresh"), body, MAX_RESPONSE)
            .await
        {
            Ok((200, b)) => serde_json::from_slice(&b).map_err(|_| "spec")?,
            Ok((404, _)) => return Err("not_found"),
            _ => return Err("transient"),
        };
        match (
            lease.status.as_str(),
            lease.credential_ref.as_deref().and_then(from_ref),
            lease.environment_id,
        ) {
            ("granted", _, Some(environment_id)) => {
                return refresh(r, holder, &current_ref, environment_id, &set).await;
            }
            ("replaced", Some(next), _) => {
                let raw = r.decryptor.decrypt(next, 1).await.map_err(|_| "decrypt")?;
                set = TokenSet::parse(raw.expose()).ok_or("invalid")?;
                current = next;
                refused = false;
            }
            ("busy", _, _) => tokio::time::sleep(LEASE_WAIT).await,
            _ => return Err("spec"),
        }
    }
    Err("transient")
}

pub(super) async fn refresh(
    r: &Refresher<'_>,
    holder: Holder,
    current_ref: &str,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<Signed, &'static str> {
    match fetch_fresh(r, environment_id, set).await {
        Ok((fresh, sealed)) => {
            store_fresh(r, holder, current_ref, &sealed).await;
            Ok(Signed {
                access_token: fresh.access_token,
                credential_id: sealed.credential_id,
            })
        }
        Err(e) => {
            // Give the lease up, so the next run tries now (and reads the real reason) instead of waiting it out.
            if let Ok(body) = serde_json::to_vec(&LeaseRelease {
                credential_ref: current_ref,
                release: true,
            }) {
                let _ =
                    r.cp.internal_post_json(&holder.path("oauth-refresh"), body, MAX_RESPONSE)
                        .await;
            }
            Err(e)
        }
    }
}

/// A new token set from the provider's token URL, and it sealed to the environment.
async fn fetch_fresh(
    r: &Refresher<'_>,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<(TokenSet, SealedSet), &'static str> {
    let refresh_token = set.refresh_token.as_ref().ok_or("auth")?;
    let fresh = r
        .vendor
        .ask(
            r.http,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
            Some(refresh_token),
        )
        .await?;
    let sealed = seal_token_set(r.cp, r.unwrapper, r.org, environment_id, &fresh).await?;
    Ok((fresh, sealed))
}

/// Keeps the refreshed token set in the old one's place, trying again on a failure that may pass. This run signs in
/// with the new token either way.
async fn store_fresh(r: &Refresher<'_>, holder: Holder, current_ref: &str, sealed: &SealedSet) {
    let Ok(body) = serde_json::to_vec(&Refreshed {
        replaces: current_ref,
        token_set: sealed,
    }) else {
        return;
    };
    for wait in STORE_TRIES {
        tokio::time::sleep(wait).await;
        match r
            .cp
            .internal_put_json(&holder.path("oauth-credential"), body.clone(), MAX_RESPONSE)
            .await
        {
            Ok((204, _)) => {
                tracing::info!(holder_id = %holder.id(), "oauth access token refreshed");
                return;
            }
            // The connection signs in with another token set now (changed or removed): nothing to keep.
            Ok((404 | 409, _)) => break,
            _ => {}
        }
    }
    tracing::warn!(holder_id = %holder.id(), "refreshed oauth token set not stored");
}
