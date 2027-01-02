//! Exchanging a code for a token set, and installing the GitHub App.

use super::*;

#[derive(Serialize)]
pub(super) struct FinishWire<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) token_set: Option<&'a SealedSet>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<&'a str>,
}

/// A token set sealed for the control plane to keep (`SealedTokenSet` there).
#[derive(Serialize)]
pub struct SealedSet {
    pub(super) credential_id: Uuid,
    pub(super) key_id: Uuid,
    pub(super) ciphertext: String,
    pub(super) wrapped_dek: String,
}

pub(super) async fn exchange(
    state: &BrokerState,
    cp: &ControlPlane,
    org: Uuid,
    public: &Url,
    flow: &FlowExchange,
    q: &CallbackQuery,
) -> Result<SealedSet, &'static str> {
    let client = match (flow.provider.as_str(), &flow.mcp) {
        (mcp_oauth::PROVIDER, Some(mcp)) => Some(mcp.client.as_ref().ok_or("not_configured")?),
        (mcp_oauth::PROVIDER, None) => return Err("not_configured"),
        _ => None,
    };
    // Another authorization server's answer must not be taken for this one's (mix-up): checked before anything in it
    // is used.
    if client.is_some_and(|c| !mcp_oauth::issuer_holds(c, q.iss.as_deref())) {
        return Err("provider_error");
    }
    let code = match (&q.code, &q.error) {
        (_, Some(e)) if e == "access_denied" => return Err("denied"),
        (_, Some(e)) if client.is_some() && e == "unauthorized_client" => {
            return Err("client_refused");
        }
        (_, Some(_)) | (None, None) => return Err("provider_error"),
        (Some(c), None) if !c.is_empty() && c.len() <= 2048 => c,
        _ => return Err("provider_error"),
    };
    if flow.provider == github_app::PROVIDER {
        return install(state, cp, org, flow, q, code).await;
    }
    let redirect = redirect_uri(public);
    let grant = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("code_verifier", flow.code_verifier.as_str()),
    ];
    let (manifest, secret);
    let vendor = match client {
        Some(client) => {
            let decryptor = Decryptor::new(
                org,
                Arc::new(cp.for_org(org)),
                state.unwrapper.clone(),
                Arc::new(DekCache::new(CacheSettings::default())),
            );
            secret = client_secret(&decryptor, &state.apps.mcp, client).await?;
            Vendor::Mcp {
                client,
                secret: secret.as_ref(),
            }
        }
        None => {
            manifest = (state.manifests)(&flow.provider).ok_or("not_configured")?;
            Vendor::Provider {
                apps: &state.apps,
                manifest: &manifest,
            }
        }
    };
    let set = vendor
        .ask(&state.http, &grant, None)
        .await
        .map_err(|e| if e == "auth" { "exchange" } else { e })?;
    seal_token_set(cp, state.unwrapper.as_ref(), org, flow.environment_id, &set).await
}

/// The secret of Locksmith's client at an MCP server's authorization server, when it has one.
pub(crate) async fn client_secret(
    decryptor: &Decryptor,
    apps: &McpApps,
    client: &mcp_oauth::Client,
) -> Result<Option<SecretString>, &'static str> {
    if client.install_app {
        // Gone or replaced: a sign-in made with it can end only in a new one.
        return apps
            .secret(client)
            .map(|s| Some(s.clone()))
            .ok_or("client_refused");
    }
    let Some(id) = client.secret_credential_id else {
        return Ok(None);
    };
    let raw = decryptor.decrypt(id, 1).await.map_err(|_| "decrypt")?;
    let text = std::str::from_utf8(raw.expose()).map_err(|_| "invalid")?;
    Ok(Some(SecretString::from(text)))
}

/// Who gives the tokens: a provider this install has an app for, or an MCP server's authorization server.
#[derive(Clone, Copy)]
pub enum Vendor<'a> {
    Provider {
        apps: &'a Apps,
        manifest: &'a Manifest,
    },
    Mcp {
        client: &'a mcp_oauth::Client,
        secret: Option<&'a SecretString>,
    },
}

impl Vendor<'_> {
    /// Asks the token URL with `grant`, signed in as the client. `auth`: the code or refresh token was refused;
    /// `client_refused` (MCP servers only): the client was.
    pub(super) async fn ask(
        &self,
        http: &reqwest::Client,
        grant: &[(&str, &str)],
        keep_refresh: Option<&Zeroizing<String>>,
    ) -> Result<TokenSet, &'static str> {
        let mut form = grant.to_vec();
        match self {
            Self::Provider { apps, manifest } => {
                let app = apps.get(&manifest.id).ok_or("not_configured")?;
                let ep = endpoints(manifest).ok_or("not_configured")?;
                form.push(("client_id", &app.client_id));
                token_request(http, &ep.token_url, Some(app), &form, keep_refresh).await
            }
            Self::Mcp { client, secret } => {
                let basic = mcp_oauth::client_auth(client, *secret, &mut form).map_err(|e| {
                    // The install's app is gone or was replaced: only a new sign-in helps.
                    if client.install_app {
                        "client_refused"
                    } else {
                        e
                    }
                })?;
                ask_token(
                    http,
                    &client.token_endpoint,
                    basic.as_ref(),
                    &form,
                    keep_refresh,
                )
                .await
                // The install's app is this gateway's to set right, for every user at once: signing in again would
                // use the same app, so no account ends over it.
                .map_err(|e| match e {
                    "client_refused" if client.install_app => "not_configured",
                    e => e,
                })
            }
        }
    }
}

/// A GitHub App install coming back: keep the installation the user can reach (see [`crate::github_app`]).
pub(super) async fn install(
    state: &BrokerState,
    cp: &ControlPlane,
    org: Uuid,
    flow: &FlowExchange,
    q: &CallbackQuery,
    code: &str,
) -> Result<SealedSet, &'static str> {
    let app = state.apps.github().ok_or("not_configured")?;
    // An organization member who may not install asks an owner to; nothing is installed yet.
    if q.setup_action.as_deref() == Some("request") {
        return Err("requested");
    }
    let installation_id = q
        .installation_id
        .as_deref()
        .and_then(|i| i.parse::<u64>().ok())
        .filter(|i| *i > 0)
        .ok_or("provider_error")?;
    let id = app.verify(&state.http, code, installation_id).await?;
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    serde_json::to_writer(
        &mut *out,
        &github_app::Installation {
            github_installation_id: id,
        },
    )
    .map_err(|_| "seal")?;
    let value = SecretBytes::new(std::mem::take(&mut *out));
    seal_value(
        cp,
        state.unwrapper.as_ref(),
        org,
        flow.environment_id,
        value,
    )
    .await
}

/// Claim a flow by its state at `path`: `Err` is the page's reason.
pub(super) async fn claim<T: serde::de::DeserializeOwned, B: Serialize>(
    cp: &ControlPlane,
    path: &str,
    body: &B,
) -> Result<T, &'static str> {
    let body = serde_json::to_vec(body).map_err(|_| "unavailable")?;
    match cp.internal_post_json(path, body, MAX_RESPONSE).await {
        Ok((200, b)) => serde_json::from_slice(&b).map_err(|_| "unavailable"),
        Ok((404, _)) => Err("expired"),
        _ => Err("unavailable"),
    }
}
