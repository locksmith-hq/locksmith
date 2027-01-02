//! A token set: asked for, sealed and read.

use super::*;

/// A token set as stored (sealed). No `Debug`/`Clone`: it holds tokens.
pub struct TokenSet {
    pub(super) access_token: Zeroizing<String>,
    pub(super) refresh_token: Option<Zeroizing<String>>,
    /// Unix seconds.
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
struct TokenWire {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Deserialize)]
struct StoredWire {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
}

#[derive(Serialize)]
struct StoredOut<'a> {
    access_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<i64>,
}

pub(super) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl TokenSet {
    /// A stored token set's JSON.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let w: StoredWire = serde_json::from_slice(raw).ok()?;
        if w.access_token.is_empty() {
            return None;
        }
        Some(Self {
            access_token: Zeroizing::new(w.access_token),
            refresh_token: w
                .refresh_token
                .filter(|r| !r.is_empty())
                .map(Zeroizing::new),
            expires_at: w.expires_at,
        })
    }

    /// The access token alone.
    pub(crate) fn into_access_token(self) -> Zeroizing<String> {
        self.access_token
    }

    /// Unix seconds; none when the answer did not say.
    pub(crate) fn expires_at(&self) -> Option<i64> {
        self.expires_at
    }

    fn to_bytes(&self) -> Result<SecretBytes, &'static str> {
        let mut out = Zeroizing::new(Vec::with_capacity(8192));
        serde_json::to_writer(
            &mut *out,
            &StoredOut {
                access_token: &self.access_token,
                refresh_token: self.refresh_token.as_ref().map(|r| r.as_str()),
                expires_at: self.expires_at,
            },
        )
        .map_err(|_| "seal")?;
        Ok(SecretBytes::new(std::mem::take(&mut *out)))
    }

    pub(super) fn expiring(&self, now: i64) -> bool {
        self.expires_at
            .is_some_and(|at| at - REFRESH_MARGIN_SECS <= now)
    }
}

/// Ask the provider's token URL, signed in as `app` unless `form` carries the client itself. A refusal (400 or 401: a bad code or a revoked refresh token) is `auth`.
pub(crate) async fn token_request(
    http: &reqwest::Client,
    token_url: &str,
    app: Option<&App>,
    form: &[(&str, &str)],
    keep_refresh: Option<&Zeroizing<String>>,
) -> Result<TokenSet, &'static str> {
    ask_token(http, token_url, app, form, keep_refresh)
        .await
        .map_err(|e| if e == "client_refused" { "auth" } else { e })
}

/// GitHub answers `200` to a request it refuses, with an `error` of its own.
fn refused_with_200(raw: &[u8]) -> &'static str {
    #[derive(Deserialize)]
    struct Refusal {
        error: String,
    }
    match serde_json::from_slice::<Refusal>(raw) {
        Ok(r) if r.error == "incorrect_client_credentials" => "client_refused",
        Ok(r)
            if matches!(
                r.error.as_str(),
                "bad_verification_code" | "bad_refresh_token"
            ) =>
        {
            "auth"
        }
        _ => "invalid",
    }
}

/// [`token_request`], telling a refused client (`client_refused`) from a refused code or refresh token.
pub(super) async fn ask_token(
    http: &reqwest::Client,
    token_url: &str,
    app: Option<&App>,
    form: &[(&str, &str)],
    keep_refresh: Option<&Zeroizing<String>>,
) -> Result<TokenSet, &'static str> {
    let body = Zeroizing::new(
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish(),
    );
    let mut rb = http.post(token_url);
    if let Some(app) = app {
        rb = rb.basic_auth(&app.client_id, Some(app.client_secret.expose_secret()));
    }
    let mut resp = rb
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ACCEPT, "application/json")
        .body(body.as_bytes().to_vec())
        .send()
        .await
        .map_err(|_| "transient")?;
    let status = resp.status();
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| "transient")? {
        if raw.len() + chunk.len() > MAX_RESPONSE {
            return Err("invalid");
        }
        raw.extend_from_slice(&chunk);
    }
    match status.as_u16() {
        200 => {}
        code @ (400 | 401 | 403) => {
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
            }
            let error =
                serde_json::from_slice::<Refusal>(&raw).map_or_else(|_| String::new(), |r| r.error);
            return Err(match error.as_str() {
                "invalid_client" | "unauthorized_client" => "client_refused",
                "invalid_grant" | "access_denied" => "auth",
                // A `403` that names no OAuth refusal can come from a proxy or firewall in between, and pass: ending a
                // sign-in over it would make its user sign in again.
                _ if code == 403 => "transient",
                _ => "auth",
            });
        }
        429 => return Err("rate_limited"),
        _ => return Err("transient"),
    }
    let w: TokenWire = serde_json::from_slice(&raw).map_err(|_| refused_with_200(&raw))?;
    if w.access_token.is_empty() {
        return Err("invalid");
    }
    Ok(TokenSet {
        access_token: Zeroizing::new(w.access_token),
        // A provider that does not rotate refresh tokens leaves it out of a refresh's answer: keep the old one.
        refresh_token: w
            .refresh_token
            .filter(|r| !r.is_empty())
            .map(Zeroizing::new)
            .or_else(|| keep_refresh.cloned()),
        expires_at: w
            .expires_in
            .filter(|s| *s > 0)
            .map(|s| now_secs().saturating_add(s)),
    })
}

/// Seal `set` as version 1 of a fresh id to the environment's X-Wing seal key (see the module docs).
pub(super) async fn seal_token_set(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    environment_id: Uuid,
    set: &TokenSet,
) -> Result<SealedSet, &'static str> {
    seal_value(cp, unwrapper, org, environment_id, set.to_bytes()?).await
}

/// Seal `value` as version 1 of a fresh id to the environment's X-Wing seal key.
pub(super) async fn seal_value(
    cp: &ControlPlane,
    unwrapper: &dyn Unwrapper,
    org: Uuid,
    environment_id: Uuid,
    value: SecretBytes,
) -> Result<SealedSet, &'static str> {
    let credential_id = Uuid::new_v4();
    let binding = |purpose| Binding {
        org_id: *org.as_bytes(),
        secret_id: *credential_id.as_bytes(),
        version: 1,
        purpose,
    };
    let sealed = seal_version(&binding(Purpose::SecretPayload), &value).map_err(|_| "seal")?;
    drop(value);
    let (ciphertext, dek) = sealed.into_parts();
    let target = cp.target(environment_id).await.map_err(|_| "seal")?;
    let env_binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *environment_id.as_bytes(),
        version: 0,
        purpose: Purpose::DekWrap,
    };
    let private = unwrapper
        .unwrap_dek(&target.wrapped, &env_binding)
        .await
        .map_err(|_| "seal")?;
    let private = SealPrivateKey::from_secret(SealKeyKind::XWing, private);
    let key_id = KeyId(*target.key_id.as_bytes());
    let wrap = binding(Purpose::DekWrap);
    let wrapped = seal_dek_hpke(&dek, &private.public_key(), key_id, &wrap).map_err(|_| "seal")?;
    let check = open_dek_hpke(&private, &wrap, &wrapped).map_err(|_| "seal")?;
    if check.expose() != dek.expose() {
        return Err("seal");
    }
    drop((check, dek, private));
    Ok(SealedSet {
        credential_id,
        key_id: target.key_id,
        ciphertext: B64.encode(ciphertext),
        wrapped_dek: B64.encode(wrapped),
    })
}

/// A credential id as the control plane names it in a connection (`credential_ref`): base64url of its 16 bytes.
pub fn to_ref(id: Uuid) -> String {
    B64URL.encode(id.as_bytes())
}

pub(super) fn from_ref(r: &str) -> Option<Uuid> {
    let b = B64URL.decode(r.as_bytes()).ok()?;
    Uuid::from_slice(&b).ok().filter(|u| !u.is_nil())
}
