//! Short-lived AWS and Google Cloud credentials, and SSH logins.

use super::*;

/// `POST /v1/aws/credentials` (D2): short-lived STS credentials as the AWS CLI `credential_process`
/// document `{"Version":1,"AccessKeyId","SecretAccessKey","SessionToken","Expiration"}`.
///
/// The document is the credential: it is returned in a zeroizing buffer and never logged. The
/// response is parsed and re-serialized, so nothing else the server sent can reach the output.
/// Every failure is one fixed message: no status, slug, server or transport text.
pub fn aws_credentials(st: &State, duration_secs: Option<u32>) -> Result<Zeroizing<String>> {
    const DENIED: &str = "AWS credentials were not issued (not granted, token expired or gateway \
                          unavailable); run `smith doctor` to check";
    let body = match duration_secs {
        Some(d) => json!({ "duration_secs": d }),
        None => json!({}),
    };
    let resp = send(
        "aws_credentials",
        client()?
            .post(format!("{}/v1/aws/credentials", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )
    .map_err(|_| fail(DENIED))?;
    if !resp.status().is_success() {
        return Err(fail(DENIED));
    }
    let raw = read_body(resp).map_err(|_| fail(DENIED))?;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct In {
        version: u8,
        access_key_id: String,
        secret_access_key: String,
        session_token: String,
        expiration: String,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Out<'a> {
        version: u8,
        access_key_id: &'a str,
        secret_access_key: &'a str,
        session_token: &'a str,
        expiration: &'a str,
    }
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(DENIED))?;
    let held = Zeroizing::new((
        doc.access_key_id,
        doc.secret_access_key,
        doc.session_token,
        doc.expiration,
    ));
    let (k, sk, t, e) = &*held;
    if doc.version != 1 || [k, sk, t, e].iter().any(|v| v.is_empty()) {
        return Err(fail(DENIED));
    }
    serde_json::to_string(&Out {
        version: 1,
        access_key_id: k,
        secret_access_key: sk,
        session_token: t,
        expiration: e,
    })
    .map(Zeroizing::new)
    .map_err(|_| fail(DENIED))
}

/// A Google Cloud access token the gateway handed out. No `Debug`: it holds the token.
pub struct GoogleToken {
    /// Letters, digits and `-._~+/=` only.
    pub access_token: Zeroizing<String>,
    /// When it ends (Unix seconds, by this machine's clock).
    pub expires_at: u64,
    /// The service account it acts as.
    pub service_account: String,
}

/// `POST /v1/gcp/credentials`: a short-lived access token of a bound service account. `secret_id` is the cloud role's
/// internal id, needed when the agent can use more than one. A refusal says what to do next, as
/// for a relayed call, and nothing else the server sent gets out.
pub fn gcp_credentials(
    st: &State,
    secret_id: Option<&str>,
    duration_secs: Option<u32>,
) -> Result<GoogleToken> {
    const UNUSABLE: &str = "the gateway's answer holds no usable Google Cloud credentials; run `smith doctor` to check";
    let asked = now_unix();
    let resp = send(
        "gcp_credentials",
        client()?
            .post(format!("{}/v1/gcp/credentials", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(json!({ "secret_id": secret_id, "duration_secs": duration_secs }).to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "Google Cloud credentials"));
    }

    #[derive(Deserialize)]
    struct In {
        access_token: String,
        expires_in: u64,
        service_account: String,
    }
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(UNUSABLE))?;
    let access_token = Zeroizing::new(doc.access_token);
    // Both go into a file and into HTTP answers, so nothing that would need escaping there.
    let plain = |s: &str, also: &[u8]| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
    };
    if !plain(&access_token, b"-._~+/=") || !plain(&doc.service_account, b"-.@") {
        return Err(fail(UNUSABLE));
    }
    Ok(GoogleToken {
        access_token,
        expires_at: asked.saturating_add(doc.expires_in.min(3600)),
        service_account: doc.service_account,
    })
}

/// A server the agent may log in to over SSH. Nothing in it is secret.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SshServer {
    /// The internal id of its key.
    pub secret_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_id: Option<String>,
    /// The key's name.
    pub name: String,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// The server's public key, as `known_hosts` has it.
    pub host_key: String,
    /// The public half of the key that logs in.
    pub public_key: String,
}

/// `GET /v1/ssh/servers`: the servers the agent may log in to.
///
/// They end up in the arguments and the config file of `ssh`, so an answer with a host, a user or a key that could mean
/// something else there is refused whole.
pub fn ssh_servers(st: &State) -> Result<Vec<SshServer>> {
    const UNUSABLE: &str = "ssh servers failed: unexpected response from the gateway";
    let resp = send(
        "ssh_servers",
        client()?
            .get(format!("{}/v1/ssh/servers", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "ssh servers"));
    }

    #[derive(Deserialize)]
    struct In {
        servers: Vec<SshServer>,
    }
    let word = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
    };
    let key = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -+/=".contains(&b))
    };
    let doc: In = serde_json::from_slice(&raw).map_err(|_| fail(UNUSABLE))?;
    let usable = doc.servers.iter().all(|s| {
        uuid_like(&s.secret_id).is_ok()
            && s.public_id.as_deref().is_none_or(public_secret_id)
            && word(&s.host)
            && !s.host.contains('@')
            && word(&s.user)
            && s.port != 0
            && key(&s.host_key)
            && key(&s.public_key)
            && ![Some(&s.name), s.project.as_ref(), s.environment.as_ref()]
                .into_iter()
                .flatten()
                .any(|t| t.chars().any(char::is_control))
    });
    if usable {
        Ok(doc.servers)
    } else {
        Err(fail(UNUSABLE))
    }
}

/// One login `ssh` asks to have signed, as it gave it.
pub struct SshLogin<'a> {
    pub secret_id: &'a str,
    /// The key of the server `ssh` reached, and that server's signature over the session.
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub host_signature: &'a [u8],
    pub data: &'a [u8],
}

/// `POST /v1/ssh/sign`: the signature of one login, good for that session only. A refusal says what to do next.
pub fn ssh_sign(st: &State, login: &SshLogin<'_>) -> Result<Vec<u8>> {
    const UNUSABLE: &str = "ssh login failed: unexpected response from the gateway";
    let body = json!({
        "secret_id": login.secret_id,
        "host_key": B64.encode(login.host_key),
        "session_id": B64.encode(login.session_id),
        "host_signature": B64.encode(login.host_signature),
        "data": B64.encode(login.data),
    });
    let resp = send(
        "ssh_sign",
        client()?
            .post(format!("{}/v1/ssh/sign", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "ssh login"));
    }

    #[derive(Deserialize)]
    struct In {
        signature: String,
    }
    serde_json::from_slice::<In>(&raw)
        .ok()
        .and_then(|a| B64.decode(a.signature).ok())
        .ok_or_else(|| fail(UNUSABLE))
}
