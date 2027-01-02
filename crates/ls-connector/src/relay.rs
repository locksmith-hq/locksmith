//! Calls through the gateway.

use super::*;

/// Redact `s` with `r`, lossily as UTF-8.
pub fn redact_str(r: &Redactor, s: &str) -> String {
    String::from_utf8_lossy(&r.redact_all(s.as_bytes())).into_owned()
}

/// Upstream request body.
pub enum RelayBody {
    Text(String),
    Bytes(Vec<u8>),
}

/// One relayed upstream request. Carries no credential: the gateway injects it.
pub struct RelayRequest {
    pub secret_id: String,
    /// The gateway uses the newest when absent.
    pub version: Option<u32>,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<RelayBody>,
}

/// The upstream response with this agent's token redacted (the gateway already redacted the vault
/// secret).
pub struct RelayOutput {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RelayOutput {
    /// `{"status", "headers", "body"}` (or `body_base64` for a non-UTF-8 body).
    pub fn to_json(&self) -> Value {
        let mut out = json!({ "status": self.status, "headers": self.headers });
        match std::str::from_utf8(&self.body) {
            Ok(s) => out["body"] = s.into(),
            Err(_) => out["body_base64"] = B64.encode(&self.body).into(),
        }
        out
    }
}

#[derive(Deserialize)]
struct RelayResp {
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    body: Option<String>,
    body_base64: Option<String>,
}

/// Refuse a caller-supplied credential header (`Authorization`, `Proxy-Authorization`,
/// `Cookie`).
pub fn reject_credential_headers(headers: &[(String, String)]) -> Result<()> {
    for (n, _) in headers {
        let n = n.trim();
        if CREDENTIAL_HEADERS.iter().any(|c| n.eq_ignore_ascii_case(c)) {
            return Err(usage(&format!(
                "header `{}` is not allowed: the gateway injects the credential",
                n.to_ascii_lowercase()
            )));
        }
    }
    Ok(())
}

/// `POST /v1/relay`. `req.secret_id` is validated as a UUID first.
pub fn relay(st: &State, req: RelayRequest) -> Result<RelayOutput> {
    let secret_id = uuid_like(&req.secret_id)?;
    let mut body = json!({
        "secret_id": secret_id,
        "method": req.method,
        "url": req.url,
        "headers": req.headers,
    });
    if let Some(version) = req.version {
        body["version"] = version.into();
    }
    match req.body {
        Some(RelayBody::Text(s)) => body["body"] = s.into(),
        Some(RelayBody::Bytes(b)) => match String::from_utf8(b) {
            Ok(s) => body["body"] = s.into(),
            Err(e) => body["body_base64"] = B64.encode(e.into_bytes()).into(),
        },
        None => {}
    }
    let resp = send(
        "relay",
        client()?
            .post(format!("{}/v1/relay", st.gateway_url))
            .bearer_auth(st.token.expose_secret())
            .headers(st.said())
            .header("content-type", "application/json")
            .body(body.to_string()),
    )?;
    let status = resp.status();
    let raw = read_body(resp)?;
    if !status.is_success() {
        return Err(http_fail(status, &raw, "relay"));
    }
    let r: RelayResp = serde_json::from_slice(&raw)
        .map_err(|_| fail("relay failed: unexpected response from the gateway"))?;
    let red = st.redactor();
    // The gateway already redacted the vault secret; this pass removes the agent's own token.
    let body = match (&r.body, &r.body_base64) {
        (Some(t), _) => red.redact_all(t.as_bytes()),
        (None, Some(b)) => red.redact_all(
            &B64.decode(b)
                .map_err(|_| fail("relay failed: unexpected response from the gateway"))?,
        ),
        (None, None) => Vec::new(),
    };
    let headers = r
        .headers
        .iter()
        .map(|(n, v)| (redact_str(&red, n), redact_str(&red, v)))
        .collect();
    Ok(RelayOutput {
        status: r.status,
        headers,
        body,
    })
}
