//! The credential of one call, opened and placed where its binding says.

use super::*;

/// A binding whose calls the gateway signs in to a cloud, with no credential for the agent.
#[derive(Clone, Copy)]
pub(super) enum CloudBinding<'a> {
    Aws(&'a AwsBinding),
    Gcp(&'a crate::gcp_calls::GcpBinding),
}

/// The cloud a call is signed in to, once its address passed.
pub(super) enum SignedFor<'a> {
    Aws(&'a AwsBinding, crate::aws_calls::Scope),
    Gcp(&'a crate::gcp_calls::GcpBinding),
}

/// What an agent is told about a call that a Google Cloud role is not used for.
pub(super) fn gcp_refusal(why: crate::gcp_calls::Refusal) -> &'static str {
    use crate::gcp_calls::Refusal;
    match why {
        Refusal::Address => {
            "The gateway uses this Google Cloud role only with an https address of a Google API, such as \
             https://storage.googleapis.com. Do not retry with another URL."
        }
        Refusal::Credential => {
            "This call would answer a Google credential, and agents never get one. Send the API call you need the \
             credential for through the gateway instead."
        }
        Refusal::Method => {
            "Send the call with the method it is meant to run, not with a header that names another."
        }
        Refusal::Rpc => {
            "The gateway cannot check a call that names an RPC method. Send it to the API's REST address instead."
        }
        Refusal::Batch => {
            "A batch call carries other calls the gateway cannot check. Send them one at a time."
        }
    }
}

/// The access token of a Google Cloud call and what must not come back in its answer.
pub(super) async fn gcp_credential(
    relay: &Relay,
    binding: &crate::gcp_calls::GcpBinding,
    url: &Url,
) -> Result<Credential, Failure> {
    let failed = |outcome, slug| Failure::new(outcome, StatusCode::BAD_GATEWAY, slug);
    let access = relay
        .gcp
        .as_ref()
        .ok_or_else(|| failed(Outcome::InjectFailed, "gcp_identity_missing"))?;
    let token = access
        .token(relay.bindings.org_id, binding)
        .await
        .map_err(|reason| {
            tracing::info!(reason, "google cloud sign-in failed");
            match reason {
                "transient" | "rate_limited" => {
                    failed(Outcome::UpstreamUnreachable, "gcp_unreachable")
                }
                _ => failed(Outcome::UpstreamError, "gcp_refused"),
            }
        })?;
    let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let mut value = HeaderValue::from_str(&bearer)
        .map_err(|_| failed(Outcome::UpstreamError, "gcp_refused"))?;
    value.set_sensitive(true);
    Ok(Credential {
        inject: vec![(reqwest::header::AUTHORIZATION, value)],
        url: url.clone(),
        redactor: Redactor::new(&[Secret::new(REDACTION_LABEL, token.as_bytes())]),
    })
}

/// What an agent is told when it sends an AWS key or role somewhere else.
pub(super) const NOT_AN_AWS_ADDRESS: &str = "The gateway signs calls with this AWS key or role, and only to an https address of an \
     AWS service in the role's partition, such as https://dynamodb.us-east-1.amazonaws.com. API Gateway, load balancer \
     and EC2 addresses are not AWS services. Do not retry with another URL.";

/// The signature of a call to AWS and what must not come back in its answer.
pub(super) fn aws_credential(
    creds: &ls_proxy::aws::Credentials,
    scope: &crate::aws_calls::Scope,
    req: &Parsed,
    url: &Url,
) -> Result<Credential, Failure> {
    let mut secrets = vec![
        Secret::new(REDACTION_LABEL, creds.access_key_id.as_bytes()),
        Secret::new(REDACTION_LABEL, creds.secret_access_key.as_bytes()),
    ];
    if let Some(token) = &creds.session_token {
        secrets.push(Secret::new(REDACTION_LABEL, token.as_bytes()));
    }
    let inject = crate::aws_calls::sign(creds, scope, &req.method, url, &req.headers, &req.body);
    // The signature too, alone and in its header: S3 repeats it in the answer to a call it refuses.
    if let Some((_, signed)) = inject.iter().find(|(n, _)| n == "authorization") {
        let signed = signed.as_bytes();
        secrets.push(Secret::new(REDACTION_LABEL, signed));
        if let Some(at) = signed.iter().rposition(|b| *b == b'=') {
            secrets.push(Secret::new(REDACTION_LABEL, &signed[at + 1..]));
        }
    }
    Ok(Credential {
        inject,
        url: url.clone(),
        redactor: Redactor::new(&secrets),
    })
}

/// Sends a signed call to the test's own server in place of the cloud address it named.
#[cfg(test)]
pub(super) fn to_test_endpoint(
    relay: &Relay,
    signed: Option<&SignedFor<'_>>,
    mut binding: Binding,
    mut req: Parsed,
) -> (Binding, Parsed) {
    let at = match signed {
        Some(SignedFor::Aws(..)) => relay.aws.service_endpoint.as_ref(),
        Some(SignedFor::Gcp(_)) => relay.gcp.as_ref().and_then(|g| g.service_endpoint.as_ref()),
        None => None,
    };
    if let Some(at) = at {
        let mut at = Url::parse(at).unwrap();
        at.set_path(req.url.path());
        at.set_query(req.url.query());
        binding.origin = at.origin().ascii_serialization();
        binding.allow_private_hosts = true;
        req.url = at;
    }
    (binding, req)
}

/// What the relay sends: the headers to set (none for `query`), the URL (with the key for
/// `query`) and the redactor for the response.
pub(super) struct Credential {
    pub(super) inject: Vec<(HeaderName, HeaderValue)>,
    pub(super) url: Url,
    pub(super) redactor: Redactor,
}

/// The credential `binding` describes ([`crate::http_auth`]), from the decrypted `values`.
pub(super) async fn credential(
    relay: &Relay,
    binding: &Binding,
    versions: &[(Uuid, u32)],
    values: &std::collections::HashMap<Uuid, ls_envelope::SecretBytes>,
    url: &Url,
) -> Result<Credential, Failure> {
    use crate::http_auth::{AuthType, Slot, part};
    let whole = values.get(&binding.secret_id).ok_or_else(unusable)?;
    let key = part(whole.expose(), binding.field.as_deref()).ok_or_else(unusable)?;
    // Encoded forms of values shorter than this are not matched by ls-redact, so an echo could
    // not be caught: refuse rather than relay unscannable (fail closed).
    if key.len() < MIN_ENCODED_LEN {
        return Err(Failure::new(
            Outcome::InjectFailed,
            StatusCode::BAD_GATEWAY,
            "secret_too_short",
        ));
    }
    let mut secrets = vec![Secret::new(REDACTION_LABEL, &key)];
    if binding.field.is_some() {
        secrets.push(Secret::new(REDACTION_LABEL, whole.expose()));
    }
    // A slot's bytes; a part taken from a secret is redacted too when it is long enough to scan.
    let slot = |s: &Slot, secrets: &mut Vec<Secret>| -> Result<Zeroizing<Vec<u8>>, Failure> {
        if let Some(v) = &s.value {
            return Ok(Zeroizing::new(v.as_bytes().to_vec()));
        }
        let id = s.secret_id.ok_or_else(unusable)?;
        let v = values.get(&id).ok_or_else(unusable)?;
        let p = part(v.expose(), s.field.as_deref()).ok_or_else(unusable)?;
        if p.len() >= MIN_ENCODED_LEN {
            secrets.push(Secret::new(REDACTION_LABEL, &p));
        }
        if s.field.is_some() && v.expose().len() >= MIN_ENCODED_LEN {
            secrets.push(Secret::new(REDACTION_LABEL, v.expose()));
        }
        Ok(p)
    };
    let sensitive = |bytes: &[u8]| {
        let mut v = HeaderValue::from_bytes(bytes).map_err(|_| unusable())?;
        v.set_sensitive(true);
        Ok::<_, Failure>(v)
    };
    let mut out_url = url.clone();
    let inject = match binding.auth {
        AuthType::Header => {
            let name = HeaderName::from_bytes(binding.header.as_bytes()).map_err(|_| unusable())?;
            let value = render(&binding.template, &key).ok_or_else(unusable)?;
            Some((name, value))
        }
        AuthType::Basic => {
            let user = slot(
                binding.username.as_ref().ok_or_else(unusable)?,
                &mut secrets,
            )?;
            if let Some(first) = secrets.first_mut() {
                first.basic_auth_user = std::str::from_utf8(&user).ok().map(str::to_owned);
            }
            let value = crate::http_auth::basic(&user, &key);
            Some((reqwest::header::AUTHORIZATION, sensitive(&value)?))
        }
        AuthType::Query => {
            let param = binding.param.as_deref().ok_or_else(unusable)?;
            out_url = crate::http_auth::with_param(url, param, &key).ok_or_else(unusable)?;
            None
        }
        AuthType::OauthClient => {
            let id = slot(
                binding.client_id.as_ref().ok_or_else(unusable)?,
                &mut secrets,
            )?;
            let version = versions
                .iter()
                .find(|(s, _)| *s == binding.secret_id)
                .map_or(0, |(_, v)| *v);
            let token = oauth_token(relay, binding, version, &id, &key).await?;
            if token.len() >= MIN_ENCODED_LEN {
                secrets.push(Secret::new(REDACTION_LABEL, token.as_bytes()));
            }
            let mut value = Zeroizing::new(b"Bearer ".to_vec());
            value.extend_from_slice(token.as_bytes());
            Some((reqwest::header::AUTHORIZATION, sensitive(&value)?))
        }
    };
    Ok(Credential {
        inject: inject.into_iter().collect(),
        url: out_url,
        redactor: Redactor::new(&secrets),
    })
}

/// Largest token endpoint answer read.
const MAX_TOKEN_ANSWER: usize = 64 * 1024;

/// A token from `binding`'s token endpoint (client credentials, the client authenticated with
/// HTTP Basic), cached until shortly before it expires. The endpoint passes the same address
/// guard as any upstream; its answer never reaches the agent.
async fn oauth_token(
    relay: &Relay,
    binding: &Binding,
    version: u32,
    client_id: &[u8],
    client_secret: &[u8],
) -> Result<Zeroizing<String>, Failure> {
    use crate::http_auth::{TokenAnswer, basic, token_form, token_key};
    let token_url = binding
        .token_url
        .as_deref()
        .and_then(|u| Url::parse(u).ok())
        .ok_or_else(token_unavailable)?;
    let scope = binding.scope.as_deref().unwrap_or("");
    let cache_key = token_key(
        binding.secret_id,
        version,
        token_url.as_str(),
        scope,
        client_id,
    );
    if let Some(t) = relay.tokens.get(&cache_key) {
        return Ok(t);
    }
    let via = Binding {
        secret_id: binding.secret_id,
        origin: token_url.origin().ascii_serialization(),
        allow_private_hosts: binding.allow_private_hosts,
        ..Binding::default()
    };
    let no_internal = InternalHosts::default();
    let internal = if binding.first_use {
        &no_internal
    } else {
        relay.internal_hosts()
    };
    let target = egress::check_with(&via, &token_url, relay.resolver.as_ref(), internal)
        .await
        .map_err(|_| token_unavailable())?;
    let client = target
        .client(relay.options.connect_timeout, relay.options.timeout)
        .map_err(|_| token_unavailable())?;
    let mut auth = HeaderValue::from_bytes(&basic(client_id, client_secret))
        .map_err(|_| token_unavailable())?;
    auth.set_sensitive(true);
    let mut resp = client
        .post(target.url().clone())
        .header(reqwest::header::AUTHORIZATION, auth)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .header(
            reqwest::header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        )
        .body(token_form(Some(scope)))
        .send()
        .await
        .map_err(|_| token_unavailable())?;
    if !resp.status().is_success() {
        tracing::warn!(
            status = resp.status().as_u16(),
            "oauth token request refused"
        );
        return Err(token_unavailable());
    }
    let mut raw = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp.chunk().await.map_err(|_| token_unavailable())? {
        if raw.len() + chunk.len() > MAX_TOKEN_ANSWER {
            return Err(token_unavailable());
        }
        raw.extend_from_slice(&chunk);
    }
    let answer: TokenAnswer = serde_json::from_slice(&raw).map_err(|_| token_unavailable())?;
    if !answer.usable() {
        return Err(token_unavailable());
    }
    let expires_in = answer.expires_in;
    let token = answer.into_token();
    relay.tokens.put(cache_key, token.clone(), expires_in);
    Ok(token)
}

/// Whether any `name` header lists a coding other than `allowed` (case-insensitive), across
/// every value and comma-separated entry. A value that is not visible ASCII counts as one.
pub(super) fn names_coding_other_than(
    headers: &reqwest::header::HeaderMap,
    name: HeaderName,
    allowed: &str,
) -> bool {
    headers.get_all(name).iter().any(|v| {
        v.to_str()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .any(|c| !c.is_empty() && !c.eq_ignore_ascii_case(allowed))
            })
            .unwrap_or(true)
    })
}

/// The binding template with `{secret}` replaced by the value, as a sensitive header value.
/// `None` when the result is not a valid header value (e.g. the value has a newline).
pub(crate) fn render(template: &str, value: &[u8]) -> Option<HeaderValue> {
    let (prefix, suffix) = template.split_once("{secret}")?;
    let mut buf = Zeroizing::new(Vec::with_capacity(
        prefix.len() + value.len() + suffix.len(),
    ));
    buf.extend_from_slice(prefix.as_bytes());
    buf.extend_from_slice(value);
    buf.extend_from_slice(suffix.as_bytes());
    let mut v = HeaderValue::from_bytes(&buf).ok()?;
    v.set_sensitive(true);
    Some(v)
}
