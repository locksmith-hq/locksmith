//! SigV4 for the gateway's own AWS calls: the SSM parameters it loads at start
//! ([`crate::ssm_env`]) and, behind an `AWS_IAM` Lambda function URL, its control-plane and JWKS
//! calls ([`crate::config::ENV_CONTROL_PLANE_SIGV4`]).
//!
//! Signs with the execution role's credentials from the environment (`AWS_ACCESS_KEY_ID`,
//! `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, what Lambda gives a function), through the same
//! SigV4 code the AWS relay uses ([`ls_proxy::aws::sigv4`]). Every signed request carries
//! `x-amz-content-sha256`, so the body is covered whatever the service expects.

use std::time::SystemTime;

use ls_proxy::aws::Credentials;
use ls_proxy::aws::sigv4::{self, Scope};
use reqwest::header::{HeaderName, HeaderValue};
use url::Url;
use zeroize::Zeroizing;

/// Why a signer could not be built. Names the variable, never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerError {
    Missing(&'static str),
    Invalid(&'static str),
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(v) => write!(f, "{v} is not set"),
            Self::Invalid(v) => write!(f, "{v} has an invalid value"),
        }
    }
}

/// Signs requests for one AWS service in one region. No `Debug` or `Clone`: it holds the
/// credentials.
pub struct AwsSigner {
    creds: Credentials,
    region: String,
    service: String,
}

impl AwsSigner {
    /// `service` is the SigV4 signing name (`lambda`, `ssm`), lowercase letters, digits and `-`.
    pub fn new(
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        region: &str,
        service: &str,
    ) -> Result<Self, SignerError> {
        let secret_access_key = Zeroizing::new(secret_access_key);
        let session_token = session_token.filter(|t| !t.is_empty()).map(Zeroizing::new);
        let printable = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if !printable(&access_key_id) {
            return Err(SignerError::Invalid("AWS_ACCESS_KEY_ID"));
        }
        if !printable(&secret_access_key) {
            return Err(SignerError::Invalid("AWS_SECRET_ACCESS_KEY"));
        }
        if session_token.as_ref().is_some_and(|t| !printable(t)) {
            return Err(SignerError::Invalid("AWS_SESSION_TOKEN"));
        }
        if !valid_name(region) {
            return Err(SignerError::Invalid("AWS_REGION"));
        }
        if !valid_name(service) {
            return Err(SignerError::Invalid("service"));
        }
        Ok(Self {
            creds: Credentials {
                access_key_id,
                secret_access_key,
                session_token,
            },
            region: region.to_owned(),
            service: service.to_owned(),
        })
    }

    /// Credentials and region from the process environment.
    pub fn from_env(service: &str) -> Result<Self, SignerError> {
        Self::from_lookup(|k| std::env::var(k).ok(), service)
    }

    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        service: &str,
    ) -> Result<Self, SignerError> {
        let need = |k: &'static str| {
            get(k)
                .filter(|v| !v.is_empty())
                .ok_or(SignerError::Missing(k))
        };
        Self::new(
            need("AWS_ACCESS_KEY_ID")?,
            need("AWS_SECRET_ACCESS_KEY")?,
            get("AWS_SESSION_TOKEN"),
            &need("AWS_REGION")?,
            service,
        )
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// The headers that sign `method url` with `body` and the given extra `headers` (which the
    /// caller sends unchanged): `x-amz-content-sha256`, `x-amz-date`, `authorization` and, with
    /// a session token, `x-amz-security-token`. The last two are marked sensitive.
    pub fn sign(
        &self,
        method: &reqwest::Method,
        url: &Url,
        headers: &[(&str, &str)],
        body: &[u8],
        now: SystemTime,
    ) -> Vec<(HeaderName, HeaderValue)> {
        sign(
            &self.creds,
            &self.region,
            &self.service,
            method,
            url,
            headers,
            body,
            now,
        )
    }
}

/// [`AwsSigner::sign`] with credentials held elsewhere, which must be printable ASCII.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign(
    creds: &Credentials,
    region: &str,
    service: &str,
    method: &reqwest::Method,
    url: &Url,
    headers: &[(&str, &str)],
    body: &[u8],
    now: SystemTime,
) -> Vec<(HeaderName, HeaderValue)> {
    let payload_hash = sigv4::hex_sha256(body);
    let mut wire: Vec<(String, String)> = Vec::with_capacity(headers.len() + 2);
    wire.push(("host".to_owned(), host(url)));
    wire.push(("x-amz-content-sha256".to_owned(), payload_hash.clone()));
    wire.extend(
        headers
            .iter()
            .map(|(k, v)| ((*k).to_ascii_lowercase(), (*v).to_owned())),
    );
    let req = sigv4::Request {
        method: method.as_str().to_owned(),
        path: url.path().to_owned(),
        query: url.query().unwrap_or("").to_owned(),
        headers: wire,
        payload_hash: payload_hash.clone(),
    };
    let amz_date = sigv4::amz_date(now);
    let scope = Scope {
        date: amz_date[..8].to_owned(),
        region: region.to_owned(),
        service: service.to_owned(),
    };
    let signed = sigv4::sign(&req, creds, &scope, &amz_date, &[]);
    let mut out = vec![(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash).expect("hex is a valid header value"),
    )];
    for (name, value) in signed.headers {
        // Every value is printable ASCII (checked credentials, hex, digits).
        let Ok(mut v) = HeaderValue::from_str(value.as_str()) else {
            continue;
        };
        if name != "x-amz-date" {
            v.set_sensitive(true);
        }
        out.push((HeaderName::from_static(name), v));
    }
    out
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The `Host` value reqwest sends for `url`: the port only when it is not the scheme's default.
fn host(url: &Url) -> String {
    let h = url.host_str().unwrap_or_default();
    match url.port() {
        Some(p) => format!("{h}:{p}"),
        None => h.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn signer(token: Option<&str>) -> AwsSigner {
        AwsSigner::new(
            "AKIDEXAMPLE".into(),
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            token.map(str::to_owned),
            "us-east-1",
            "lambda",
        )
        .unwrap()
    }

    fn get<'a>(h: &'a [(HeaderName, HeaderValue)], name: &str) -> Option<&'a HeaderValue> {
        h.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    #[test]
    fn signs_host_body_and_extra_headers() {
        let url = Url::parse("https://abc.lambda-url.us-east-1.on.aws/internal/v1/x?a=1").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let h = signer(Some("sess")).sign(
            &reqwest::Method::POST,
            &url,
            &[("content-type", "application/json")],
            b"{}",
            now,
        );
        let auth = get(&h, "authorization").unwrap();
        assert!(auth.is_sensitive());
        let auth = auth.to_str().unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/lambda/aws4_request, "
        ));
        assert!(auth.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
        ));
        assert_eq!(
            get(&h, "x-amz-content-sha256").unwrap(),
            sigv4::hex_sha256(b"{}").as_str()
        );
        assert_eq!(get(&h, "x-amz-date").unwrap(), "20231114T221320Z");
        assert!(get(&h, "x-amz-security-token").unwrap().is_sensitive());
    }

    #[test]
    fn the_signature_changes_with_the_body() {
        let url = Url::parse("https://h.example/p").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let s = signer(None);
        let a = s.sign(&reqwest::Method::POST, &url, &[], b"a", now);
        let b = s.sign(&reqwest::Method::POST, &url, &[], b"b", now);
        assert_ne!(get(&a, "authorization"), get(&b, "authorization"));
        assert!(get(&a, "x-amz-security-token").is_none());
    }

    #[test]
    fn host_keeps_a_non_default_port() {
        assert_eq!(
            host(&Url::parse("http://127.0.0.1:4566/").unwrap()),
            "127.0.0.1:4566"
        );
        assert_eq!(
            host(&Url::parse("https://h.example:443/").unwrap()),
            "h.example"
        );
    }

    #[test]
    fn from_lookup_names_what_is_missing() {
        let env = |k: &str| match k {
            "AWS_ACCESS_KEY_ID" => Some("AKID".to_owned()),
            "AWS_SECRET_ACCESS_KEY" => Some("secret".to_owned()),
            _ => None,
        };
        assert_eq!(
            AwsSigner::from_lookup(env, "ssm").err(),
            Some(SignerError::Missing("AWS_REGION"))
        );
        assert!(AwsSigner::new("a".into(), "b".into(), None, "us-east-1", "SSM").is_err());
    }
}
