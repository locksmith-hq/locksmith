//! Certificates: where a certificate authority's key is made and where it signs.
//!
//! This API never holds a certificate authority's key. The core makes it from a 32-byte master seed and wraps the
//! seed with the KMS (`POST /v1/pki/ca-keys/provision` in `services/core`); for a root it also signs the root's own
//! certificate before it lets go of the key. After that only the gateway unwraps the seed, and only to sign: this
//! API writes what is to be signed as an issuance (`certificate_issuances`) and asks the gateway to sign it by id
//! (`POST /internal/v1/pki/issuances/{id}/sign`). The gateway reads the issuance back from this API
//! (`GET /internal/v1/pki/issuances/{id}`), checks it again against the chain, signs and answers with the DER.
//!
//! [`CaKeySource`] and [`CaSigner`] are those two dependencies; [`CoreCaKeys`] and [`GatewayCaSigner`] the HTTP
//! clients. `locksmith-server` holds the core in the same process and passes a key source that calls it directly.
//! Every answer is checked here before it is stored ([`checked`], [`checked_signature`]). Nothing here logs or
//! returns a token or a response body: a failure is a static label.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use ls_pki::cert::Certificate;
use ls_pki::wire::{self, ProvisionRequest, ProvisionResponse};
use reqwest::{StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use crate::seal_keys::CoreConfig;
use crate::share_rewrap::ORG_HEADER;

/// The largest answer either service gives: a root certificate or a revocation list of many thousand entries.
const MAX_ANSWER: usize = 8 * 1024 * 1024;

/// Why no key or signature came back. A static label per case, never response text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkiError {
    /// The client could not be built or the URL could not be formed.
    Setup,
    /// The service did not answer, or answered with a status other than 200, 400 and 422.
    Unavailable,
    /// The service refused what it was asked (400 or 422): this API asked for something it should have refused.
    Refused,
    /// The service answered 200 with something that is not what was asked for.
    Malformed,
}

impl PkiError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Setup => "pki_setup",
            Self::Unavailable => "pki_unavailable",
            Self::Refused => "pki_refused",
            Self::Malformed => "pki_malformed",
        }
    }
}

pub type PkiFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, PkiError>> + Send + 'a>>;

/// Makes a certificate authority's key (and, for a root, its certificate; for an authority an outside root
/// certifies, its certificate request).
pub trait CaKeySource: Send + Sync {
    fn provision(&self, request: ProvisionRequest) -> PkiFuture<'_, ProvisionResponse>;
}

/// Signs an issuance this API has written. Answers the signed object's DER.
pub trait CaSigner: Send + Sync {
    fn sign(&self, org_id: Uuid, issuance_id: Uuid) -> PkiFuture<'_, Vec<u8>>;
}

/// A new authority's key as checked: public data and the wrapped seed only.
#[derive(Debug, Clone)]
pub struct NewCaKey {
    /// The key's `SubjectPublicKeyInfo` (DER).
    pub public_key: Vec<u8>,
    pub wrapped_key: Vec<u8>,
    pub wrap_key_id: String,
    /// A root's self-signed certificate.
    pub certificate: Option<Certificate>,
    /// An externally certified authority's certificate request (DER).
    pub request: Option<Vec<u8>>,
}

/// Check the core's answer against the request: the same authority and algorithm, a public key of that algorithm,
/// a wrapped seed, and exactly the certificate or request that was asked for, made with that key.
pub fn checked(
    request: &ProvisionRequest,
    answer: ProvisionResponse,
) -> Result<NewCaKey, PkiError> {
    use der::Decode as _;
    if answer.ca_id != request.ca_id || answer.algorithm != request.algorithm {
        return Err(PkiError::Malformed);
    }
    let public_key = wire::unb64(&answer.public_key).map_err(|_| PkiError::Malformed)?;
    let spki =
        spki::SubjectPublicKeyInfoOwned::from_der(&public_key).map_err(|_| PkiError::Malformed)?;
    if ls_pki::Algorithm::from_key_algorithm(&spki.algorithm) != Some(request.algorithm) {
        return Err(PkiError::Malformed);
    }
    let wrapped_key = wire::unb64(&answer.wrapped_key).map_err(|_| PkiError::Malformed)?;
    if !(21..=1044).contains(&wrapped_key.len())
        || answer.wrap_key_id.trim().is_empty()
        || answer.wrap_key_id.len() > 200
    {
        return Err(PkiError::Malformed);
    }
    let certificate = match (&request.self_sign, answer.certificate) {
        (Some(_), Some(c)) => {
            let der = wire::unb64(&c).map_err(|_| PkiError::Malformed)?;
            let cert = Certificate::from_der(&der).map_err(|_| PkiError::Malformed)?;
            if cert.subject_public_key_info() != &spki
                || !cert.is_self_issued()
                || !cert.verify_signed_by(&spki)
            {
                return Err(PkiError::Malformed);
            }
            Some(cert)
        }
        (None, None) => None,
        _ => return Err(PkiError::Malformed),
    };
    let csr = match (&request.request, answer.request) {
        (Some(_), Some(r)) => {
            let der = wire::unb64(&r).map_err(|_| PkiError::Malformed)?;
            let parsed = ls_pki::csr::Csr::parse(&der).map_err(|_| PkiError::Malformed)?;
            if parsed.public_key != spki {
                return Err(PkiError::Malformed);
            }
            Some(der)
        }
        (None, None) => None,
        _ => return Err(PkiError::Malformed),
    };
    Ok(NewCaKey {
        public_key,
        wrapped_key,
        wrap_key_id: answer.wrap_key_id,
        certificate,
        request: csr,
    })
}

fn client(timeout: Duration) -> Result<reqwest::Client, PkiError> {
    ls_http::builder()
        .map_err(|_| PkiError::Setup)?
        .connect_timeout(Duration::from_secs(3))
        .timeout(timeout)
        .build()
        .map_err(|_| PkiError::Setup)
}

fn url(base: &Url, segments: &[&str]) -> Result<Url, PkiError> {
    let mut url = base.clone();
    url.path_segments_mut()
        .map_err(|_| PkiError::Setup)?
        .pop_if_empty()
        .extend(segments);
    Ok(url)
}

/// The answer's bytes; `peer` and `call` name who was asked for what, for the log line of a failure.
async fn body(
    peer: &'static str,
    call: &'static str,
    resp: reqwest::Response,
) -> Result<Vec<u8>, PkiError> {
    match resp.status() {
        StatusCode::OK => {}
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            return Err(PkiError::Refused);
        }
        other => {
            ls_service::telemetry::call_refused(peer, call, other.as_u16());
            return Err(PkiError::Unavailable);
        }
    }
    if resp.content_length().is_some_and(|n| n > MAX_ANSWER as u64) {
        return Err(PkiError::Malformed);
    }
    let bytes = resp.bytes().await.map_err(|e| {
        ls_service::telemetry::call_unanswered(peer, call, ls_http::error_type(&e));
        PkiError::Unavailable
    })?;
    if bytes.len() > MAX_ANSWER {
        return Err(PkiError::Malformed);
    }
    Ok(bytes.to_vec())
}

/// Asks the core over HTTP with the core service token. No `Debug`/`Clone`: it holds the token.
pub struct CoreCaKeys {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl CoreCaKeys {
    pub fn new(config: &CoreConfig) -> Result<Self, PkiError> {
        Ok(Self {
            // Making an ML-DSA-87 key and signing a root takes milliseconds; the KMS call is what can be slow.
            client: client(Duration::from_secs(15))?,
            base: Url::parse(&config.url).map_err(|_| PkiError::Setup)?,
            token: SecretString::from(config.service_token.expose_secret().to_owned()),
        })
    }
}

impl CaKeySource for CoreCaKeys {
    fn provision(&self, request: ProvisionRequest) -> PkiFuture<'_, ProvisionResponse> {
        Box::pin(async move {
            let resp = self
                .client
                .post(url(&self.base, &["v1", "pki", "ca-keys", "provision"])?)
                .bearer_auth(self.token.expose_secret())
                .json(&request)
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "core",
                        "ca_key_provision",
                        ls_http::error_type(&e),
                    );
                    PkiError::Unavailable
                })?;
            let bytes = body("core", "ca_key_provision", resp).await?;
            serde_json::from_slice(&bytes).map_err(|_| PkiError::Malformed)
        })
    }
}

/// Asks the gateway over HTTP with the gateway service token. No `Debug`/`Clone`: it holds the token.
pub struct GatewayCaSigner {
    client: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl GatewayCaSigner {
    /// `url` is the gateway's base URL; `token` the gateway service token.
    pub fn new(url: &str, token: &SecretString) -> Result<Self, PkiError> {
        Ok(Self {
            client: client(Duration::from_secs(30))?,
            base: Url::parse(url).map_err(|_| PkiError::Setup)?,
            token: SecretString::from(token.expose_secret().to_owned()),
        })
    }

    fn sign_url(&self, issuance_id: Uuid) -> Result<Url, PkiError> {
        url(
            &self.base,
            &[
                "internal",
                "v1",
                "pki",
                "issuances",
                &issuance_id.to_string(),
                "sign",
            ],
        )
    }
}

impl CaSigner for GatewayCaSigner {
    fn sign(&self, org_id: Uuid, issuance_id: Uuid) -> PkiFuture<'_, Vec<u8>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(self.sign_url(issuance_id)?)
                .bearer_auth(self.token.expose_secret())
                .header(ORG_HEADER, org_id.to_string())
                .send()
                .await
                .map_err(|e| {
                    ls_service::telemetry::call_unanswered(
                        "gateway",
                        "certificate_sign",
                        ls_http::error_type(&e),
                    );
                    PkiError::Unavailable
                })?;
            let bytes = body("gateway", "certificate_sign", resp).await?;
            parse_signed(&bytes, issuance_id)
        })
    }
}

/// Parse a gateway answer for `issuance_id`: the signed object's DER.
pub fn parse_signed(body: &[u8], issuance_id: Uuid) -> Result<Vec<u8>, PkiError> {
    let signed: wire::Signed = serde_json::from_slice(body).map_err(|_| PkiError::Malformed)?;
    if signed.issuance_id != issuance_id {
        return Err(PkiError::Malformed);
    }
    wire::unb64(&signed.der).map_err(|_| PkiError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ls_pki::Algorithm;
    use ls_pki::name::Subject;
    use ls_pki::wire::{RequestSpec, RootSpec};

    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const CA: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000c1);

    fn root_request(alg: Algorithm) -> ProvisionRequest {
        ProvisionRequest {
            org_id: ORG,
            ca_id: CA,
            algorithm: alg,
            self_sign: Some(RootSpec {
                subject: Subject::common_name("Example Root"),
                not_before: 1_800_000_000,
                not_after: 1_900_000_000,
                path_len: Some(1),
                name_constraints: Default::default(),
                crl_url: None,
            }),
            request: None,
        }
    }

    /// What the core answers, made the way the core makes it.
    fn answer(request: &ProvisionRequest) -> ProvisionResponse {
        let made = wire::provision_with_master(request, &[7u8; 32]).unwrap();
        ProvisionResponse {
            ca_id: request.ca_id,
            algorithm: request.algorithm,
            public_key: wire::b64(&made.spki),
            wrapped_key: wire::b64(&[1u8; 92]),
            wrap_key_id: "gateway:1".into(),
            certificate: made.certificate.map(|c| wire::b64(&c)),
            request: made.request.map(|r| wire::b64(&r)),
        }
    }

    #[test]
    fn a_core_answer_is_checked_against_the_request() {
        for alg in Algorithm::ALL {
            let req = root_request(alg);
            let key = checked(&req, answer(&req)).unwrap();
            assert!(key.certificate.is_some() && key.request.is_none());
        }
        let mut ext = root_request(Algorithm::MlDsa65);
        ext.self_sign = None;
        ext.request = Some(RequestSpec {
            subject: Subject::common_name("Issuing CA"),
        });
        let key = checked(&ext, answer(&ext)).unwrap();
        assert!(key.certificate.is_none() && key.request.is_some());
    }

    #[test]
    fn a_core_answer_that_does_not_match_is_refused() {
        let req = root_request(Algorithm::MlDsa65);
        let mut other_ca = answer(&req);
        other_ca.ca_id = ORG;
        let mut other_alg = answer(&req);
        other_alg.algorithm = Algorithm::MlDsa87;
        let mut no_cert = answer(&req);
        no_cert.certificate = None;
        // A certificate made with another key.
        let mut other_key = answer(&req);
        other_key.public_key = answer(&root_request(Algorithm::MlDsa87)).public_key;
        let mut short_wrap = answer(&req);
        short_wrap.wrapped_key = wire::b64(&[1u8; 8]);
        for bad in [other_ca, other_alg, no_cert, other_key, short_wrap] {
            assert_eq!(checked(&req, bad).unwrap_err(), PkiError::Malformed);
        }
    }

    #[test]
    fn a_gateway_answer_is_for_its_issuance() {
        let id = Uuid::from_u128(5);
        let body = serde_json::json!({ "issuance_id": id, "der": wire::b64(b"abc") }).to_string();
        assert_eq!(parse_signed(body.as_bytes(), id).unwrap(), b"abc");
        assert_eq!(
            parse_signed(body.as_bytes(), Uuid::from_u128(6)).unwrap_err(),
            PkiError::Malformed
        );
        assert_eq!(parse_signed(b"nope", id).unwrap_err(), PkiError::Malformed);
    }

    #[test]
    fn builds_the_sign_url() {
        for base in ["http://127.0.0.1:8080", "http://127.0.0.1:8080/"] {
            let g = GatewayCaSigner::new(base, &SecretString::from("t".to_owned())).unwrap();
            let id = Uuid::from_u128(5);
            assert_eq!(
                g.sign_url(id).unwrap().as_str(),
                format!("http://127.0.0.1:8080/internal/v1/pki/issuances/{id}/sign")
            );
        }
    }
}
