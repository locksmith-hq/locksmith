//! Certificate authorities: the gateway signs.
//!
//! `POST /internal/v1/pki/issuances/{issuance_id}/sign`, called by the control plane with the gateway service token
//! and the org header once it has checked and stored a request for a certificate or a revocation list. The gateway
//! reads the issuance back from the control plane (`GET /internal/v1/pki/issuances/{issuance_id}`: the issuing CA,
//! its wrapped key and chain, and what to sign), unwraps the CA's master seed with the KMS under the CA's own binding
//! `(org, CA id, CA_KEY_BINDING_VERSION, dek-wrap)`, and signs. It answers with the signed DER only. The seed and the
//! key derived from it are zeroized when this returns.
//!
//! The request names nothing but the issuance, so a caller holding the token cannot choose what is signed: the
//! contents come from the control plane's record. The gateway still enforces every rule of the chain itself
//! (`ls_pki::cert::issue`: the issuer is a CA that may sign certificates, the new certificate lies inside its validity,
//! its path length and its name constraints), and refuses when the unwrapped key is not the key of the CA's
//! certificate. Every failure is a bare status with no body detail.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use ls_envelope::{Binding, Purpose, WrappedDek};
use ls_pki::wire::{self, Issuance, Signed};
use ls_pki::{CA_KEY_BINDING_VERSION, KeySeed, SigningKey};
use uuid::Uuid;

use crate::decrypt::{ControlPlane, Internal, ORG_HEADER, Unwrapper};

/// The route, relative to the gateway's root.
pub const PATH: &str = "/internal/v1/pki/issuances/{issuance_id}/sign";

/// Largest answer read for an issuance: a chain of ML-DSA-87 certificates and a long revocation list fit.
const MAX_ISSUANCE_RESPONSE: usize = 8 * 1024 * 1024;

/// What the route needs. No `Debug`: the control-plane client holds the token.
#[derive(Clone)]
pub struct PkiState {
    pub control_plane: Arc<ControlPlane>,
    pub unwrapper: Arc<dyn Unwrapper>,
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    pub fixed_org: Option<Uuid>,
}

pub fn router(state: PkiState) -> Router {
    Router::new().route(PATH, post(sign)).with_state(state)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn sign(
    State(state): State<PkiState>,
    Path(issuance_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    match bearer(&headers) {
        Some(t) if state.control_plane.is_service_token(t) => {}
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    }
    let Some(org) = headers
        .get(ORG_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| Uuid::try_parse(v).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if state.fixed_org.is_some_and(|fixed| fixed != org) {
        return StatusCode::NOT_FOUND.into_response();
    }
    match sign_issuance(&state, org, issuance_id).await {
        Ok(der) => {
            tracing::info!(org.id = %org, issuance.id = %issuance_id, "certificate authority signed");
            Json(Signed {
                issuance_id,
                der: wire::b64(&der),
            })
            .into_response()
        }
        Err(status) => {
            tracing::warn!(org.id = %org, issuance.id = %issuance_id, status = status.as_u16(), "certificate authority signing refused");
            status.into_response()
        }
    }
}

async fn sign_issuance(
    state: &PkiState,
    org: Uuid,
    issuance_id: Uuid,
) -> Result<Vec<u8>, StatusCode> {
    let body = state
        .control_plane
        .for_org(org)
        .internal_get(
            &format!("internal/v1/pki/issuances/{issuance_id}"),
            MAX_ISSUANCE_RESPONSE,
        )
        .await
        .map_err(|e| match e {
            Internal::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::BAD_GATEWAY,
        })?;
    let issuance: Issuance = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)?;
    if issuance.issuance_id != issuance_id || issuance.ca.ca_id.is_nil() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let wrapped = wire::unb64(&issuance.ca.wrapped_key)
        .ok()
        .and_then(|b| WrappedDek::from_bytes(b).ok())
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let binding = Binding {
        org_id: *org.as_bytes(),
        secret_id: *issuance.ca.ca_id.as_bytes(),
        version: CA_KEY_BINDING_VERSION,
        purpose: Purpose::DekWrap,
    };
    let master = state
        .unwrapper
        .unwrap_dek(&wrapped, &binding)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let key = KeySeed::from_master(issuance.ca.algorithm, master.expose())
        .and_then(|seed| SigningKey::from_seed(&seed))
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    drop(master);
    wire::sign_issuance(&issuance, &key).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decrypt::BoxFuture;
    use axum::body::Body;
    use axum::http::Request;
    use ls_envelope::{SecretKey32, WrapError};
    use ls_pki::Algorithm;
    use ls_pki::cert::{Certificate, IssuedBy, Profile, Template, issue, verify_chain};
    use ls_pki::name::{AltNames, DnsConstraints, Subject};
    use ls_pki::wire::{CertificateSpec, CrlSpec, IssuingCa, RevokedSpec};
    use secrecy::SecretString;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};
    use tower::ServiceExt;
    use url::Url;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN: &str = "test-only-gateway-service-token-0123456789";
    const ORG: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000a1);
    const CA: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000d4);
    const ISSUANCE: Uuid = Uuid::from_u128(0x0198c0de_0000_7000_8000_0000000000e5);
    const MASTER: [u8; 32] = [9; 32];

    /// A wrapped blob as the KMS would make it: its header, then opaque bytes.
    fn wrapped_blob() -> Vec<u8> {
        let mut blob = ls_envelope::Header::v1(
            ls_envelope::WrapKeyId::new("gateway", 1)
                .unwrap()
                .to_key_id(),
        )
        .encode()
        .to_vec();
        blob.extend_from_slice(&[0x5a; 60]);
        blob
    }

    /// Opens `WRAPPED` to `MASTER` only under the CA's own binding, and records each binding asked for.
    #[derive(Default)]
    struct Kms(Mutex<Vec<Binding>>);
    impl Unwrapper for Kms {
        fn unwrap_dek<'a>(
            &'a self,
            wrapped: &'a WrappedDek,
            binding: &'a Binding,
        ) -> BoxFuture<'a, Result<SecretKey32, WrapError>> {
            self.0.lock().unwrap().push(*binding);
            let ok = wrapped.as_bytes() == wrapped_blob().as_slice()
                && binding.org_id == *ORG.as_bytes()
                && binding.secret_id == *CA.as_bytes()
                && binding.version == CA_KEY_BINDING_VERSION
                && binding.purpose == Purpose::DekWrap;
            Box::pin(async move {
                if ok {
                    Ok(SecretKey32::from_bytes(MASTER))
                } else {
                    Err(WrapError::Rejected { status: 400 })
                }
            })
        }
    }

    fn ca_key(alg: Algorithm) -> SigningKey {
        SigningKey::from_seed(&KeySeed::from_master(alg, &MASTER).unwrap()).unwrap()
    }

    fn make_root(alg: Algorithm, constraints: DnsConstraints) -> Certificate {
        let key = ca_key(alg);
        let now = SystemTime::now();
        issue(
            &Template {
                profile: Profile::Root,
                subject: Subject::common_name("Gateway Test Root").to_name().unwrap(),
                public_key: key.spki().unwrap(),
                alt_names: AltNames::default(),
                not_before: now - Duration::from_secs(60),
                not_after: now + Duration::from_secs(86_400 * 365),
                path_len: Some(0),
                name_constraints: constraints,
                crl_url: None,
            },
            IssuedBy::Itself(&key),
        )
        .unwrap()
    }

    fn leaf_spec(dns: &str) -> CertificateSpec {
        let (leaf, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
        let now = SystemTime::now();
        CertificateSpec::from_template(&Template {
            profile: Profile::Server,
            subject: Subject::common_name(dns).to_name().unwrap(),
            public_key: leaf.spki().unwrap(),
            alt_names: AltNames {
                dns: vec![dns.into()],
                ..AltNames::default()
            },
            not_before: now - Duration::from_secs(60),
            not_after: now + Duration::from_secs(86_400 * 30),
            path_len: None,
            name_constraints: DnsConstraints::default(),
            crl_url: None,
        })
        .unwrap()
    }

    fn issuance(alg: Algorithm, root: &Certificate) -> Issuance {
        Issuance {
            issuance_id: ISSUANCE,
            ca: IssuingCa {
                ca_id: CA,
                algorithm: alg,
                wrapped_key: wire::b64(&wrapped_blob()),
                chain: vec![wire::b64(root.der())],
            },
            certificate: Some(leaf_spec("api.acme.example")),
            crl: None,
        }
    }

    async fn make_app(
        server: &MockServer,
        body: &Issuance,
        fixed_org: Option<Uuid>,
    ) -> (Router, Arc<Kms>) {
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/pki/issuances/{ISSUANCE}")))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
        let cp = ControlPlane::new(
            Url::parse(&server.uri()).unwrap(),
            Uuid::nil(),
            SecretString::from(TOKEN),
        )
        .unwrap();
        let kms = Arc::new(Kms::default());
        let router = router(PkiState {
            control_plane: Arc::new(cp),
            unwrapper: kms.clone(),
            fixed_org,
        });
        (router, kms)
    }

    fn request(token: Option<&str>, org: Option<Uuid>) -> Request<Body> {
        let mut b = Request::post(format!("/internal/v1/pki/issuances/{ISSUANCE}/sign"));
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some(o) = org {
            b = b.header("x-locksmith-org", o.to_string());
        }
        b.body(Body::empty()).unwrap()
    }

    async fn signed(app: Router) -> (StatusCode, Option<Vec<u8>>) {
        let resp = app.oneshot(request(Some(TOKEN), Some(ORG))).await.unwrap();
        let st = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let der = serde_json::from_slice::<Signed>(&body)
            .ok()
            .map(|s| wire::unb64(&s.der).unwrap());
        (st, der)
    }

    #[tokio::test]
    async fn signs_a_leaf_with_every_algorithm_and_only_under_the_cas_binding() {
        for alg in Algorithm::ALL {
            let server = MockServer::start().await;
            let root = make_root(alg, DnsConstraints::default());
            let (app, kms) = make_app(&server, &issuance(alg, &root), None).await;
            let (st, der) = signed(app).await;
            assert_eq!(st, StatusCode::OK, "{alg:?}");
            let leaf = Certificate::from_der(&der.unwrap()).unwrap();
            verify_chain(&[leaf.clone(), root.clone()], SystemTime::now()).unwrap();
            assert_eq!(leaf.alt_names().unwrap().dns, vec!["api.acme.example"]);
            let asked = kms.0.lock().unwrap().clone();
            assert_eq!(asked.len(), 1);
            assert_eq!(asked[0].version, CA_KEY_BINDING_VERSION);
        }
    }

    #[tokio::test]
    async fn signs_a_revocation_list() {
        let server = MockServer::start().await;
        let root = make_root(Algorithm::MlDsa65, DnsConstraints::default());
        let now = wire::to_unix(SystemTime::now());
        let body = Issuance {
            certificate: None,
            crl: Some(CrlSpec {
                number: 7,
                this_update: now,
                next_update: now + 86_400,
                revoked: vec![RevokedSpec {
                    serial: "4a0b".into(),
                    revoked_at: now - 10,
                    reason: ls_pki::crl::Reason::KeyCompromise,
                }],
            }),
            ..issuance(Algorithm::MlDsa65, &root)
        };
        let (app, _) = make_app(&server, &body, None).await;
        let (st, der) = signed(app).await;
        assert_eq!(st, StatusCode::OK);
        let crl = ls_pki::crl::Crl::from_der(&der.unwrap()).unwrap();
        assert!(crl.verify_signed_by(&root));
        assert_eq!(crl.revoked_serials(), vec!["4a0b".to_owned()]);
    }

    #[tokio::test]
    async fn the_gateway_enforces_the_chain_rules_itself() {
        // A CA limited to acme.example cannot be made to sign another domain, whatever the record says.
        let server = MockServer::start().await;
        let root = make_root(
            Algorithm::MlDsa65,
            DnsConstraints {
                permitted: vec!["acme.example".into()],
                excluded: vec![],
            },
        );
        let mut body = issuance(Algorithm::MlDsa65, &root);
        body.certificate = Some(leaf_spec("bank.example"));
        let (app, _) = make_app(&server, &body, None).await;
        assert_eq!(signed(app).await.0, StatusCode::UNPROCESSABLE_ENTITY);

        // A record that names another CA's certificate for this key is refused.
        let server = MockServer::start().await;
        let other = {
            let (k, _) = SigningKey::generate(Algorithm::MlDsa65).unwrap();
            let now = SystemTime::now();
            issue(
                &Template {
                    profile: Profile::Root,
                    subject: Subject::common_name("Other").to_name().unwrap(),
                    public_key: k.spki().unwrap(),
                    alt_names: AltNames::default(),
                    not_before: now - Duration::from_secs(60),
                    not_after: now + Duration::from_secs(86_400),
                    path_len: None,
                    name_constraints: DnsConstraints::default(),
                    crl_url: None,
                },
                IssuedBy::Itself(&k),
            )
            .unwrap()
        };
        let (app, _) = make_app(&server, &issuance(Algorithm::MlDsa65, &other), None).await;
        assert_eq!(signed(app).await.0, StatusCode::UNPROCESSABLE_ENTITY);

        // A record that claims another algorithm than the CA key's is refused.
        let server = MockServer::start().await;
        let root = make_root(Algorithm::MlDsa65, DnsConstraints::default());
        let mut body = issuance(Algorithm::MlDsa65, &root);
        body.ca.algorithm = Algorithm::MlDsa87;
        let (app, _) = make_app(&server, &body, None).await;
        assert_eq!(signed(app).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn a_record_for_another_issuance_or_ca_is_refused() {
        let server = MockServer::start().await;
        let root = make_root(Algorithm::MlDsa65, DnsConstraints::default());
        let mut body = issuance(Algorithm::MlDsa65, &root);
        body.issuance_id = Uuid::from_u128(5);
        let (app, _) = make_app(&server, &body, None).await;
        assert_eq!(signed(app).await.0, StatusCode::BAD_GATEWAY);

        // The KMS opens the seed only under the CA's own id.
        let server = MockServer::start().await;
        let mut body = issuance(Algorithm::MlDsa65, &root);
        body.ca.ca_id = Uuid::from_u128(6);
        let (app, _) = make_app(&server, &body, None).await;
        assert_eq!(signed(app).await.0, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn refuses_without_the_token_and_outside_a_fixed_org() {
        let server = MockServer::start().await;
        let root = make_root(Algorithm::MlDsa65, DnsConstraints::default());
        let (app, kms) = make_app(
            &server,
            &issuance(Algorithm::MlDsa65, &root),
            Some(Uuid::from_u128(9)),
        )
        .await;
        for (token, org, want) in [
            (None, Some(ORG), StatusCode::UNAUTHORIZED),
            (Some("wrong"), Some(ORG), StatusCode::UNAUTHORIZED),
            (Some(TOKEN), None, StatusCode::BAD_REQUEST),
            (Some(TOKEN), Some(ORG), StatusCode::NOT_FOUND),
        ] {
            let resp = app.clone().oneshot(request(token, org)).await.unwrap();
            assert_eq!(resp.status(), want);
        }
        assert!(kms.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_issuance_the_control_plane_does_not_know_is_a_404() {
        let server = MockServer::start().await;
        let root = make_root(Algorithm::MlDsa65, DnsConstraints::default());
        let (app, _) = make_app(&server, &issuance(Algorithm::MlDsa65, &root), None).await;
        let resp = app
            .oneshot(request(Some(TOKEN), Some(Uuid::from_u128(7))))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}
