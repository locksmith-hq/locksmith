//! Certificates: a workspace's own authorities, end to end through the API. A fake core makes keys the way the
//! real one does ([`ls_pki::wire::provision_with_master`]), and a fake gateway reads each issuance back through
//! the internal route and signs it the way the real one does ([`ls_pki::wire::sign_issuance`]).

mod common;

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::people::World;
use http_body_util::BodyExt as _;
use ls_control_plane::app::AppState;
use ls_control_plane::auth::{OrgBinding, ServiceToken};
use ls_control_plane::db::sql;
use ls_control_plane::pki::{CaKeySource, CaSigner, PkiError, PkiFuture};
use ls_control_plane::problem::ApiError;
use ls_pki::cert::{self, Certificate, IssuedBy, Profile, Template};
use ls_pki::crl::Crl;
use ls_pki::name::{AltNames, DnsConstraints, Subject};
use ls_pki::wire::{self, Issuance, ProvisionRequest, ProvisionResponse, RequestSpec};
use ls_pki::{Algorithm, KeySeed, SigningKey};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const WRAP_HEADER: [u8; 4] = [0x4c, 0x53, 1, 9];

/// The fake core: a master seed derived from the authority's id, "wrapped" as a 4-byte header and the seed.
struct FakeCore;

fn master_of(ca_id: Uuid) -> [u8; 32] {
    let mut m = [0u8; 32];
    m[..16].copy_from_slice(ca_id.as_bytes());
    m[16..].copy_from_slice(ca_id.as_bytes());
    m
}

impl CaKeySource for FakeCore {
    fn provision(&self, req: ProvisionRequest) -> PkiFuture<'_, ProvisionResponse> {
        Box::pin(async move {
            let master = master_of(req.ca_id);
            let made = wire::provision_with_master(&req, &master).map_err(|_| PkiError::Refused)?;
            let mut wrapped = WRAP_HEADER.to_vec();
            wrapped.extend_from_slice(&master);
            Ok(ProvisionResponse {
                ca_id: req.ca_id,
                algorithm: req.algorithm,
                public_key: wire::b64(&made.spki),
                wrapped_key: wire::b64(&wrapped),
                wrap_key_id: "test:1".into(),
                certificate: made.certificate.as_deref().map(wire::b64),
                request: made.request.as_deref().map(wire::b64),
            })
        })
    }
}

/// The fake gateway. 0: signs. 1: down. 2: refuses. 3: answers a certificate for another key.
#[derive(Default)]
struct FakeGateway {
    app: OnceLock<Router>,
    mode: AtomicU8,
    signed: Mutex<Vec<Uuid>>,
}

impl FakeGateway {
    async fn read(&self, org: Uuid, issuance: Uuid) -> (StatusCode, Vec<u8>) {
        let req = Request::get(format!("/internal/v1/pki/issuances/{issuance}"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", org.to_string())
            .body(Body::empty())
            .unwrap();
        let res = self.app.get().unwrap().clone().oneshot(req).await.unwrap();
        let status = res.status();
        (
            status,
            res.into_body().collect().await.unwrap().to_bytes().to_vec(),
        )
    }
}

impl CaSigner for FakeGateway {
    fn sign(&self, org_id: Uuid, issuance_id: Uuid) -> PkiFuture<'_, Vec<u8>> {
        Box::pin(async move {
            match self.mode.load(Ordering::SeqCst) {
                1 => return Err(PkiError::Unavailable),
                2 => return Err(PkiError::Refused),
                _ => {}
            }
            let (status, body) = self.read(org_id, issuance_id).await;
            if status != StatusCode::OK {
                return Err(PkiError::Refused);
            }
            let issuance: Issuance =
                serde_json::from_slice(&body).map_err(|_| PkiError::Malformed)?;
            let wrapped = wire::unb64(&issuance.ca.wrapped_key).map_err(|_| PkiError::Malformed)?;
            let master: [u8; 32] = wrapped[4..].try_into().map_err(|_| PkiError::Malformed)?;
            let seed = KeySeed::from_master(issuance.ca.algorithm, &master)
                .map_err(|_| PkiError::Malformed)?;
            let key = SigningKey::from_seed(&seed).map_err(|_| PkiError::Malformed)?;
            if self.mode.load(Ordering::SeqCst) == 3
                && let Some(spec) = &issuance.certificate
            {
                let mut t = spec.to_template().map_err(|_| PkiError::Malformed)?;
                let (other, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
                t.public_key = other.spki().unwrap();
                let chain = issuance.ca.chain().map_err(|_| PkiError::Malformed)?;
                let c = cert::issue(
                    &t,
                    IssuedBy::Authority {
                        chain: &chain,
                        signer: &key,
                    },
                )
                .map_err(|_| PkiError::Refused)?;
                return Ok(c.der().to_vec());
            }
            let der = wire::sign_issuance(&issuance, &key).map_err(|_| PkiError::Refused)?;
            self.signed.lock().unwrap().push(issuance_id);
            Ok(der)
        })
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    state: AppState,
    org: Uuid,
    other: Uuid,
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

async fn setup(name: &str) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let signer: Arc<dyn CaSigner> = gw.clone();
    let kept: Arc<Mutex<Option<AppState>>> = Arc::default();
    let w = World::start_with({
        let kept = kept.clone();
        move |s| {
            let s = s
                .with_ca_keys(Arc::new(FakeCore))
                .with_ca_signer(signer)
                .with_service_token(ServiceToken::new(SecretString::from(TOKEN)));
            *kept.lock().unwrap() = Some(s.clone());
            s
        }
    })
    .await;
    gw.app.set(w.app.clone()).ok();
    let state = kept.lock().unwrap().take().unwrap();
    let org = new_org(&w, name).await;
    let other = new_org(&w, &format!("{name}-other")).await;
    Setup {
        w,
        gw,
        state,
        org,
        other,
    }
}

fn root_body(name: &str) -> Value {
    json!({ "name": name, "subject": { "common_name": format!("{name} CA"), "organization": "Acme" } })
}

async fn make(s: &Setup, body: Value) -> Value {
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/pki/authorities", body)
        .await
        .expect(StatusCode::CREATED)
        .body
}

fn csr(alg: Algorithm, cn: &str, dns: &[&str]) -> (SigningKey, String) {
    let (key, _) = SigningKey::generate(alg).unwrap();
    let names = AltNames {
        dns: dns.iter().map(|d| (*d).to_owned()).collect(),
        ..Default::default()
    };
    let der =
        ls_pki::csr::build(&key, &Subject::common_name(cn).to_name().unwrap(), &names).unwrap();
    (key, ls_pki::pem::encode("CERTIFICATE REQUEST", &der))
}

fn chain_of(pem: &str) -> Vec<Certificate> {
    ls_pki::pem::split_blocks(pem)
        .iter()
        .map(|p| Certificate::from_pem(p).unwrap())
        .collect()
}

#[tokio::test]
async fn a_root_an_intermediate_and_a_server_certificate_make_a_chain_that_verifies() {
    let s = setup("pki-chain").await;
    let root = make(&s, root_body("Acme Root")).await;
    assert_eq!(root["kind"], "root");
    assert_eq!(root["algorithm"], "ml-dsa-65");
    assert_eq!(root["post_quantum"], true);
    assert_eq!(root["status"], "active");
    let root_id = root["id"].as_str().unwrap();

    let mut body = root_body("Acme Issuing");
    body["parent_id"] = json!(root_id);
    body["permitted_dns"] = json!(["example.com"]);
    let inter = make(&s, body).await;
    assert_eq!(inter["kind"], "intermediate");
    assert_eq!(inter["path_len"], 0);
    assert_eq!(inter["permitted_dns"], json!(["example.com"]));
    let inter_id = inter["id"].as_str().unwrap();

    let (_key, request) = csr(Algorithm::MlDsa65, "api.example.com", &["api.example.com"]);
    let issued =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &format!("/v1/pki/authorities/{inter_id}/certificates"),
                json!({ "csr": request }),
            )
            .await
            .expect(StatusCode::CREATED)
            .body;
    assert_eq!(issued["profile"], "server");
    assert_eq!(issued["state"], "active");
    assert_eq!(issued["key_type"], "ml-dsa-65");
    assert_eq!(issued["post_quantum"], true);
    assert_eq!(issued["names"]["dns"], json!(["api.example.com"]));

    // The chain the API hands out verifies with the root, and the leaf lives 90 days by default.
    let chain = chain_of(issued["chain_pem"].as_str().unwrap());
    assert_eq!(chain.len(), 3);
    cert::verify_chain(&chain, SystemTime::now()).unwrap();
    let (nb, na) = chain[0].validity();
    let days = na.duration_since(nb).unwrap().as_secs() / 86_400;
    assert_eq!(days, 90);
    assert_eq!(
        chain[2].fingerprint_sha256(),
        root["fingerprint"].as_str().unwrap()
    );

    // The authority's chain endpoint answers PEM, the authority first.
    let r =
        s.w.anonymous()
            .dev(s.org)
            .get(&format!("/v1/pki/authorities/{inter_id}/chain"))
            .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        r.headers["content-type"],
        "application/pem-certificate-chain"
    );

    // Listing and reading.
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/pki/certificates")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let auths =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/pki/authorities")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(auths["items"].as_array().unwrap().len(), 2);
    let id = issued["id"].as_str().unwrap();
    s.w.anonymous()
        .dev(s.org)
        .get(&format!("/v1/pki/certificates/{id}"))
        .await
        .expect(StatusCode::OK);

    // The ledger has ids and algorithms, never a name.
    let ledger = s.w.ledger(s.org).await;
    let kinds: Vec<&str> = ledger.iter().map(|e| e.0.as_str()).collect();
    assert!(kinds.contains(&"certificate_authority.created"));
    assert!(kinds.contains(&"certificate.issued"));
    assert!(ledger.iter().all(|e| !e.3.contains("Acme")));

    // Another workspace sees none of it.
    s.w.anonymous()
        .dev(s.other)
        .get(&format!("/v1/pki/authorities/{root_id}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.anonymous()
        .dev(s.other)
        .get(&format!("/v1/pki/certificates/{id}"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn every_algorithm_makes_a_root_and_issues_to_classic_and_post_quantum_keys() {
    let s = setup("pki-algs").await;
    for alg in [
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "ml-dsa-65+ecdsa-p256",
        "ecdsa-p256",
    ] {
        let mut body = root_body(&format!("Root {alg}"));
        body["algorithm"] = json!(alg);
        let root = make(&s, body).await;
        assert_eq!(root["algorithm"], alg);
        assert_eq!(root["post_quantum"], alg != "ecdsa-p256");
        let root_id = root["id"].as_str().unwrap();
        for leaf in [Algorithm::EcdsaP256, Algorithm::MlDsa44] {
            let (_k, request) = csr(leaf, "svc.internal", &["svc.internal"]);
            let issued =
                s.w.anonymous()
                    .dev(s.org)
                    .post(
                        &format!("/v1/pki/authorities/{root_id}/certificates"),
                        json!({ "csr": request, "profile": "server_client", "validity_days": 30 }),
                    )
                    .await
                    .expect(StatusCode::CREATED)
                    .body;
            let chain = chain_of(issued["chain_pem"].as_str().unwrap());
            cert::verify_chain(&chain, SystemTime::now()).unwrap();
        }
    }
    assert!(
        s.w.anonymous()
            .dev(s.org)
            .post(
                "/v1/pki/authorities",
                json!({
                    "name": "bad", "algorithm": "rsa-2048", "subject": { "common_name": "x" }
                })
            )
            .await
            .status
            == StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn an_authority_refuses_names_outside_its_constraints_and_bad_requests() {
    let s = setup("pki-rules").await;
    let mut body = root_body("Scoped");
    body["permitted_dns"] = json!(["corp.example"]);
    let root = make(&s, body).await;
    let uri = format!(
        "/v1/pki/authorities/{}/certificates",
        root["id"].as_str().unwrap()
    );
    let (_k, outside) = csr(Algorithm::MlDsa65, "evil.test", &["evil.test"]);
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({ "csr": outside }))
            .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // The names in the body win over the request's, and still have to fit.
    let (_k, inside) = csr(Algorithm::MlDsa65, "a.corp.example", &["a.corp.example"]);
    let r =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &uri,
                json!({ "csr": inside, "names": { "dns": ["b.corp.example"] } }),
            )
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(r.body["names"]["dns"], json!(["b.corp.example"]));
    // Not a request at all, and a request whose signature was changed.
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({ "csr": "hello" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let (_k, good) = csr(Algorithm::EcdsaP256, "a.corp.example", &["a.corp.example"]);
    let mut der = ls_pki::pem::decode(&good).unwrap().1;
    let last = der.len() - 1;
    der[last] ^= 1;
    let tampered = ls_pki::pem::encode("CERTIFICATE REQUEST", &der);
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({ "csr": tampered }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    // A leaf over 398 days, and a profile that is an authority's.
    let (_k, ok) = csr(Algorithm::EcdsaP256, "c.corp.example", &["c.corp.example"]);
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({ "csr": ok, "validity_days": 400 }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({ "csr": ok, "profile": "intermediate" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    // A root whose path length is 0 signs no intermediate.
    let mut leafy = root_body("Leaves only");
    leafy["path_len"] = json!(0);
    let leafy = make(&s, leafy).await;
    let mut child = root_body("Child");
    child["parent_id"] = leafy["id"].clone();
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/pki/authorities", child)
        .await
        .expect(StatusCode::BAD_REQUEST);
    // Names are unique in a workspace.
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/pki/authorities", root_body("Scoped"))
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn revoking_puts_the_serial_on_a_signed_list_and_a_disabled_authority_issues_nothing() {
    let s = setup("pki-revoke").await;
    let root = make(&s, root_body("Revoker")).await;
    let root_id = root["id"].as_str().unwrap();
    let root_cert = Certificate::from_pem(root["certificate_pem"].as_str().unwrap()).unwrap();
    let uri = format!("/v1/pki/authorities/{root_id}/certificates");
    let (_k, request) = csr(Algorithm::MlDsa65, "door.internal", &["door.internal"]);
    let issued =
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({ "csr": request }))
            .await
            .expect(StatusCode::CREATED)
            .body;
    let id = issued["id"].as_str().unwrap();

    let crl_uri = format!("/v1/pki/authorities/{root_id}/crl");
    let first = s.w.anonymous().dev(s.org).get(&crl_uri).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.headers["content-type"], "application/pkix-crl");

    let revoked =
        s.w.anonymous()
            .dev(s.org)
            .post(
                &format!("/v1/pki/certificates/{id}/revoke"),
                json!({ "reason": "key_compromise" }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(revoked["state"], "revoked");
    assert_eq!(revoked["revocation_reason"], "key_compromise");
    s.w.anonymous()
        .dev(s.org)
        .post(&format!("/v1/pki/certificates/{id}/revoke"), json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    s.w.anonymous()
        .dev(s.org)
        .post(
            &format!("/v1/pki/certificates/{id}/revoke"),
            json!({ "reason": "bored" }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);

    // The list was signed again at revocation: read straight from the table, it names the serial.
    let mut c = s.w.pg.admin().await;
    let der: Vec<u8> = sql::query_scalar("SELECT crl FROM certificate_authorities WHERE id = $1")
        .bind(s.w.internal_id(root_id).await)
        .fetch_one(&mut c)
        .await
        .unwrap();
    let crl = Crl::from_der(&der).unwrap();
    assert!(crl.verify_signed_by(&root_cert));
    assert_eq!(
        crl.revoked_serials(),
        vec![issued["serial"].as_str().unwrap().to_owned()]
    );

    // The API's answer is that same list while it is fresh.
    let fetched = s.w.anonymous().dev(s.org).get(&crl_uri).await;
    assert_eq!(fetched.status, StatusCode::OK);

    // Turned off: it issues nothing more, and its list is still signed.
    let off =
        s.w.anonymous()
            .dev(s.org)
            .post(&format!("/v1/pki/authorities/{root_id}/disable"), json!({}))
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(off["status"], "disabled");
    let (_k, again) = csr(Algorithm::MlDsa65, "door.internal", &["door.internal"]);
    s.w.anonymous()
        .dev(s.org)
        .post(&uri, json!({ "csr": again }))
        .await
        .expect(StatusCode::CONFLICT);
    sql::query("UPDATE certificate_authorities SET crl_next_update = NULL WHERE id = $1")
        .bind(s.w.internal_id(root_id).await)
        .execute(&mut c)
        .await
        .unwrap();
    s.w.anonymous()
        .dev(s.org)
        .get(&crl_uri)
        .await
        .expect(StatusCode::OK);
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.contains(&"certificate.revoked".to_owned()));
    assert!(kinds.contains(&"certificate_authority.disabled".to_owned()));
}

#[tokio::test]
async fn a_disabled_intermediate_goes_on_its_parents_list_and_roots_take_no_reason() {
    let s = setup("pki-inter-revoke").await;
    let root = make(&s, root_body("Top")).await;
    let root_id = root["id"].as_str().unwrap();
    let root_cert = Certificate::from_pem(root["certificate_pem"].as_str().unwrap()).unwrap();
    let mut body = root_body("Middle");
    body["parent_id"] = json!(root_id);
    let inter = make(&s, body).await;
    let inter_id = inter["id"].as_str().unwrap();
    let inter_cert = Certificate::from_pem(inter["certificate_pem"].as_str().unwrap()).unwrap();
    assert_eq!(inter["revoked_at"], Value::Null);

    let dev = || s.w.anonymous().dev(s.org);
    dev()
        .post(
            &format!("/v1/pki/authorities/{inter_id}/disable?reason=bored"),
            json!({}),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    dev()
        .post(
            &format!("/v1/pki/authorities/{root_id}/disable?reason=key_compromise"),
            json!({}),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    let off = dev()
        .post(
            &format!("/v1/pki/authorities/{inter_id}/disable?reason=key_compromise"),
            json!({}),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(off["status"], "disabled");
    assert_eq!(off["revocation_reason"], "key_compromise");
    assert!(off["revoked_at"].is_string());

    // The parent's list was signed again at once and names the intermediate.
    let mut c = s.w.pg.admin().await;
    let der: Vec<u8> = sql::query_scalar("SELECT crl FROM certificate_authorities WHERE id = $1")
        .bind(s.w.internal_id(root_id).await)
        .fetch_one(&mut c)
        .await
        .unwrap();
    let crl = Crl::from_der(&der).unwrap();
    assert!(crl.verify_signed_by(&root_cert));
    assert_eq!(crl.revoked_serials(), vec![inter_cert.serial_hex()]);
    dev()
        .get(&format!("/v1/pki/authorities/{root_id}/crl"))
        .await
        .expect(StatusCode::OK);

    // Turning it off twice changes nothing; a root turned off goes on no list.
    let again = dev()
        .post(
            &format!("/v1/pki/authorities/{inter_id}/disable"),
            json!({}),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(again["revocation_reason"], "key_compromise");
    let root_off = dev()
        .post(&format!("/v1/pki/authorities/{root_id}/disable"), json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(root_off["revoked_at"], Value::Null);

    // More intermediates below than the table allows is refused before any key is made.
    let mut deep = root_body("Deep");
    deep["path_len"] = json!(11);
    dev()
        .post("/v1/pki/authorities", deep)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let reasons: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert_eq!(
        reasons
            .iter()
            .filter(|k| *k == "certificate_authority.disabled")
            .count(),
        2
    );
}

#[tokio::test]
async fn the_gateway_reads_an_issuance_once_and_only_for_its_own_workspace() {
    let s = setup("pki-issuance").await;
    let root = make(&s, root_body("Reader")).await;
    let root_id = s.w.internal_id(root["id"].as_str().unwrap()).await;
    let (_k, request) = csr(Algorithm::MlDsa65, "x.internal", &["x.internal"]);
    s.w.anonymous()
        .dev(s.org)
        .post(
            &format!(
                "/v1/pki/authorities/{}/certificates",
                root["id"].as_str().unwrap()
            ),
            json!({ "csr": request }),
        )
        .await
        .expect(StatusCode::CREATED);
    let used = *s.gw.signed.lock().unwrap().last().unwrap();
    // Read once: a second read answers 404.
    assert_eq!(s.gw.read(s.org, used).await.0, StatusCode::NOT_FOUND);

    // A fresh issuance: another workspace cannot read it, an old one is gone, the right one reads it once.
    let mut c = s.w.pg.admin().await;
    let fresh: Uuid = sql::query_scalar(
        "INSERT INTO certificate_issuances (org_id, ca_id, kind, spec) VALUES ($1, $2, 'crl', \
         '{\"number\":1,\"this_update\":1,\"next_update\":2,\"revoked\":[]}') RETURNING id",
    )
    .bind(s.org)
    .bind(root_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(s.gw.read(s.other, fresh).await.0, StatusCode::NOT_FOUND);
    let stale: Uuid = sql::query_scalar(
        "INSERT INTO certificate_issuances (org_id, ca_id, kind, spec, created_at) VALUES ($1, $2, 'crl', '{}', \
         now() - interval '2 minutes') RETURNING id",
    )
    .bind(s.org)
    .bind(root_id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(s.gw.read(s.org, stale).await.0, StatusCode::NOT_FOUND);
    let (status, body) = s.gw.read(s.org, fresh).await;
    assert_eq!(status, StatusCode::OK);
    let issuance: Issuance = serde_json::from_slice(&body).unwrap();
    assert_eq!(issuance.ca.ca_id, root_id);
    assert!(issuance.crl.is_some() && issuance.certificate.is_none());
    // Without the service token: refused.
    let req = Request::get(format!("/internal/v1/pki/issuances/{fresh}"))
        .header("x-locksmith-org", s.org.to_string())
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        s.w.app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn when_the_gateway_fails_nothing_is_kept_and_a_wrong_answer_is_refused() {
    let s = setup("pki-gateway").await;
    let root = make(&s, root_body("Parent")).await;
    let mut body = root_body("Child");
    body["parent_id"] = root["id"].clone();
    // Another request on the parent is in flight: a failed child must not take its issuance away.
    let mut c = s.w.pg.admin().await;
    let in_flight: Uuid = sql::query_scalar(
        "INSERT INTO certificate_issuances (org_id, ca_id, kind, spec) VALUES ($1, $2, 'crl', '{}') RETURNING id",
    )
    .bind(s.org)
    .bind(s.w.internal_id(root["id"].as_str().unwrap()).await)
    .fetch_one(&mut c)
    .await
    .unwrap();

    s.gw.mode.store(1, Ordering::SeqCst);
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/pki/authorities", body.clone())
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    s.gw.mode.store(2, Ordering::SeqCst);
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/pki/authorities", body.clone())
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // Nothing was kept: the name is free and only the root is listed.
    let list =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/pki/authorities")
            .await
            .expect(StatusCode::OK)
            .body;
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    let kept: i64 = sql::query_scalar("SELECT count(*) FROM certificate_issuances WHERE id = $1")
        .bind(in_flight)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(kept, 1, "the parent's other issuance is still there");
    s.gw.mode.store(0, Ordering::SeqCst);
    let child = make(&s, body).await;
    assert_eq!(child["status"], "active");

    // A certificate for another key than the request's is not stored.
    s.gw.mode.store(3, Ordering::SeqCst);
    let (_k, request) = csr(Algorithm::MlDsa65, "y.internal", &["y.internal"]);
    s.w.anonymous()
        .dev(s.org)
        .post(
            &format!(
                "/v1/pki/authorities/{}/certificates",
                root["id"].as_str().unwrap()
            ),
            json!({ "csr": request }),
        )
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(s.w.count("certificates", s.org, "true").await, 0);
}

#[tokio::test]
async fn members_read_and_only_owners_and_admins_make_or_issue() {
    let s = setup("pki-roles").await;
    let alice = s.w.person("alice").await;
    let bob = s.w.person("bob").await;
    s.w.plant(alice.org, bob.id, "member").await;
    let made =
        s.w.as_("alice")
            .org(alice.org)
            .post("/v1/pki/authorities", root_body("Alice Root"))
            .await
            .expect(StatusCode::CREATED)
            .body;
    s.w.as_("bob")
        .org(alice.org)
        .get("/v1/pki/authorities")
        .await
        .expect(StatusCode::OK);
    s.w.as_("bob")
        .org(alice.org)
        .post("/v1/pki/authorities", root_body("Bob Root"))
        .await
        .expect(StatusCode::FORBIDDEN);
    let (_k, request) = csr(Algorithm::MlDsa65, "z.internal", &["z.internal"]);
    let id = made["id"].as_str().unwrap();
    s.w.as_("bob")
        .org(alice.org)
        .post(
            &format!("/v1/pki/authorities/{id}/certificates"),
            json!({ "csr": request }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    // Who asks is checked before what is asked: a body that would not do is still a 403.
    for body in [
        json!({}),
        json!({ "csr": "not a request", "validity_days": 0 }),
    ] {
        s.w.as_("bob")
            .org(alice.org)
            .post(&format!("/v1/pki/authorities/{id}/certificates"), body)
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    s.w.as_("bob")
        .org(alice.org)
        .post("/v1/pki/authorities", json!({ "name": 7 }))
        .await
        .expect(StatusCode::FORBIDDEN);
    s.w.as_("bob")
        .org(alice.org)
        .post(&format!("/v1/pki/authorities/{id}/disable"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    // Who made it is recorded.
    let mut c = s.w.pg.admin().await;
    let by: Option<Uuid> =
        sql::query_scalar("SELECT created_by FROM certificate_authorities WHERE id = $1")
            .bind(s.w.internal_id(id).await)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(by, Some(alice.id));
}

#[tokio::test]
async fn expiring_certificates_are_listed_soonest_first() {
    let s = setup("pki-expiry").await;
    let root = make(&s, root_body("Expiry")).await;
    let uri = format!(
        "/v1/pki/authorities/{}/certificates",
        root["id"].as_str().unwrap()
    );
    for (cn, days) in [("a.internal", 200), ("b.internal", 10), ("c.internal", 20)] {
        let (_k, request) = csr(Algorithm::EcdsaP256, cn, &[cn]);
        s.w.anonymous()
            .dev(s.org)
            .post(&uri, json!({ "csr": request, "validity_days": days }))
            .await
            .expect(StatusCode::CREATED);
    }
    let soon =
        s.w.anonymous()
            .dev(s.org)
            .get("/v1/pki/certificates?expires_within_days=30")
            .await
            .expect(StatusCode::OK)
            .body;
    let names: Vec<&str> = soon["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["common_name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["b.internal", "c.internal"]);
}

/// An authority an outside root certifies is made only by the paid build, but a workspace keeps one it has after a
/// downgrade, so the free build must still read it, refuse to issue from it while it is pending, and use it once it
/// is active. Made here from the same building blocks the paid build uses.
#[tokio::test]
async fn a_pending_outside_root_authority_issues_nothing_until_it_is_activated() {
    use ls_control_plane::api::pki;
    let s = setup("pki-external").await;
    let org = OrgBinding::dev(s.org);
    let ca_id = Uuid::now_v7();
    let request = ProvisionRequest {
        org_id: s.org,
        ca_id,
        algorithm: Algorithm::MlDsa65,
        self_sign: None,
        request: Some(RequestSpec {
            subject: Subject::common_name("Acme Issuing (external)"),
        }),
    };
    let key = pki::provision_key(&s.state, &request).await.unwrap();
    let org_id = s.org;
    s.state
        .db()
        .with_org(org, move |c| {
            Box::pin(async move {
                pki::insert_authority(
                    c,
                    None,
                    org_id,
                    ca_id,
                    "Outside",
                    None,
                    Algorithm::MlDsa65,
                    &key,
                    None,
                    &[],
                    &DnsConstraints::default(),
                    None,
                    None,
                )
                .await
            })
        })
        .await
        .unwrap();

    let dev = || s.w.anonymous().dev(s.org);
    let listed = dev()
        .get("/v1/pki/authorities")
        .await
        .expect(StatusCode::OK)
        .body;
    let pending = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "Outside")
        .unwrap()
        .clone();
    assert_eq!(pending["kind"], "external");
    assert_eq!(pending["status"], "pending");
    let id = pending["id"].as_str().unwrap().to_owned();
    let request_pem = pending["request_pem"].as_str().unwrap().to_owned();

    // Pending: no certificates and no revocation list.
    let (_k, req) = csr(Algorithm::MlDsa65, "w.acme.test", &["w.acme.test"]);
    dev()
        .post(
            &format!("/v1/pki/authorities/{id}/certificates"),
            json!({ "csr": req.clone() }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    dev()
        .get(&format!("/v1/pki/authorities/{id}/crl"))
        .await
        .expect(StatusCode::CONFLICT);

    // The outside root signs the request; the authority takes the certificate and its chain, once.
    let (outside, _) = SigningKey::generate(Algorithm::MlDsa87).unwrap();
    let now = SystemTime::now();
    let day = std::time::Duration::from_secs(86_400);
    let root = cert::issue(
        &Template {
            profile: Profile::Root,
            subject: Subject::common_name("Outside Root").to_name().unwrap(),
            public_key: outside.spki().unwrap(),
            alt_names: AltNames::default(),
            not_before: now,
            not_after: now + day * 3650,
            path_len: None,
            name_constraints: DnsConstraints::default(),
            crl_url: None,
        },
        IssuedBy::Itself(&outside),
    )
    .unwrap();
    let parsed = ls_pki::csr::Csr::parse(request_pem.as_bytes()).unwrap();
    let theirs = cert::issue(
        &Template {
            profile: Profile::Intermediate,
            subject: parsed.subject.clone(),
            public_key: parsed.public_key.clone(),
            alt_names: AltNames::default(),
            not_before: now,
            not_after: now + day * 365,
            path_len: Some(0),
            name_constraints: DnsConstraints::default(),
            crl_url: None,
        },
        IssuedBy::Authority {
            chain: std::slice::from_ref(&root),
            signer: &outside,
        },
    )
    .unwrap();
    let activate = |cert: Certificate, chain: Vec<u8>| {
        s.state.db().with_org(org, move |c| {
            Box::pin(async move {
                sql::query("UPDATE certificate_authorities SET chain = $2 WHERE id = $1")
                    .bind(ca_id)
                    .bind(vec![chain])
                    .execute(&mut *c)
                    .await?;
                pki::activate(c, ca_id, &cert).await
            })
        })
    };
    let first: Result<(), ApiError> = activate(theirs.clone(), root.der().to_vec()).await;
    first.unwrap();
    let again: Result<(), ApiError> = activate(theirs.clone(), root.der().to_vec()).await;
    assert!(
        again.is_err(),
        "an active authority takes no second certificate"
    );

    // Active: it issues, with a chain up to the outside root.
    let issued = dev()
        .post(
            &format!("/v1/pki/authorities/{id}/certificates"),
            json!({ "csr": req }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    let chain = chain_of(issued["chain_pem"].as_str().unwrap());
    assert_eq!(chain.len(), 3);
    assert_eq!(chain[2].fingerprint_sha256(), root.fingerprint_sha256());
    cert::verify_chain(&chain, SystemTime::now()).unwrap();
}

#[tokio::test]
async fn a_plan_can_limit_authorities_and_active_certificates_and_renewing_always_works() {
    let s = setup("pki-limits").await;
    s.w.exec(
        r#"UPDATE plans SET limits = '{"certificate_authorities": 1, "active_certificates": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let as_org = || s.w.anonymous().dev(s.org);
    let root = make(&s, root_body("Root")).await;
    let second = as_org()
        .post("/v1/pki/authorities", root_body("Second"))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(second.body["type"], "urn:locksmith:problem:plan-limit");
    assert_eq!(
        second.body["detail"],
        "The Free plan includes 1 certificate authority"
    );

    let path = format!(
        "/v1/pki/authorities/{}/certificates",
        root["id"].as_str().unwrap()
    );
    let issue = async |name: &str| {
        let (_key, request) = csr(Algorithm::MlDsa44, name, &[name]);
        as_org().post(&path, json!({ "csr": request })).await
    };
    let first = issue("a.example.com").await.expect(StatusCode::CREATED);
    let signed = s.gw.signed.lock().unwrap().len();
    let refused = issue("b.example.com").await.expect(StatusCode::FORBIDDEN);
    assert_eq!(
        refused.body["detail"],
        "The Free plan includes 1 active certificate"
    );
    // Nothing was signed for it.
    assert_eq!(s.gw.signed.lock().unwrap().len(), signed);

    // A new certificate for the same names takes the place of the old one.
    let renewed = issue("a.example.com").await.expect(StatusCode::CREATED);
    issue("b.example.com").await.expect(StatusCode::FORBIDDEN);
    // Revoked ones give the place back.
    for c in [first, renewed] {
        let id = c.body["id"].as_str().unwrap();
        as_org()
            .post(&format!("/v1/pki/certificates/{id}/revoke"), json!({}))
            .await
            .expect(StatusCode::OK);
    }
    issue("b.example.com").await.expect(StatusCode::CREATED);
}
