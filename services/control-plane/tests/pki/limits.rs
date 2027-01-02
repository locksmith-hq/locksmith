//! Who may issue, and how many.

use super::*;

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
