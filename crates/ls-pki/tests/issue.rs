//! A whole authority's life: a post-quantum root, intermediates, leaf certificates from
//! certificate requests made by other software, the rules an issuer enforces, and revocation.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use ls_pki::cert::{self, Certificate, IssuedBy, Profile, Template};
use ls_pki::crl::{self, Crl, Reason, Revoked};
use ls_pki::csr::{self, Csr};
use ls_pki::name::{AltNames, DnsConstraints, Subject};
use ls_pki::verify::KeyType;
use ls_pki::{Algorithm, Error, SigningKey};

const DAY: Duration = Duration::from_secs(86_400);

fn now() -> SystemTime {
    // One instant for the whole run, in whole seconds (certificates carry no fractions).
    // Reading the clock per certificate let a child's validity end one second after its
    // issuer's when a second ticked over between them, and the issuer then refused it.
    static NOW: OnceLock<SystemTime> = OnceLock::new();
    *NOW.get_or_init(|| {
        let secs = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    })
}

struct Ca {
    key: SigningKey,
    chain: Vec<Certificate>,
}

fn template(profile: Profile, cn: &str, key: &SigningKey, days: u64) -> Template {
    Template {
        profile,
        subject: Subject::common_name(cn).to_name().unwrap(),
        public_key: key.spki().unwrap(),
        alt_names: AltNames::default(),
        not_before: now(),
        not_after: now() + DAY * days as u32,
        path_len: None,
        name_constraints: DnsConstraints::default(),
        crl_url: None,
    }
}

fn root(alg: Algorithm) -> Ca {
    let (key, _seed) = SigningKey::generate(alg).unwrap();
    let mut t = template(Profile::Root, &format!("Test Root {alg}"), &key, 3650);
    t.path_len = Some(2);
    let c = cert::issue(&t, IssuedBy::Itself(&key)).unwrap();
    Ca {
        key,
        chain: vec![c],
    }
}

fn intermediate(parent: &Ca, alg: Algorithm, t: impl FnOnce(&mut Template)) -> Result<Ca, Error> {
    let (key, _seed) = SigningKey::generate(alg).unwrap();
    let mut tpl = template(
        Profile::Intermediate,
        &format!("Test Intermediate {alg}"),
        &key,
        1825,
    );
    t(&mut tpl);
    let c = cert::issue(
        &tpl,
        IssuedBy::Authority {
            chain: &parent.chain,
            signer: &parent.key,
        },
    )?;
    let mut chain = vec![c];
    chain.extend(parent.chain.iter().cloned());
    Ok(Ca { key, chain })
}

fn leaf_from_csr(ca: &Ca, csr_pem: &[u8], profile: Profile) -> Result<Certificate, Error> {
    let csr = Csr::parse(csr_pem)?;
    let t = Template {
        profile,
        subject: csr.subject.clone(),
        public_key: csr.public_key.clone(),
        alt_names: csr.alt_names.clone(),
        not_before: now(),
        not_after: now() + DAY * 90,
        path_len: None,
        name_constraints: DnsConstraints::default(),
        crl_url: Some("https://pki.example/crl/test.crl".into()),
    };
    cert::issue(
        &t,
        IssuedBy::Authority {
            chain: &ca.chain,
            signer: &ca.key,
        },
    )
}

fn chain_of(leaf: &Certificate, ca: &Ca) -> Vec<Certificate> {
    let mut v = vec![leaf.clone()];
    v.extend(ca.chain.iter().cloned());
    v
}

#[test]
fn every_algorithm_builds_a_hierarchy_that_verifies() {
    for alg in Algorithm::ALL {
        let r = root(alg);
        let i = intermediate(&r, alg, |_| {}).unwrap();
        let (leaf_key, _) = SigningKey::generate(alg).unwrap();
        let mut t = template(Profile::ServerClient, "api", &leaf_key, 30);
        t.alt_names.dns = vec!["api.internal.example".into()];
        let leaf = cert::issue(
            &t,
            IssuedBy::Authority {
                chain: &i.chain,
                signer: &i.key,
            },
        )
        .unwrap();
        cert::verify_chain(&chain_of(&leaf, &i), now()).unwrap();
        assert_eq!(leaf.signature_algorithm(), Some(alg));
        assert_eq!(leaf.key_type().unwrap(), KeyType::Locksmith(alg));
        assert!(!leaf.is_ca());
        assert!(i.chain[0].is_ca());
        assert_eq!(leaf.alt_names().unwrap().dns, vec!["api.internal.example"]);
        // PEM round trip.
        let back = Certificate::from_pem(&leaf.to_pem()).unwrap();
        assert_eq!(back.der(), leaf.der());
    }
}

#[test]
fn mixed_hierarchy_post_quantum_root_composite_intermediate() {
    let r = root(Algorithm::MlDsa87);
    let i = intermediate(&r, Algorithm::MlDsa65EcdsaP256, |_| {}).unwrap();
    let ii = intermediate(&i, Algorithm::EcdsaP256, |t| t.path_len = Some(0)).unwrap();
    let csr = std::fs::read("tests/fixtures/openssl-p256.csr").unwrap();
    let leaf = leaf_from_csr(&ii, &csr, Profile::Server).unwrap();
    cert::verify_chain(&chain_of(&leaf, &ii), now()).unwrap();
}

#[test]
fn certificate_requests_from_openssl_are_certified() {
    let r = root(Algorithm::MlDsa65);
    for (file, kind) in [
        ("openssl-rsa.csr", "rsa-2048"),
        ("openssl-ed25519.csr", "ed25519"),
        ("openssl-p384.csr", "ecdsa-p384"),
        ("openssl-p256.csr", "ecdsa-p256"),
    ] {
        let pem = std::fs::read(format!("tests/fixtures/{file}")).unwrap();
        let csr = Csr::parse(&pem).unwrap();
        assert_eq!(csr.key_type.name(), kind);
        assert!(!csr.key_type.is_post_quantum());
        let leaf = leaf_from_csr(&r, &pem, Profile::Server).unwrap();
        let alt = leaf.alt_names().unwrap();
        assert_eq!(
            alt.ip,
            vec!["10.1.2.3".parse::<std::net::IpAddr>().unwrap()]
        );
        cert::verify_chain(&chain_of(&leaf, &r), now()).unwrap();
        let ku = leaf.key_usage().unwrap().unwrap();
        assert_eq!(ku.key_encipherment(), kind.starts_with("rsa"), "{kind}");
    }
}

#[test]
fn locksmith_csrs_round_trip_for_every_algorithm() {
    for alg in Algorithm::ALL {
        let (key, _) = SigningKey::generate(alg).unwrap();
        let alt = AltNames {
            dns: vec!["svc.example".into()],
            ..AltNames::default()
        };
        let der = csr::build(&key, &Subject::common_name("svc").to_name().unwrap(), &alt).unwrap();
        let pem = ls_pki::pem::encode("CERTIFICATE REQUEST", &der);
        let parsed = Csr::parse(pem.as_bytes()).unwrap();
        assert_eq!(parsed.key_type, KeyType::Locksmith(alg));
        assert_eq!(parsed.alt_names.dns, vec!["svc.example"]);
        assert_eq!(Csr::parse(&der).unwrap().public_key, key.spki().unwrap());
    }
}

#[test]
fn a_tampered_csr_is_refused() {
    let mut pem = std::fs::read("tests/fixtures/openssl-p256.csr").unwrap();
    let (_, mut der) = ls_pki::pem::decode(std::str::from_utf8(&pem).unwrap()).unwrap();
    // Flip one bit inside the subject.
    let pos = der.windows(7).position(|w| w == b"openssl").unwrap();
    der[pos] ^= 0x01;
    assert!(matches!(Csr::parse(&der), Err(Error::BadRequestSignature)));
    pem.truncate(40);
    assert!(Csr::parse(&pem).is_err());
    assert!(Csr::parse(&vec![0u8; csr::MAX_CSR_BYTES + 1]).is_err());
}

#[test]
fn issuer_rules_are_enforced() {
    let r = root(Algorithm::MlDsa65);
    let (k, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
    let by_root = |t: &Template| {
        cert::issue(
            t,
            IssuedBy::Authority {
                chain: &r.chain,
                signer: &r.key,
            },
        )
    };

    // A server certificate needs a name.
    let t = template(Profile::Server, "x", &k, 30);
    assert!(matches!(by_root(&t), Err(Error::Invalid(_))));

    // Outside the issuer's validity.
    let mut t = template(Profile::Client, "x", &k, 30);
    t.not_after = now() + DAY * 4000;
    t.profile = Profile::Intermediate;
    assert!(by_root(&t).is_err());

    // Leaf lifetime cap.
    let mut t = template(Profile::Client, "x", &k, 399);
    assert!(by_root(&t).is_err());
    t.not_after = now() + DAY * 398;
    assert!(by_root(&t).is_ok());

    // Backwards validity.
    let mut t = template(Profile::Client, "x", &k, 30);
    t.not_before = t.not_after;
    assert!(by_root(&t).is_err());

    // A leaf cannot carry CA-only fields.
    let mut t = template(Profile::Client, "x", &k, 30);
    t.path_len = Some(1);
    assert!(by_root(&t).is_err());

    // A root must be self-signed, and only a root signs itself.
    let t = template(Profile::Root, "x", &k, 30);
    assert!(by_root(&t).is_err());
    let t = template(Profile::Client, "x", &k, 30);
    assert!(cert::issue(&t, IssuedBy::Itself(&k)).is_err());
    let t = template(Profile::Root, "x", &k, 30);
    assert!(cert::issue(&t, IssuedBy::Itself(&r.key)).is_err());

    // The wrong key for the issuer's certificate.
    let t = template(Profile::Client, "x", &k, 30);
    assert!(
        cert::issue(
            &t,
            IssuedBy::Authority {
                chain: &r.chain,
                signer: &k,
            }
        )
        .is_err()
    );

    // A leaf cannot issue.
    let leaf = by_root(&template(Profile::Client, "leaf", &k, 30)).unwrap();
    let (k2, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
    let t = template(Profile::Client, "x", &k2, 10);
    assert!(matches!(
        cert::issue(
            &t,
            IssuedBy::Authority {
                chain: &[leaf, r.chain[0].clone()],
                signer: &k,
            }
        ),
        Err(Error::NotPermitted(_))
    ));
}

#[test]
fn path_length_is_enforced() {
    let r = root(Algorithm::MlDsa65); // path_len 2
    let i1 = intermediate(&r, Algorithm::MlDsa65, |t| t.path_len = Some(1)).unwrap();
    let i2 = intermediate(&i1, Algorithm::MlDsa65, |t| t.path_len = Some(0)).unwrap();
    // i2 allows no further intermediates; the root's 2 is also used up.
    assert!(matches!(
        intermediate(&i2, Algorithm::MlDsa65, |_| {}),
        Err(Error::NotPermitted(_))
    ));
    // Asking for more than the issuer allows.
    assert!(intermediate(&i1, Algorithm::MlDsa65, |t| t.path_len = Some(1)).is_err());
}

#[test]
fn name_constraints_are_inherited_and_enforced() {
    let r = root(Algorithm::MlDsa65);
    let i = intermediate(&r, Algorithm::MlDsa65, |t| {
        t.name_constraints = DnsConstraints {
            permitted: vec!["corp.example".into()],
            excluded: vec!["secret.corp.example".into()],
        }
    })
    .unwrap();
    // A child that asks for nothing inherits the constraints.
    let ii = intermediate(&i, Algorithm::MlDsa65, |_| {}).unwrap();
    let nc = ii.chain[0].name_constraints().unwrap().unwrap();
    assert_eq!(
        DnsConstraints::from_extension(&nc).unwrap().permitted,
        vec!["corp.example"]
    );
    // A child cannot widen them.
    assert!(
        intermediate(&i, Algorithm::MlDsa65, |t| {
            t.name_constraints.permitted = vec!["example".into()]
        })
        .is_err()
    );

    let (k, _) = SigningKey::generate(Algorithm::EcdsaP256).unwrap();
    let issue_for = |ca: &Ca, alt: AltNames| {
        let mut t = template(Profile::Server, "svc", &k, 30);
        t.alt_names = alt;
        cert::issue(
            &t,
            IssuedBy::Authority {
                chain: &ca.chain,
                signer: &ca.key,
            },
        )
    };
    let dns = |d: &str| AltNames {
        dns: vec![d.into()],
        ..AltNames::default()
    };
    assert!(issue_for(&ii, dns("api.corp.example")).is_ok());
    assert!(issue_for(&ii, dns("api.secret.corp.example")).is_err());
    assert!(issue_for(&ii, dns("evil.example")).is_err());
    assert!(issue_for(&ii, dns("*.corp.example")).is_err());
    assert!(
        issue_for(
            &ii,
            AltNames {
                dns: vec!["api.corp.example".into()],
                ip: vec!["10.0.0.1".parse().unwrap()],
                ..AltNames::default()
            }
        )
        .is_err(),
        "a constrained authority issues DNS names only"
    );
}

#[test]
fn revocation_lists_sign_and_verify() {
    for alg in Algorithm::ALL {
        let r = root(alg);
        let (k, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
        let leaf = cert::issue(
            &template(Profile::Client, "leaf", &k, 30),
            IssuedBy::Authority {
                chain: &r.chain,
                signer: &r.key,
            },
        )
        .unwrap();
        let der = crl::build(
            &r.chain[0],
            &r.key,
            7,
            now(),
            now() + DAY,
            &[
                Revoked {
                    serial: leaf.serial().as_bytes().to_vec(),
                    revoked_at: now(),
                    reason: Reason::KeyCompromise,
                },
                Revoked {
                    serial: vec![0x01, 0x02],
                    revoked_at: now(),
                    reason: Reason::Unspecified,
                },
            ],
        )
        .unwrap();
        let parsed = Crl::from_der(&der).unwrap();
        assert!(parsed.verify_signed_by(&r.chain[0]));
        assert_eq!(
            parsed.revoked_serials(),
            vec![leaf.serial_hex(), "0102".into()]
        );
        // Empty list too.
        assert!(crl::build(&r.chain[0], &r.key, 8, now(), now() + DAY, &[]).is_ok());
        // Another key cannot sign it.
        assert!(crl::build(&r.chain[0], &k, 9, now(), now() + DAY, &[]).is_err());
    }
}

#[test]
fn serials_are_random_positive_and_sixteen_bytes() {
    let r = root(Algorithm::MlDsa44);
    let (k, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..20 {
        let c = cert::issue(
            &template(Profile::Client, "x", &k, 1),
            IssuedBy::Authority {
                chain: &r.chain,
                signer: &r.key,
            },
        )
        .unwrap();
        let s = c.serial().as_bytes().to_vec();
        assert_eq!(s.len(), 16);
        assert!(s[0] & 0x80 == 0 && s[0] != 0);
        assert!(seen.insert(s));
    }
}

#[test]
fn an_independent_parser_reads_every_certificate() {
    use x509_parser::prelude::*;
    for alg in Algorithm::ALL {
        let r = root(alg);
        let i = intermediate(&r, alg, |t| {
            t.name_constraints.permitted = vec!["corp.example".into()];
            t.crl_url = Some("http://pki.corp.example/root.crl".into());
        })
        .unwrap();
        for c in i.chain.iter() {
            let (rest, x) = X509Certificate::from_der(c.der()).unwrap();
            assert!(rest.is_empty());
            assert_eq!(x.version(), X509Version::V3);
            assert!(x.is_ca());
            assert_eq!(
                x.tbs_certificate.serial.to_bytes_be(),
                c.serial().as_bytes()
            );
            assert_eq!(
                x.subject().as_raw(),
                ls_pki::name::der(c.subject_name()).unwrap().as_slice()
            );
            if alg == Algorithm::EcdsaP256 {
                // The one algorithm the independent parser can verify.
                let issuer = i.chain.last().unwrap();
                x.verify_signature(Some(
                    X509Certificate::from_der(issuer.der())
                        .unwrap()
                        .1
                        .public_key(),
                ))
                .unwrap();
            }
        }
        let (_, x) = X509Certificate::from_der(i.chain[0].der()).unwrap();
        assert!(x.name_constraints().unwrap().unwrap().critical);
        assert!(
            x.extensions()
                .iter()
                .any(|e| e.oid.to_id_string() == "2.5.29.31")
        );
    }
}

#[test]
fn check_agrees_with_issue_without_the_key() {
    let r = root(Algorithm::MlDsa65);
    let i = intermediate(&r, Algorithm::MlDsa65EcdsaP256, |t| {
        t.name_constraints.permitted = vec!["corp.example".into()]
    })
    .unwrap();
    let (k, _) = SigningKey::generate(Algorithm::MlDsa44).unwrap();
    for (dns, days, ok) in [
        ("api.corp.example", 30, true),
        ("evil.example", 30, false),
        ("api.corp.example", 500, false),
    ] {
        let mut t = template(Profile::Server, "svc", &k, days);
        t.alt_names.dns = vec![dns.into()];
        let checked = cert::check(&t, &i.chain);
        let issued = cert::issue(
            &t,
            IssuedBy::Authority {
                chain: &i.chain,
                signer: &i.key,
            },
        );
        assert_eq!(checked.is_ok(), ok, "{dns} {days}");
        assert_eq!(issued.is_ok(), ok, "{dns} {days}");
    }
    assert!(cert::check(&template(Profile::Server, "svc", &k, 30), &[]).is_err());
}
