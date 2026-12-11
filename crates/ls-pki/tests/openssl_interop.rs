//! Interoperability with OpenSSL 3.5, the first OpenSSL with ML-DSA. Run with an OpenSSL 3.5+
//! binary (or a wrapper script around one) named in `LS_PKI_OPENSSL`:
//!
//! ```sh
//! LS_PKI_OPENSSL=/path/to/openssl cargo test -p ls-pki --test openssl_interop -- --ignored
//! ```
//!
//! OpenSSL must verify Locksmith's chains and revocation lists, and Locksmith must certify keys
//! OpenSSL made. (OpenSSL 3.5 has no composite signatures, so those are checked against the IETF
//! vectors instead.)

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use ls_pki::cert::{self, Certificate, IssuedBy, Profile, Template};
use ls_pki::crl::{self, Reason, Revoked};
use ls_pki::csr::Csr;
use ls_pki::name::{AltNames, DnsConstraints, Subject};
use ls_pki::{Algorithm, SigningKey};

fn openssl() -> Option<String> {
    std::env::var("LS_PKI_OPENSSL").ok()
}

fn run(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(openssl().unwrap())
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

fn now() -> SystemTime {
    let s = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    SystemTime::UNIX_EPOCH + Duration::from_secs(s - 60)
}

fn tpl(profile: Profile, cn: &str, spki: spki::SubjectPublicKeyInfoOwned, days: u32) -> Template {
    Template {
        profile,
        subject: Subject::common_name(cn).to_name().unwrap(),
        public_key: spki,
        alt_names: AltNames::default(),
        not_before: now(),
        not_after: now() + Duration::from_secs(86_400) * days,
        path_len: None,
        name_constraints: DnsConstraints::default(),
        crl_url: None,
    }
}

fn workdir(name: &str) -> PathBuf {
    let d = std::env::var("LS_PKI_INTEROP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
#[ignore = "needs OpenSSL 3.5+ in LS_PKI_OPENSSL"]
fn openssl_verifies_locksmith_chains_and_crls() {
    if openssl().is_none() {
        return;
    }
    for alg in [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::EcdsaP256,
    ] {
        let dir = workdir(&format!("ls-pki-interop-{}", alg.key()));
        let (rk, _) = SigningKey::generate(alg).unwrap();
        let root = cert::issue(
            &tpl(Profile::Root, "Interop Root", rk.spki().unwrap(), 365),
            IssuedBy::Itself(&rk),
        )
        .unwrap();
        let (ik, _) = SigningKey::generate(alg).unwrap();
        let mut it = tpl(
            Profile::Intermediate,
            "Interop Intermediate",
            ik.spki().unwrap(),
            180,
        );
        it.name_constraints.permitted = vec!["interop.example".into()];
        let int = cert::issue(
            &it,
            IssuedBy::Authority {
                chain: std::slice::from_ref(&root),
                signer: &rk,
            },
        )
        .unwrap();
        let chain = [int.clone(), root.clone()];
        let (lk, lseed) = SigningKey::generate(alg).unwrap();
        let mut lt = tpl(
            Profile::ServerClient,
            "api.interop.example",
            lk.spki().unwrap(),
            30,
        );
        lt.alt_names.dns = vec!["api.interop.example".into()];
        let leaf = cert::issue(
            &lt,
            IssuedBy::Authority {
                chain: &chain,
                signer: &ik,
            },
        )
        .unwrap();
        let w = |f: &str, s: &str| std::fs::write(dir.join(f), s).unwrap();
        w("root.pem", &root.to_pem());
        w("int.pem", &int.to_pem());
        w("leaf.pem", &leaf.to_pem());
        w("leaf.key", &lseed.to_pkcs8_pem().unwrap());

        let (ok, out) = run(
            &dir,
            &[
                "verify",
                "-x509_strict",
                "-CAfile",
                "root.pem",
                "-untrusted",
                "int.pem",
                "-purpose",
                "sslserver",
                "-verify_hostname",
                "api.interop.example",
                "leaf.pem",
            ],
        );
        assert!(ok, "{alg}: {out}");

        // OpenSSL reads the private key Locksmith exported and finds it matches the certificate.
        let (ok, out) = run(
            &dir,
            &["pkey", "-in", "leaf.key", "-pubout", "-out", "leaf.pub"],
        );
        assert!(ok, "{alg}: {out}");
        let (ok, out) = run(
            &dir,
            &[
                "x509", "-in", "leaf.pem", "-pubkey", "-noout", "-out", "cert.pub",
            ],
        );
        assert!(ok, "{alg}: {out}");
        assert_eq!(
            std::fs::read(dir.join("leaf.pub")).unwrap(),
            std::fs::read(dir.join("cert.pub")).unwrap(),
            "{alg}"
        );

        // Revoke the leaf; OpenSSL must now refuse it.
        let crl = crl::build(
            &int,
            &ik,
            1,
            now(),
            now() + Duration::from_secs(86_400),
            &[Revoked {
                serial: leaf.serial().as_bytes().to_vec(),
                revoked_at: now(),
                reason: Reason::KeyCompromise,
            }],
        )
        .unwrap();
        w("int.crl", &ls_pki::pem::encode("X509 CRL", &crl));
        let root_crl = crl::build(
            &root,
            &rk,
            1,
            now(),
            now() + Duration::from_secs(86_400),
            &[],
        )
        .unwrap();
        w("root.crl", &ls_pki::pem::encode("X509 CRL", &root_crl));
        let (ok, out) = run(
            &dir,
            &["crl", "-in", "int.crl", "-CAfile", "int.pem", "-noout"],
        );
        assert!(ok && out.contains("verify OK"), "{alg}: {out}");
        let (ok, out) = run(
            &dir,
            &[
                "verify",
                "-crl_check_all",
                "-CAfile",
                "root.pem",
                "-untrusted",
                "int.pem",
                "-CRLfile",
                "int.crl",
                "-CRLfile",
                "root.crl",
                "leaf.pem",
            ],
        );
        assert!(!ok && out.contains("revoked"), "{alg}: {out}");

        // A name outside the intermediate's constraints: Locksmith refuses to issue it, and
        // OpenSSL would refuse it too (checked by forging nothing: the refusal is enough).
        let mut bad = tpl(Profile::Server, "evil", lk.spki().unwrap(), 30);
        bad.alt_names.dns = vec!["evil.example".into()];
        assert!(
            cert::issue(
                &bad,
                IssuedBy::Authority {
                    chain: &chain,
                    signer: &ik,
                }
            )
            .is_err()
        );
    }
}

#[test]
#[ignore = "needs OpenSSL 3.5+ in LS_PKI_OPENSSL"]
fn locksmith_certifies_openssl_ml_dsa_requests() {
    if openssl().is_none() {
        return;
    }
    for (openssl_alg, alg) in [
        ("ML-DSA-44", Algorithm::MlDsa44),
        ("ML-DSA-65", Algorithm::MlDsa65),
        ("ML-DSA-87", Algorithm::MlDsa87),
    ] {
        let dir = workdir(&format!("ls-pki-csr-{openssl_alg}"));
        let (ok, out) = run(
            &dir,
            &[
                "req",
                "-new",
                "-newkey",
                openssl_alg,
                "-nodes",
                "-keyout",
                "k.pem",
                "-subj",
                "/CN=openssl-pq.example",
                "-addext",
                "subjectAltName=DNS:openssl-pq.example",
                "-out",
                "r.csr",
            ],
        );
        assert!(ok, "{out}");
        let csr = Csr::parse(&std::fs::read(dir.join("r.csr")).unwrap()).unwrap();
        assert_eq!(csr.key_type, ls_pki::verify::KeyType::Locksmith(alg));
        let (rk, _) = SigningKey::generate(Algorithm::MlDsa65).unwrap();
        let root = cert::issue(
            &tpl(Profile::Root, "Interop Root", rk.spki().unwrap(), 365),
            IssuedBy::Itself(&rk),
        )
        .unwrap();
        let mut t = tpl(
            Profile::Server,
            "openssl-pq.example",
            csr.public_key.clone(),
            30,
        );
        t.subject = csr.subject.clone();
        t.alt_names = csr.alt_names.clone();
        let leaf: Certificate = cert::issue(
            &t,
            IssuedBy::Authority {
                chain: std::slice::from_ref(&root),
                signer: &rk,
            },
        )
        .unwrap();
        std::fs::write(dir.join("root.pem"), root.to_pem()).unwrap();
        std::fs::write(dir.join("leaf.pem"), leaf.to_pem()).unwrap();
        let (ok, out) = run(
            &dir,
            &["verify", "-x509_strict", "-CAfile", "root.pem", "leaf.pem"],
        );
        assert!(ok, "{openssl_alg}: {out}");
    }
}
