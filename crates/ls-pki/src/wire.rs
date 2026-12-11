//! The JSON the control plane, the core and the gateway exchange about certificate authorities.
//!
//! Keeping the shapes here means the three services cannot drift apart, and each side converts
//! them to [`crate::cert::Template`] the same way. Binary values are standard base64; times are
//! Unix seconds.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use der::{Decode, Encode};
use serde::{Deserialize, Serialize};
use spki::SubjectPublicKeyInfoOwned;
use uuid::Uuid;
use x509_cert::name::Name;

use crate::cert::{Certificate, Profile, Template};
use crate::crl::{Reason, Revoked};
use crate::name::{AltNames, DnsConstraints, Subject};
use crate::{Algorithm, Error};

pub fn b64(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    B64.decode(text.as_bytes())
        .map_err(|_| Error::Encoding("bad base64".into()))
}

pub fn to_unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn from_unix(secs: i64) -> Result<SystemTime, Error> {
    u64::try_from(secs)
        .ok()
        .and_then(|s| UNIX_EPOCH.checked_add(Duration::from_secs(s)))
        .ok_or_else(|| Error::Invalid("time out of range".into()))
}

/// The core makes a CA's key: `POST /v1/pki/ca-keys/provision`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRequest {
    pub org_id: Uuid,
    pub ca_id: Uuid,
    pub algorithm: Algorithm,
    /// For a root: the certificate the core signs with the new key before it wraps it.
    #[serde(default)]
    pub self_sign: Option<RootSpec>,
    /// For an authority an outside root certifies: a certificate request the new key signs, for
    /// the outside root's owner to sign. At most one of `self_sign` and `request`.
    #[serde(default)]
    pub request: Option<RequestSpec>,
}

/// What a certificate request for a new authority key names.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestSpec {
    pub subject: Subject,
}

/// A root certificate's contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootSpec {
    pub subject: Subject,
    pub not_before: i64,
    pub not_after: i64,
    #[serde(default)]
    pub path_len: Option<u8>,
    #[serde(default)]
    pub name_constraints: DnsConstraints,
    #[serde(default)]
    pub crl_url: Option<String>,
}

/// The core's answer: public data and the wrapped master seed, never the key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionResponse {
    pub ca_id: Uuid,
    pub algorithm: Algorithm,
    /// The CA key's `SubjectPublicKeyInfo` (DER, base64).
    pub public_key: String,
    /// The 32-byte master seed as the KMS wrapped it (base64), under
    /// `(org, ca id, CA_KEY_BINDING_VERSION, dek-wrap)`.
    pub wrapped_key: String,
    pub wrap_key_id: String,
    /// For a root: its self-signed certificate (DER, base64).
    #[serde(default)]
    pub certificate: Option<String>,
    /// For an authority an outside root certifies: the certificate request (DER, base64).
    #[serde(default)]
    pub request: Option<String>,
}

/// What the gateway reads back for `POST /internal/v1/pki/issuances/{id}/sign`:
/// `GET /internal/v1/pki/issuances/{id}` on the control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Issuance {
    pub issuance_id: Uuid,
    pub ca: IssuingCa,
    /// Exactly one of `certificate` and `crl` is set.
    #[serde(default)]
    pub certificate: Option<CertificateSpec>,
    #[serde(default)]
    pub crl: Option<CrlSpec>,
}

/// The authority that signs, as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuingCa {
    pub ca_id: Uuid,
    pub algorithm: Algorithm,
    pub wrapped_key: String,
    /// The CA's certificate first, then each certificate above it up to the root (DER, base64).
    pub chain: Vec<String>,
}

/// A certificate to sign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateSpec {
    pub profile: Profile,
    /// The subject name (DER, base64): from a certificate request it may hold any attributes.
    pub subject: String,
    /// The subject's `SubjectPublicKeyInfo` (DER, base64).
    pub public_key: String,
    #[serde(default)]
    pub alt_names: AltNames,
    pub not_before: i64,
    pub not_after: i64,
    #[serde(default)]
    pub path_len: Option<u8>,
    #[serde(default)]
    pub name_constraints: DnsConstraints,
    #[serde(default)]
    pub crl_url: Option<String>,
}

/// A revocation list to sign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrlSpec {
    pub number: u64,
    pub this_update: i64,
    pub next_update: i64,
    pub revoked: Vec<RevokedSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedSpec {
    /// Serial number, lower-case hex.
    pub serial: String,
    pub revoked_at: i64,
    pub reason: Reason,
}

/// The gateway's answer: the signed object (DER, base64).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signed {
    pub issuance_id: Uuid,
    pub der: String,
}

impl CertificateSpec {
    pub fn from_template(t: &Template) -> Result<Self, Error> {
        Ok(CertificateSpec {
            profile: t.profile,
            subject: b64(&t.subject.to_der()?),
            public_key: b64(&t.public_key.to_der()?),
            alt_names: t.alt_names.clone(),
            not_before: to_unix(t.not_before),
            not_after: to_unix(t.not_after),
            path_len: t.path_len,
            name_constraints: t.name_constraints.clone(),
            crl_url: t.crl_url.clone(),
        })
    }

    pub fn to_template(&self) -> Result<Template, Error> {
        Ok(Template {
            profile: self.profile,
            subject: Name::from_der(&unb64(&self.subject)?)?,
            public_key: SubjectPublicKeyInfoOwned::from_der(&unb64(&self.public_key)?)?,
            alt_names: self.alt_names.clone(),
            not_before: from_unix(self.not_before)?,
            not_after: from_unix(self.not_after)?,
            path_len: self.path_len,
            name_constraints: self.name_constraints.clone(),
            crl_url: self.crl_url.clone(),
        })
    }
}

impl RootSpec {
    pub fn to_template(&self, public_key: SubjectPublicKeyInfoOwned) -> Result<Template, Error> {
        Ok(Template {
            profile: Profile::Root,
            subject: self.subject.to_name()?,
            public_key,
            alt_names: AltNames::default(),
            not_before: from_unix(self.not_before)?,
            not_after: from_unix(self.not_after)?,
            path_len: self.path_len,
            name_constraints: self.name_constraints.clone(),
            crl_url: self.crl_url.clone(),
        })
    }
}

impl CrlSpec {
    pub fn revoked(&self) -> Result<Vec<Revoked>, Error> {
        self.revoked
            .iter()
            .map(|r| {
                Ok(Revoked {
                    serial: hex::decode(&r.serial)
                        .map_err(|_| Error::Encoding("bad serial".into()))?,
                    revoked_at: from_unix(r.revoked_at)?,
                    reason: r.reason,
                })
            })
            .collect()
    }
}

impl IssuingCa {
    pub fn chain(&self) -> Result<Vec<Certificate>, Error> {
        self.chain
            .iter()
            .map(|c| Certificate::from_der(&unb64(c)?))
            .collect()
    }
}

/// Sign an issuance with a CA key the gateway has just unwrapped: the one place the gateway
/// turns a read-back request into a signed object. The key must be the key of the chain's first
/// certificate, and [`crate::cert::issue`] enforces every rule of the chain.
pub fn sign_issuance(issuance: &Issuance, key: &crate::SigningKey) -> Result<Vec<u8>, Error> {
    if key.algorithm() != issuance.ca.algorithm {
        return Err(Error::Invalid("the key's algorithm is not the CA's".into()));
    }
    let chain = issuance.ca.chain()?;
    let issuer = chain
        .first()
        .ok_or_else(|| Error::Invalid("the CA has no certificate".into()))?;
    if key.spki()?.to_der()? != issuer.subject_public_key_info().to_der()? {
        return Err(Error::Invalid(
            "the CA key does not match its certificate".into(),
        ));
    }
    match (&issuance.certificate, &issuance.crl) {
        (Some(spec), None) => {
            let t = spec.to_template()?;
            let cert = crate::cert::issue(
                &t,
                crate::cert::IssuedBy::Authority {
                    chain: &chain,
                    signer: key,
                },
            )?;
            Ok(cert.der().to_vec())
        }
        (None, Some(spec)) => crate::crl::build(
            issuer,
            key,
            spec.number,
            from_unix(spec.this_update)?,
            from_unix(spec.next_update)?,
            &spec.revoked()?,
        ),
        _ => Err(Error::Invalid(
            "an issuance is either a certificate or a revocation list".into(),
        )),
    }
}

/// What the core makes for `POST /v1/pki/ca-keys/provision` before it wraps the master seed.
pub struct Provisioned {
    /// The key's `SubjectPublicKeyInfo` (DER).
    pub spki: Vec<u8>,
    /// A root's self-signed certificate (DER).
    pub certificate: Option<Vec<u8>>,
    /// A certificate request signed by the new key (DER).
    pub request: Option<Vec<u8>>,
}

/// Make a CA key from a fresh master seed and, for a root, self-sign it, or, for an authority an
/// outside root certifies, sign a certificate request with it: what the core does for
/// `POST /v1/pki/ca-keys/provision`, before it wraps the master seed.
pub fn provision_with_master(
    req: &ProvisionRequest,
    master: &[u8; 32],
) -> Result<Provisioned, Error> {
    if req.self_sign.is_some() && req.request.is_some() {
        return Err(Error::Invalid(
            "a key is either a root or certified by another authority".into(),
        ));
    }
    let seed = crate::KeySeed::from_master(req.algorithm, master)?;
    let key = crate::SigningKey::from_seed(&seed)?;
    let spki = key.spki()?;
    let certificate = match &req.self_sign {
        Some(root) => {
            let t = root.to_template(spki.clone())?;
            Some(
                crate::cert::issue(&t, crate::cert::IssuedBy::Itself(&key))?
                    .der()
                    .to_vec(),
            )
        }
        None => None,
    };
    let request = match &req.request {
        Some(r) => Some(crate::csr::build(
            &key,
            &r.subject.to_name()?,
            &AltNames::default(),
        )?),
        None => None,
    };
    Ok(Provisioned {
        spki: spki.to_der()?,
        certificate,
        request,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_then_sign_a_leaf_and_a_crl_through_the_wire_shapes() {
        let org = Uuid::from_u128(1);
        let root_id = Uuid::from_u128(2);
        let now = to_unix(SystemTime::now());
        let master = [5u8; 32];
        let req = ProvisionRequest {
            org_id: org,
            ca_id: root_id,
            algorithm: Algorithm::MlDsa65,
            request: None,
            self_sign: Some(RootSpec {
                subject: Subject::common_name("Wire Root"),
                not_before: now - 60,
                not_after: now + 86_400 * 365,
                path_len: Some(1),
                name_constraints: DnsConstraints::default(),
                crl_url: None,
            }),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req: ProvisionRequest = serde_json::from_str(&json).unwrap();
        let made = provision_with_master(&req, &master).unwrap();
        let root = Certificate::from_der(&made.certificate.unwrap()).unwrap();
        assert_eq!(root.subject_public_key_info().to_der().unwrap(), made.spki);
        assert!(made.request.is_none());

        // An authority for an outside root gets a request its new key signed.
        let external = ProvisionRequest {
            self_sign: None,
            request: Some(RequestSpec {
                subject: Subject::common_name("Acme Issuing CA"),
            }),
            ..req.clone()
        };
        let made = provision_with_master(&external, &[6u8; 32]).unwrap();
        let csr = crate::csr::Csr::parse(&made.request.unwrap()).unwrap();
        assert_eq!(csr.public_key.to_der().unwrap(), made.spki);
        assert!(made.certificate.is_none());
        let both = ProvisionRequest {
            request: external.request.clone(),
            ..req.clone()
        };
        assert!(provision_with_master(&both, &master).is_err());

        let (leaf_key, _) = crate::SigningKey::generate(Algorithm::MlDsa44).unwrap();
        let issuance = Issuance {
            issuance_id: Uuid::from_u128(3),
            ca: IssuingCa {
                ca_id: root_id,
                algorithm: Algorithm::MlDsa65,
                wrapped_key: "unused".into(),
                chain: vec![b64(root.der())],
            },
            certificate: Some(CertificateSpec {
                profile: Profile::Server,
                subject: b64(&Subject::common_name("svc")
                    .to_name()
                    .unwrap()
                    .to_der()
                    .unwrap()),
                public_key: b64(&leaf_key.spki().unwrap().to_der().unwrap()),
                alt_names: AltNames {
                    dns: vec!["svc.example".into()],
                    ..AltNames::default()
                },
                not_before: now - 60,
                not_after: now + 86_400,
                path_len: None,
                name_constraints: DnsConstraints::default(),
                crl_url: None,
            }),
            crl: None,
        };
        let issuance: Issuance =
            serde_json::from_str(&serde_json::to_string(&issuance).unwrap()).unwrap();
        let key = crate::SigningKey::from_seed(
            &crate::KeySeed::from_master(Algorithm::MlDsa65, &master).unwrap(),
        )
        .unwrap();
        let leaf = Certificate::from_der(&sign_issuance(&issuance, &key).unwrap()).unwrap();
        crate::cert::verify_chain(&[leaf.clone(), root.clone()], SystemTime::now()).unwrap();

        // The wrong key is refused before anything is signed.
        assert!(sign_issuance(&issuance, &leaf_key).is_err());

        let crl = Issuance {
            certificate: None,
            crl: Some(CrlSpec {
                number: 1,
                this_update: now,
                next_update: now + 3600,
                revoked: vec![RevokedSpec {
                    serial: leaf.serial_hex(),
                    revoked_at: now,
                    reason: Reason::Superseded,
                }],
            }),
            ..issuance.clone()
        };
        let der = sign_issuance(&crl, &key).unwrap();
        let parsed = crate::crl::Crl::from_der(&der).unwrap();
        assert!(parsed.verify_signed_by(&root));
        assert_eq!(parsed.revoked_serials(), vec![leaf.serial_hex()]);

        // Neither or both is refused.
        let both = Issuance {
            crl: crl.crl.clone(),
            ..issuance
        };
        assert!(sign_issuance(&both, &key).is_err());
    }
}
