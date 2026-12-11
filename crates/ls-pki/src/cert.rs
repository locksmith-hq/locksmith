//! X.509 certificates (RFC 5280): building and signing them, and reading them back.
//!
//! [`issue`] is the only way a certificate is made. It enforces the authority's own rules before it
//! signs, so a caller that holds the CA key still cannot get a certificate the CA's constraints
//! forbid: the issuer must be a CA allowed to sign certificates, the new certificate must sit
//! inside the validity of every certificate above it, an intermediate must fit every path length
//! above it, and every name must fit every name constraint above it.

use std::time::{Duration, SystemTime};

use const_oid::AssociatedOid;
use const_oid::db::rfc5280::{ID_KP_CLIENT_AUTH, ID_KP_SERVER_AUTH};
use der::asn1::{AnyRef, BitString, Ia5String, OctetString};
use der::{Decode, Encode, Sequence};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::constraints::BasicConstraints;
use x509_cert::ext::pkix::constraints::name::NameConstraints;
use x509_cert::ext::pkix::crl::CrlDistributionPoints;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use crate::name::{AltNames, DnsConstraints};
use crate::verify::{KeyType, verify_with_spki};
use crate::{Algorithm, Error, Signer};

/// What a certificate is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// A self-signed root authority.
    Root,
    /// An authority signed by another authority.
    Intermediate,
    /// A TLS server.
    Server,
    /// A TLS client (mutual TLS).
    Client,
    /// A service that is both server and client (the usual case for service-to-service mTLS).
    ServerClient,
}

impl Profile {
    pub fn is_ca(self) -> bool {
        matches!(self, Profile::Root | Profile::Intermediate)
    }
}

/// The longest lifetimes Locksmith issues: 25 years for a root, 10 for an intermediate, 398
/// days (the public web's limit) for a leaf. Services may set lower limits.
pub const MAX_ROOT_LIFETIME: Duration = Duration::from_secs(25 * 365 * 86_400);
pub const MAX_INTERMEDIATE_LIFETIME: Duration = Duration::from_secs(10 * 365 * 86_400);
pub const MAX_LEAF_LIFETIME: Duration = Duration::from_secs(398 * 86_400);

/// Everything that goes into a new certificate. The caller fills it from an API request or a
/// certificate request; [`issue`] checks it.
pub struct Template {
    pub profile: Profile,
    pub subject: Name,
    pub public_key: SubjectPublicKeyInfoOwned,
    pub alt_names: AltNames,
    pub not_before: SystemTime,
    pub not_after: SystemTime,
    /// For an authority: how many intermediates may follow it. `None` is no limit.
    pub path_len: Option<u8>,
    /// For an authority: the DNS names it may issue for. Empty inherits the issuer's.
    pub name_constraints: DnsConstraints,
    /// Where relying parties fetch the issuer's revocation list.
    pub crl_url: Option<String>,
}

/// Who signs a new certificate.
pub enum IssuedBy<'a> {
    /// The new certificate's own key (a root).
    Itself(&'a dyn Signer),
    /// An authority: its certificate chain (issuer first, root last) and its key.
    Authority {
        chain: &'a [Certificate],
        signer: &'a dyn Signer,
    },
}

/// A parsed certificate and its DER.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    inner: x509_cert::Certificate,
    tbs_der: Vec<u8>,
}

#[derive(Sequence)]
struct Tbs {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT")]
    extensions: Vec<Extension>,
}

/// A certificate's three parts, the first kept as raw DER.
#[derive(Sequence)]
pub(crate) struct Signed<'a> {
    pub(crate) tbs: AnyRef<'a>,
    pub(crate) algorithm: AlgorithmIdentifierOwned,
    pub(crate) signature: BitString,
}

/// A random, positive serial number of 16 bytes (RFC 5280 allows up to 20; CA/B Forum asks for 64
/// random bits).
pub(crate) fn random_serial() -> Result<SerialNumber, Error> {
    let mut b = *crate::key::random::<16>()?;
    b[0] = (b[0] & 0x7f) | 0x40;
    Ok(SerialNumber::new(&b)?)
}

/// The key identifier of a public key: SHA-256 of the key's bits, cut to 160 bits (RFC 7093
/// method 1).
pub fn key_identifier(spki: &SubjectPublicKeyInfoOwned) -> Vec<u8> {
    let bits = spki.subject_public_key.raw_bytes();
    Sha256::digest(bits)[..20].to_vec()
}

fn ext<T: AssociatedOid + Encode>(value: &T, critical: bool) -> Result<Extension, Error> {
    Ok(Extension {
        extn_id: T::OID,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

fn to_time(t: SystemTime) -> Result<Time, Error> {
    Time::try_from(t).map_err(|_| Error::Invalid("time out of range".into()))
}

fn same_key(a: &SubjectPublicKeyInfoOwned, b: &SubjectPublicKeyInfoOwned) -> bool {
    a.to_der().ok() == b.to_der().ok()
}

/// Build and sign a certificate after checking it against the issuer's rules.
pub fn issue(t: &Template, by: IssuedBy<'_>) -> Result<Certificate, Error> {
    let key_type = KeyType::of(&t.public_key)?;
    if t.not_before >= t.not_after {
        return Err(Error::Invalid("not_after must be after not_before".into()));
    }
    let lifetime = t.not_after.duration_since(t.not_before).unwrap_or_default();
    let max = match t.profile {
        Profile::Root => MAX_ROOT_LIFETIME,
        Profile::Intermediate => MAX_INTERMEDIATE_LIFETIME,
        _ => MAX_LEAF_LIFETIME,
    };
    if lifetime > max {
        return Err(Error::Invalid(format!(
            "a {:?} certificate may live at most {} days",
            t.profile,
            max.as_secs() / 86_400
        )));
    }
    let alt = t.alt_names.normalized()?;
    if !t.profile.is_ca() {
        if t.path_len.is_some() || !t.name_constraints.is_empty() {
            return Err(Error::Invalid(
                "path length and name constraints are for authorities only".into(),
            ));
        }
        if matches!(t.profile, Profile::Server | Profile::ServerClient)
            && alt.dns.is_empty()
            && alt.ip.is_empty()
        {
            return Err(Error::Invalid(
                "a server certificate needs at least one DNS name or IP address".into(),
            ));
        }
    }
    let mut constraints = t.name_constraints.normalized()?;

    let (signer, issuer_name, issuer_ski, ancestors): (&dyn Signer, Name, Vec<u8>, &[Certificate]) =
        match by {
            IssuedBy::Itself(signer) => {
                if t.profile != Profile::Root {
                    return Err(Error::Invalid("only a root signs itself".into()));
                }
                let own = crate::key::spki_for(signer.algorithm(), signer.public_key())?;
                if !same_key(&own, &t.public_key) {
                    return Err(Error::Invalid(
                        "a root's public key must be its signing key".into(),
                    ));
                }
                (
                    signer,
                    t.subject.clone(),
                    key_identifier(&t.public_key),
                    &[],
                )
            }
            IssuedBy::Authority { chain, signer } => {
                let issuer = chain.first().ok_or_else(|| {
                    Error::Invalid("the issuing authority's certificate is missing".into())
                })?;
                if t.profile == Profile::Root {
                    return Err(Error::Invalid("a root is self-signed".into()));
                }
                let own = crate::key::spki_for(signer.algorithm(), signer.public_key())?;
                if !same_key(&own, issuer.subject_public_key_info()) {
                    return Err(Error::Invalid(
                        "the signing key does not match the issuer's certificate".into(),
                    ));
                }
                if same_key(&own, &t.public_key) {
                    return Err(Error::Invalid(
                        "a certificate must not certify its issuer's own key".into(),
                    ));
                }
                check_chain_allows(chain, t, &alt, &mut constraints)?;
                let ski = issuer
                    .subject_key_identifier()
                    .unwrap_or_else(|| key_identifier(issuer.subject_public_key_info()));
                (
                    signer,
                    issuer.inner.tbs_certificate().subject().clone(),
                    ski,
                    chain,
                )
            }
        };
    let _ = ancestors;

    let ski = key_identifier(&t.public_key);
    let mut exts = Vec::new();
    exts.push(ext(
        &BasicConstraints {
            ca: t.profile.is_ca(),
            path_len_constraint: if t.profile.is_ca() { t.path_len } else { None },
        },
        true,
    )?);
    let usage = if t.profile.is_ca() {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign | KeyUsages::DigitalSignature
    } else if key_type.is_rsa() && t.profile != Profile::Client {
        KeyUsages::DigitalSignature | KeyUsages::KeyEncipherment
    } else {
        KeyUsages::DigitalSignature.into()
    };
    exts.push(ext(&KeyUsage(usage), true)?);
    match t.profile {
        Profile::Server => exts.push(ext(&ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]), false)?),
        Profile::Client => exts.push(ext(&ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]), false)?),
        Profile::ServerClient => exts.push(ext(
            &ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH, ID_KP_CLIENT_AUTH]),
            false,
        )?),
        _ => {}
    }
    if !alt.is_empty() {
        exts.push(ext(&SubjectAltName(alt.to_general_names()?), false)?);
    }
    exts.push(ext(&SubjectKeyIdentifier(OctetString::new(ski)?), false)?);
    if t.profile != Profile::Root {
        exts.push(ext(
            &AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(issuer_ski)?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            },
            false,
        )?);
    }
    if t.profile.is_ca() && !constraints.is_empty() {
        exts.push(ext(&constraints.to_extension()?, true)?);
    }
    if let Some(url) = &t.crl_url {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(Error::Invalid("the CRL URL must be http or https".into()));
        }
        exts.push(ext(
            &CrlDistributionPoints(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![
                    GeneralName::UniformResourceIdentifier(Ia5String::new(url)?),
                ])),
                reasons: None,
                crl_issuer: None,
            }]),
            false,
        )?);
    }

    let algorithm = signer.algorithm();
    let tbs = Tbs {
        version: Version::V3,
        serial_number: random_serial()?,
        signature: algorithm.signature_algorithm_identifier(),
        issuer: issuer_name,
        validity: Validity::new(to_time(t.not_before)?, to_time(t.not_after)?),
        subject: t.subject.clone(),
        subject_public_key_info: t.public_key.clone(),
        extensions: exts,
    }
    .to_der()?;
    let signature = signer.sign(&tbs)?;
    let der = Signed {
        tbs: AnyRef::from_der(&tbs)?,
        algorithm: algorithm.signature_algorithm_identifier(),
        signature: BitString::from_bytes(&signature)?,
    }
    .to_der()?;
    let cert = Certificate::from_der(&der)?;
    // The certificate as parsed must verify under the issuer's key, as any client will check it.
    let issuer_spki = crate::key::spki_for(algorithm, signer.public_key())?;
    if !cert.verify_signed_by(&issuer_spki) {
        return Err(Error::CrossCheck);
    }
    Ok(cert)
}

/// Run every check [`issue`] makes for an authority-issued certificate, without its key: the
/// control plane answers a request that would fail with the reason before it asks the gateway,
/// which checks everything again when it signs.
pub fn check(t: &Template, chain: &[Certificate]) -> Result<(), Error> {
    struct DryRun {
        algorithm: Algorithm,
        public: Vec<u8>,
    }
    impl Signer for DryRun {
        fn algorithm(&self) -> Algorithm {
            self.algorithm
        }
        fn public_key(&self) -> &[u8] {
            &self.public
        }
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
            Err(Error::Sign)
        }
    }
    let issuer = chain
        .first()
        .ok_or_else(|| Error::Invalid("the issuing authority's certificate is missing".into()))?;
    let algorithm = Algorithm::from_key_algorithm(&issuer.subject_public_key_info().algorithm)
        .ok_or(Error::UnsupportedAlgorithm)?;
    let dry = DryRun {
        algorithm,
        public: issuer.public_key().to_vec(),
    };
    match issue(
        t,
        IssuedBy::Authority {
            chain,
            signer: &dry,
        },
    ) {
        Ok(_) | Err(Error::Sign) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The issuer's chain must let it issue `t`: each certificate an authority, inside its validity,
/// path lengths room for one more intermediate, and every name inside every name constraint.
/// An intermediate that asks for no constraints inherits the issuer's.
fn check_chain_allows(
    chain: &[Certificate],
    t: &Template,
    alt: &AltNames,
    constraints: &mut DnsConstraints,
) -> Result<(), Error> {
    let mut any_constraints = false;
    for (i, c) in chain.iter().enumerate() {
        let bc = c.basic_constraints()?;
        if !bc.as_ref().is_some_and(|b| b.ca) {
            return Err(Error::NotPermitted(format!(
                "{} is not a certificate authority",
                c.subject()
            )));
        }
        if i == 0 && !c.key_usage()?.is_some_and(|k| k.key_cert_sign()) {
            return Err(Error::NotPermitted(
                "the issuer may not sign certificates".into(),
            ));
        }
        let (nb, na) = c.validity();
        if t.not_before < nb || t.not_after > na {
            return Err(Error::NotPermitted(format!(
                "the certificate must fall within the validity of {}",
                c.subject()
            )));
        }
        if t.profile == Profile::Intermediate
            && let Some(len) = bc.as_ref().and_then(|b| b.path_len_constraint)
        {
            // The new intermediate sits `i + 1` authorities below `c`.
            if usize::from(len) < i + 1 {
                return Err(Error::NotPermitted(format!(
                    "{} allows no further intermediate authorities",
                    c.subject()
                )));
            }
            if let Some(want) = t.path_len
                && usize::from(want) + i + 1 > usize::from(len)
            {
                return Err(Error::NotPermitted(
                    "the path length is longer than the issuer allows".into(),
                ));
            }
        }
        if let Some(nc) = c.name_constraints()? {
            any_constraints = true;
            let theirs = DnsConstraints::from_extension(&nc)?;
            if t.profile == Profile::Intermediate {
                if constraints.is_empty() && i == 0 {
                    *constraints = theirs.clone();
                }
                if !theirs.contains(constraints) {
                    return Err(Error::NotPermitted(
                        "the name constraints are wider than the issuer's".into(),
                    ));
                }
            } else if let Some(bad) = alt.dns.iter().find(|d| !theirs.allows(d)) {
                return Err(Error::NotPermitted(format!(
                    "{bad} is outside the names {} may issue for",
                    c.subject()
                )));
            }
        }
    }
    if any_constraints && (!alt.ip.is_empty() || !alt.email.is_empty() || !alt.uri.is_empty()) {
        return Err(Error::NotPermitted(
            "an authority with name constraints issues DNS names only".into(),
        ));
    }
    Ok(())
}

impl Certificate {
    pub fn from_der(der: &[u8]) -> Result<Certificate, Error> {
        let inner = x509_cert::Certificate::from_der(der)?;
        let raw = Signed::from_der(der)?;
        // DER is canonical: the parse must give back exactly the bytes we were handed.
        if inner.to_der()? != der {
            return Err(Error::Encoding(
                "certificate is not in canonical DER".into(),
            ));
        }
        Ok(Certificate {
            der: der.to_vec(),
            tbs_der: raw.tbs.to_der()?,
            inner,
        })
    }

    pub fn from_pem(pem: &str) -> Result<Certificate, Error> {
        let (label, der) = crate::pem::decode(pem)?;
        if label != "CERTIFICATE" {
            return Err(Error::Encoding(format!(
                "expected CERTIFICATE, got {label}"
            )));
        }
        Certificate::from_der(&der)
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn to_pem(&self) -> String {
        crate::pem::encode("CERTIFICATE", &self.der)
    }

    pub fn inner(&self) -> &x509_cert::Certificate {
        &self.inner
    }

    /// The serial number in lower-case hex.
    pub fn serial_hex(&self) -> String {
        hex::encode(self.inner.tbs_certificate().serial_number().as_bytes())
    }

    pub fn serial(&self) -> &SerialNumber {
        self.inner.tbs_certificate().serial_number()
    }

    pub fn subject(&self) -> String {
        self.inner.tbs_certificate().subject().to_string()
    }

    pub fn subject_name(&self) -> &Name {
        self.inner.tbs_certificate().subject()
    }

    pub fn issuer(&self) -> String {
        self.inner.tbs_certificate().issuer().to_string()
    }

    pub fn issuer_name(&self) -> &Name {
        self.inner.tbs_certificate().issuer()
    }

    pub fn validity(&self) -> (SystemTime, SystemTime) {
        let v = self.inner.tbs_certificate().validity();
        (v.not_before.to_system_time(), v.not_after.to_system_time())
    }

    pub fn subject_public_key_info(&self) -> &SubjectPublicKeyInfoOwned {
        self.inner.tbs_certificate().subject_public_key_info()
    }

    /// The raw subject public key.
    pub fn public_key(&self) -> &[u8] {
        self.subject_public_key_info()
            .subject_public_key
            .raw_bytes()
    }

    pub fn key_type(&self) -> Result<KeyType, Error> {
        KeyType::of(self.subject_public_key_info())
    }

    /// The algorithm the certificate is signed with, when it is one Locksmith signs with.
    pub fn signature_algorithm(&self) -> Option<Algorithm> {
        Algorithm::from_signature_algorithm(self.inner.signature_algorithm())
    }

    /// The SHA-256 fingerprint of the DER, in lower-case hex.
    pub fn fingerprint_sha256(&self) -> String {
        hex::encode(Sha256::digest(&self.der))
    }

    /// Whether `issuer_key` signed this certificate.
    pub fn verify_signed_by(&self, issuer_key: &SubjectPublicKeyInfoOwned) -> bool {
        let Some(sig) = self.inner.signature().as_bytes() else {
            return false;
        };
        verify_with_spki(
            issuer_key,
            self.inner.signature_algorithm(),
            &self.tbs_der,
            sig,
        )
        .is_ok()
    }

    fn extension<T: AssociatedOid + for<'a> Decode<'a, Error = der::Error>>(
        &self,
    ) -> Result<Option<T>, Error> {
        Ok(self
            .inner
            .tbs_certificate()
            .get_extension::<T>()?
            .map(|(_, v)| v))
    }

    pub fn basic_constraints(&self) -> Result<Option<BasicConstraints>, Error> {
        self.extension()
    }

    pub fn key_usage(&self) -> Result<Option<KeyUsage>, Error> {
        self.extension()
    }

    pub fn name_constraints(&self) -> Result<Option<NameConstraints>, Error> {
        self.extension()
    }

    pub fn is_ca(&self) -> bool {
        self.basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|b| b.ca)
    }

    pub fn subject_key_identifier(&self) -> Option<Vec<u8>> {
        self.extension::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .map(|s| s.0.as_bytes().to_vec())
    }

    pub fn alt_names(&self) -> Result<AltNames, Error> {
        match self.extension::<SubjectAltName>()? {
            Some(s) => AltNames::from_general_names(&s.0),
            None => Ok(AltNames::default()),
        }
    }

    pub fn is_self_issued(&self) -> bool {
        crate::name::der(self.subject_name()).ok() == crate::name::der(self.issuer_name()).ok()
    }
}

/// Check a chain from a leaf up to a trusted root: each certificate signed by the next, each
/// issuer an authority, and every certificate valid at `at`. `chain` is leaf first, root last.
pub fn verify_chain(chain: &[Certificate], at: SystemTime) -> Result<(), Error> {
    let root = chain
        .last()
        .ok_or_else(|| Error::Invalid("empty chain".into()))?;
    if !root.is_self_issued() || !root.verify_signed_by(root.subject_public_key_info()) {
        return Err(Error::Invalid(
            "the chain does not end in a self-signed root".into(),
        ));
    }
    for (i, c) in chain.iter().enumerate() {
        let (nb, na) = c.validity();
        if at < nb || at > na {
            return Err(Error::Invalid(format!(
                "{} is not valid at that time",
                c.subject()
            )));
        }
        if let Some(issuer) = chain.get(i + 1) {
            if !issuer.is_ca() {
                return Err(Error::Invalid(format!(
                    "{} is not an authority",
                    issuer.subject()
                )));
            }
            if crate::name::der(c.issuer_name())? != crate::name::der(issuer.subject_name())? {
                return Err(Error::Invalid(format!(
                    "{} was not issued by {}",
                    c.subject(),
                    issuer.subject()
                )));
            }
            if !c.verify_signed_by(issuer.subject_public_key_info()) {
                return Err(Error::Invalid(format!(
                    "{}'s signature does not verify",
                    c.subject()
                )));
            }
        }
    }
    Ok(())
}
