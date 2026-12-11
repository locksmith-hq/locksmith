//! Certificate revocation lists (RFC 5280 section 5).
//!
//! A CRL lists the serial numbers an authority has revoked, signed by the authority. Locksmith
//! issues complete CRLs (no deltas) with a CRL number that only grows.

use std::time::SystemTime;

use der::asn1::{AnyRef, BitString, OctetString, Uint};
use der::{Decode, Encode};
use x509_cert::certificate::Version;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::crl::CrlNumber;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, CrlReason};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Time;

use crate::cert::{Certificate, Signed, key_identifier};
use crate::{Error, Signer};

/// Why a certificate was revoked (RFC 5280 section 5.3.1), as the API names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Unspecified,
    KeyCompromise,
    CaCompromise,
    AffiliationChanged,
    Superseded,
    CessationOfOperation,
    PrivilegeWithdrawn,
}

impl Reason {
    pub fn key(self) -> &'static str {
        match self {
            Reason::Unspecified => "unspecified",
            Reason::KeyCompromise => "key_compromise",
            Reason::CaCompromise => "ca_compromise",
            Reason::AffiliationChanged => "affiliation_changed",
            Reason::Superseded => "superseded",
            Reason::CessationOfOperation => "cessation_of_operation",
            Reason::PrivilegeWithdrawn => "privilege_withdrawn",
        }
    }

    pub fn from_key(k: &str) -> Option<Reason> {
        [
            Reason::Unspecified,
            Reason::KeyCompromise,
            Reason::CaCompromise,
            Reason::AffiliationChanged,
            Reason::Superseded,
            Reason::CessationOfOperation,
            Reason::PrivilegeWithdrawn,
        ]
        .into_iter()
        .find(|r| r.key() == k)
    }

    fn x509(self) -> CrlReason {
        match self {
            Reason::Unspecified => CrlReason::Unspecified,
            Reason::KeyCompromise => CrlReason::KeyCompromise,
            Reason::CaCompromise => CrlReason::CaCompromise,
            Reason::AffiliationChanged => CrlReason::AffiliationChanged,
            Reason::Superseded => CrlReason::Superseded,
            Reason::CessationOfOperation => CrlReason::CessationOfOperation,
            Reason::PrivilegeWithdrawn => CrlReason::PrivilegeWithdrawn,
        }
    }
}

/// One revoked certificate.
pub struct Revoked {
    pub serial: Vec<u8>,
    pub revoked_at: SystemTime,
    pub reason: Reason,
}

fn ext<T: const_oid::AssociatedOid + Encode>(v: &T) -> Result<Extension, Error> {
    Ok(Extension {
        extn_id: T::OID,
        critical: false,
        extn_value: OctetString::new(v.to_der()?)?,
    })
}

fn time(t: SystemTime) -> Result<Time, Error> {
    Time::try_from(t).map_err(|_| Error::Invalid("time out of range".into()))
}

/// Build and sign a CRL for `issuer`.
pub fn build(
    issuer: &Certificate,
    signer: &dyn Signer,
    number: u64,
    this_update: SystemTime,
    next_update: SystemTime,
    revoked: &[Revoked],
) -> Result<Vec<u8>, Error> {
    if next_update <= this_update {
        return Err(Error::Invalid(
            "next_update must be after this_update".into(),
        ));
    }
    if !issuer.key_usage()?.is_some_and(|k| k.crl_sign()) {
        return Err(Error::NotPermitted(
            "the issuer may not sign revocation lists".into(),
        ));
    }
    let own = crate::key::spki_for(signer.algorithm(), signer.public_key())?;
    if own.to_der()? != issuer.subject_public_key_info().to_der()? {
        return Err(Error::Invalid(
            "the signing key does not match the issuer's certificate".into(),
        ));
    }
    let entries = revoked
        .iter()
        .map(|r| {
            Ok(RevokedCert {
                serial_number: SerialNumber::<x509_cert::certificate::Rfc5280>::new(&r.serial)?,
                revocation_date: time(r.revoked_at)?,
                crl_entry_extensions: if r.reason == Reason::Unspecified {
                    None
                } else {
                    Some(vec![ext(&r.reason.x509())?])
                },
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let ski = issuer
        .subject_key_identifier()
        .unwrap_or_else(|| key_identifier(issuer.subject_public_key_info()));
    let algorithm = signer.algorithm().signature_algorithm_identifier();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: issuer.subject_name().clone(),
        this_update: time(this_update)?,
        next_update: Some(time(next_update)?),
        revoked_certificates: if entries.is_empty() {
            None
        } else {
            Some(entries)
        },
        crl_extensions: Some(vec![
            ext(&AuthorityKeyIdentifier {
                key_identifier: Some(OctetString::new(ski)?),
                authority_cert_issuer: None,
                authority_cert_serial_number: None,
            })?,
            ext(&CrlNumber(Uint::new(&number.to_be_bytes())?))?,
        ]),
    }
    .to_der()?;
    let sig = signer.sign(&tbs)?;
    let der = Signed {
        tbs: AnyRef::from_der(&tbs)?,
        algorithm,
        signature: BitString::from_bytes(&sig)?,
    }
    .to_der()?;
    let parsed = Crl::from_der(&der)?;
    if !parsed.verify_signed_by(issuer) {
        return Err(Error::CrossCheck);
    }
    Ok(der)
}

/// A parsed CRL.
pub struct Crl {
    pub inner: CertificateList,
    tbs_der: Vec<u8>,
}

impl Crl {
    pub fn from_der(der: &[u8]) -> Result<Crl, Error> {
        let inner = CertificateList::from_der(der)?;
        let raw = Signed::from_der(der)?;
        Ok(Crl {
            inner,
            tbs_der: raw.tbs.to_der()?,
        })
    }

    pub fn verify_signed_by(&self, issuer: &Certificate) -> bool {
        let Some(sig) = self.inner.signature.as_bytes() else {
            return false;
        };
        crate::verify::verify_with_spki(
            issuer.subject_public_key_info(),
            &self.inner.signature_algorithm,
            &self.tbs_der,
            sig,
        )
        .is_ok()
    }

    /// The revoked serial numbers, in lower-case hex.
    pub fn revoked_serials(&self) -> Vec<String> {
        self.inner
            .tbs_cert_list
            .revoked_certificates
            .iter()
            .flatten()
            .map(|r| hex::encode(r.serial_number.as_bytes()))
            .collect()
    }
}
