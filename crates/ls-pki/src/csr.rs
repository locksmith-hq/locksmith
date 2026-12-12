//! Certificate signing requests (PKCS #10, RFC 2986).
//!
//! A request proves the requester holds the private key: it is signed with it. Locksmith checks
//! that signature before it certifies the key, whatever algorithm the requester uses (any key
//! [`KeyType`] covers).

use const_oid::AssociatedOid;
use der::asn1::{Any, AnyRef, BitString, SetOfVec};
use der::{Decode, Encode, Sequence};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::attr::Attribute;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::name::Name;
use x509_cert::request::{CertReq, CertReqInfo, ExtensionReq, Version};

use crate::name::AltNames;
use crate::verify::{KeyType, verify_with_spki};
use crate::{Error, Signer};

/// The most a request may weigh. The largest real one (ML-DSA-87 key and signature, 100 names)
/// is under 16 KiB.
pub const MAX_CSR_BYTES: usize = 64 * 1024;

/// A request whose signature has been checked.
pub struct Csr {
    pub subject: Name,
    pub public_key: SubjectPublicKeyInfoOwned,
    pub key_type: KeyType,
    /// The alternative names the request asks for. Only a hint: the caller decides what to issue.
    pub alt_names: AltNames,
}

#[derive(Sequence)]
struct SignedReq<'a> {
    info: AnyRef<'a>,
    algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

impl Csr {
    /// Parse a PEM (`CERTIFICATE REQUEST`) or DER request and check its signature.
    pub fn parse(input: &[u8]) -> Result<Csr, Error> {
        if input.len() > MAX_CSR_BYTES {
            return Err(Error::Invalid(
                "the certificate request is too large".into(),
            ));
        }
        let der = match std::str::from_utf8(input) {
            Ok(text) if text.trim_start().starts_with("-----BEGIN") => {
                let (label, der) = crate::pem::decode(text)?;
                if label != "CERTIFICATE REQUEST" && label != "NEW CERTIFICATE REQUEST" {
                    return Err(Error::Encoding(format!(
                        "expected CERTIFICATE REQUEST, got {label}"
                    )));
                }
                der
            }
            _ => input.to_vec(),
        };
        let req = CertReq::from_der(&der)?;
        let raw = SignedReq::from_der(&der)?;
        if req.info.version != Version::V1 {
            return Err(Error::Invalid("unsupported request version".into()));
        }
        let key_type = KeyType::of(&req.info.public_key)?;
        let sig = req.signature.as_bytes().ok_or(Error::BadRequestSignature)?;
        verify_with_spki(
            &req.info.public_key,
            &req.algorithm,
            &raw.info.to_der()?,
            sig,
        )?;
        let mut alt_names = AltNames::default();
        for attr in req.info.attributes.iter() {
            if attr.oid != ExtensionReq::OID {
                continue;
            }
            for v in attr.values.iter() {
                let exts: ExtensionReq = v.decode_as()?;
                for e in exts.0 {
                    if e.extn_id == SubjectAltName::OID {
                        let san = SubjectAltName::from_der(e.extn_value.as_bytes())?;
                        let more = AltNames::from_general_names(&san.0)?;
                        alt_names.dns.extend(more.dns);
                        alt_names.ip.extend(more.ip);
                        alt_names.email.extend(more.email);
                        alt_names.uri.extend(more.uri);
                    }
                }
            }
        }
        Ok(Csr {
            subject: req.info.subject,
            public_key: req.info.public_key,
            key_type,
            alt_names,
        })
    }
}

/// Make a request for `signer`'s key: the subject and alternative names, signed by the key.
/// The CLI uses this to keep private keys on the machine that will use them.
pub fn build(signer: &dyn Signer, subject: &Name, alt_names: &AltNames) -> Result<Vec<u8>, Error> {
    let mut attributes = SetOfVec::new();
    let alt = alt_names.normalized()?;
    if !alt.is_empty() {
        let san = SubjectAltName(alt.to_general_names()?);
        let req = ExtensionReq(vec![Extension {
            extn_id: SubjectAltName::OID,
            critical: false,
            extn_value: der::asn1::OctetString::new(san.to_der()?)?,
        }]);
        let mut values = SetOfVec::new();
        values.insert(Any::encode_from(&req)?)?;
        attributes.insert(Attribute {
            oid: ExtensionReq::OID,
            values,
        })?;
    }
    let info = CertReqInfo {
        version: Version::V1,
        subject: subject.clone(),
        public_key: crate::key::spki_for(signer.algorithm(), signer.public_key())?,
        attributes,
    }
    .to_der()?;
    let sig = signer.sign(&info)?;
    Ok(SignedReq {
        info: AnyRef::from_der(&info)?,
        algorithm: signer.algorithm().signature_algorithm_identifier(),
        signature: BitString::from_bytes(&sig)?,
    }
    .to_der()?)
}
