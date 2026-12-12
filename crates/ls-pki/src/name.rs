//! Subject names, subject alternative names and DNS name constraints, with the checks Locksmith
//! makes before a name goes into a certificate.
//!
//! Every name a caller sends is validated and normalized here (DNS names lowercased, IP addresses
//! parsed), so a certificate never carries a name that clients would read differently from what
//! Locksmith checked.

use std::net::IpAddr;
use std::str::FromStr;

use const_oid::ObjectIdentifier;
use const_oid::db::rfc4519;
use der::asn1::{Any, Ia5String, PrintableString, Utf8StringRef};
use der::{Decode, Encode};
use serde::{Deserialize, Serialize};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::constraints::name::{GeneralSubtree, NameConstraints};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};

use crate::Error;

/// The distinguished name of a certificate's subject, in the parts people fill in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    pub common_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organizational_unit: Option<String>,
    /// Two-letter ISO 3166 country code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
}

fn check_text(field: &str, value: &str, max: usize) -> Result<(), Error> {
    if value.trim().is_empty() {
        return Err(Error::Invalid(format!("{field} must not be empty")));
    }
    if value.chars().count() > max {
        return Err(Error::Invalid(format!(
            "{field} is longer than {max} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(Error::Invalid(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn utf8_attr(oid: ObjectIdentifier, value: &str) -> Result<AttributeTypeAndValue, Error> {
    Ok(AttributeTypeAndValue {
        oid,
        value: Any::encode_from(&Utf8StringRef::new(value)?)?,
    })
}

impl Subject {
    pub fn common_name(cn: impl Into<String>) -> Self {
        Subject {
            common_name: cn.into(),
            ..Subject::default()
        }
    }

    /// Check every part (RFC 5280 upper bounds) and build the X.509 name, most general part first
    /// (C, ST, L, O, OU, CN).
    pub fn to_name(&self) -> Result<Name, Error> {
        check_text("common_name", &self.common_name, 64)?;
        let mut attrs = Vec::new();
        if let Some(c) = &self.country {
            if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_uppercase()) {
                return Err(Error::Invalid(
                    "country must be a two-letter upper-case code".into(),
                ));
            }
            attrs.push(AttributeTypeAndValue {
                oid: rfc4519::C,
                value: Any::encode_from(&PrintableString::new(c)?)?,
            });
        }
        for (field, oid, value, max) in [
            ("state", rfc4519::ST, &self.state, 128),
            ("locality", rfc4519::L, &self.locality, 128),
            ("organization", rfc4519::O, &self.organization, 64),
            (
                "organizational_unit",
                rfc4519::OU,
                &self.organizational_unit,
                64,
            ),
        ] {
            if let Some(v) = value {
                check_text(field, v, max)?;
                attrs.push(utf8_attr(oid, v)?);
            }
        }
        attrs.push(utf8_attr(rfc4519::CN, &self.common_name)?);
        let mut seq = RdnSequence::default();
        for a in attrs {
            let mut rdn = RelativeDistinguishedName::default();
            rdn.insert(a)?;
            seq.push(rdn);
        }
        // Through DER, so the name goes through x509-cert's RFC 5280 checks.
        Ok(Name::from_der(&seq.to_der()?)?)
    }
}

/// Subject alternative names. A server certificate needs at least one DNS name or IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltNames {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uri: Vec<String>,
}

/// The most names one certificate carries.
pub const MAX_ALT_NAMES: usize = 100;

impl AltNames {
    pub fn is_empty(&self) -> bool {
        self.dns.is_empty() && self.ip.is_empty() && self.email.is_empty() && self.uri.is_empty()
    }

    pub fn len(&self) -> usize {
        self.dns.len() + self.ip.len() + self.email.len() + self.uri.len()
    }

    /// Validate and normalize every name: DNS names lowercased and checked, duplicates removed.
    pub fn normalized(&self) -> Result<AltNames, Error> {
        if self.len() > MAX_ALT_NAMES {
            return Err(Error::Invalid(format!(
                "at most {MAX_ALT_NAMES} alternative names"
            )));
        }
        let mut out = AltNames::default();
        for d in &self.dns {
            let d = normalize_dns(d, true)?;
            if !out.dns.contains(&d) {
                out.dns.push(d);
            }
        }
        for ip in &self.ip {
            if !out.ip.contains(ip) {
                out.ip.push(*ip);
            }
        }
        for e in &self.email {
            let e = normalize_email(e)?;
            if !out.email.contains(&e) {
                out.email.push(e);
            }
        }
        for u in &self.uri {
            check_uri(u)?;
            if !out.uri.contains(u) {
                out.uri.push(u.clone());
            }
        }
        Ok(out)
    }

    /// The `GeneralName`s, in a fixed order (DNS, IP, email, URI).
    pub fn to_general_names(&self) -> Result<Vec<GeneralName>, Error> {
        let mut v = Vec::with_capacity(self.len());
        for d in &self.dns {
            v.push(GeneralName::DnsName(Ia5String::new(d)?));
        }
        for ip in &self.ip {
            v.push(GeneralName::from(*ip));
        }
        for e in &self.email {
            v.push(GeneralName::Rfc822Name(Ia5String::new(e)?));
        }
        for u in &self.uri {
            v.push(GeneralName::UniformResourceIdentifier(Ia5String::new(u)?));
        }
        Ok(v)
    }

    /// Read the names back out of a certificate's or request's `GeneralName`s. Kinds Locksmith
    /// does not issue are refused.
    pub fn from_general_names(names: &[GeneralName]) -> Result<AltNames, Error> {
        let mut out = AltNames::default();
        for n in names {
            match n {
                GeneralName::DnsName(s) => out.dns.push(s.to_string()),
                GeneralName::Rfc822Name(s) => out.email.push(s.to_string()),
                GeneralName::UniformResourceIdentifier(s) => out.uri.push(s.to_string()),
                GeneralName::IpAddress(o) => out.ip.push(ip_from_octets(o.as_bytes())?),
                _ => {
                    return Err(Error::Invalid(
                        "only DNS, IP, email and URI alternative names are supported".into(),
                    ));
                }
            }
        }
        Ok(out)
    }
}

fn ip_from_octets(b: &[u8]) -> Result<IpAddr, Error> {
    if let Ok(v4) = <[u8; 4]>::try_from(b) {
        return Ok(IpAddr::from(v4));
    }
    if let Ok(v6) = <[u8; 16]>::try_from(b) {
        return Ok(IpAddr::from(v6));
    }
    Err(Error::Invalid("malformed IP address".into()))
}

/// Lowercase and check a DNS name (RFC 1035 letters, digits and hyphens). A wildcard is allowed
/// only as the whole left-most label of a name with at least two more labels (`*.example.com`).
pub fn normalize_dns(name: &str, allow_wildcard: bool) -> Result<String, Error> {
    let n = name.to_ascii_lowercase();
    let bad = |why: &str| Error::Invalid(format!("DNS name {n:?}: {why}"));
    if n.is_empty() || n.len() > 253 {
        return Err(bad("must be 1 to 253 characters"));
    }
    if n.ends_with('.') {
        return Err(bad("must not end with a dot"));
    }
    let labels: Vec<&str> = n.split('.').collect();
    for (i, label) in labels.iter().enumerate() {
        if i == 0 && *label == "*" {
            if !allow_wildcard {
                return Err(bad("wildcards are not allowed here"));
            }
            if labels.len() < 3 {
                return Err(bad("a wildcard needs at least two labels after it"));
            }
            continue;
        }
        if label.is_empty() || label.len() > 63 {
            return Err(bad("each label must be 1 to 63 characters"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(bad("only letters, digits and hyphens are allowed"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(bad("a label must not start or end with a hyphen"));
        }
    }
    Ok(n)
}

fn normalize_email(e: &str) -> Result<String, Error> {
    let Some((local, domain)) = e.rsplit_once('@') else {
        return Err(Error::Invalid(format!("email {e:?} has no @")));
    };
    if local.is_empty()
        || local.len() > 64
        || !local.is_ascii()
        || local
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'@')
    {
        return Err(Error::Invalid(format!("email {e:?}: bad local part")));
    }
    Ok(format!("{local}@{}", normalize_dns(domain, false)?))
}

fn check_uri(u: &str) -> Result<(), Error> {
    let ok_scheme = u
        .split_once(':')
        .map(|(s, rest)| {
            s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                && !rest.is_empty()
        })
        .unwrap_or(false);
    if !ok_scheme || u.len() > 2048 || !u.is_ascii() || u.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(Error::Invalid(format!(
            "URI {u:?} must be an absolute ASCII URI"
        )));
    }
    Ok(())
}

/// DNS name constraints on a certificate authority: the names it may and may not issue for.
/// `corp.example` covers `corp.example` itself and every name under it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConstraints {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded: Vec<String>,
}

/// Whether `name` is `base` or a name under it. A wildcard counts as the name under it.
fn within(name: &str, base: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    name == base || name.ends_with(&format!(".{base}"))
}

impl DnsConstraints {
    pub fn is_empty(&self) -> bool {
        self.permitted.is_empty() && self.excluded.is_empty()
    }

    pub fn normalized(&self) -> Result<DnsConstraints, Error> {
        let n = |v: &Vec<String>| -> Result<Vec<String>, Error> {
            v.iter()
                .map(|d| normalize_dns(d.trim_start_matches('.'), false))
                .collect()
        };
        Ok(DnsConstraints {
            permitted: n(&self.permitted)?,
            excluded: n(&self.excluded)?,
        })
    }

    /// Whether `dns` (already normalized) may be issued under these constraints.
    pub fn allows(&self, dns: &str) -> bool {
        if self.excluded.iter().any(|b| within(dns, b)) {
            return false;
        }
        // A wildcard could cover an excluded name below it: `*.corp.example` is refused when
        // `secret.corp.example` is excluded.
        if let Some(rest) = dns.strip_prefix("*.")
            && self.excluded.iter().any(|b| b != rest && within(b, rest))
        {
            return false;
        }
        self.permitted.is_empty() || self.permitted.iter().any(|b| within(dns, b))
    }

    /// Whether a child authority's constraints stay inside these: every name the child permits
    /// is permitted here, and every name excluded here stays excluded or out of the child's reach.
    pub fn contains(&self, child: &DnsConstraints) -> bool {
        if !self.permitted.is_empty()
            && (child.permitted.is_empty() || !child.permitted.iter().all(|c| self.allows(c)))
        {
            return false;
        }
        self.excluded.iter().all(|e| {
            child.excluded.iter().any(|c| within(e, c))
                || (!child.permitted.is_empty()
                    && !child.permitted.iter().any(|p| within(p, e) || within(e, p)))
        })
    }

    /// The `NameConstraints` extension value.
    pub fn to_extension(&self) -> Result<NameConstraints, Error> {
        let subtrees = |v: &Vec<String>| -> Result<Option<Vec<GeneralSubtree>>, Error> {
            if v.is_empty() {
                return Ok(None);
            }
            v.iter()
                .map(|d| {
                    Ok(GeneralSubtree {
                        base: GeneralName::DnsName(Ia5String::new(d)?),
                        minimum: 0,
                        maximum: None,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()
                .map(Some)
        };
        Ok(NameConstraints {
            permitted_subtrees: subtrees(&self.permitted)?,
            excluded_subtrees: subtrees(&self.excluded)?,
        })
    }

    /// Read DNS constraints back from an extension. Constraints on other kinds of name are
    /// refused: Locksmith could not honour them.
    pub fn from_extension(nc: &NameConstraints) -> Result<DnsConstraints, Error> {
        let read = |v: &Option<Vec<GeneralSubtree>>| -> Result<Vec<String>, Error> {
            v.iter()
                .flatten()
                .map(|s| match &s.base {
                    GeneralName::DnsName(d) => {
                        Ok(d.to_string().trim_start_matches('.').to_ascii_lowercase())
                    }
                    _ => Err(Error::Invalid(
                        "only DNS name constraints are supported".into(),
                    )),
                })
                .collect()
        };
        Ok(DnsConstraints {
            permitted: read(&nc.permitted_subtrees)?,
            excluded: read(&nc.excluded_subtrees)?,
        })
    }
}

/// The common name of an X.509 name, if it has one.
pub fn common_name(name: &Name) -> Option<String> {
    name.common_name()
        .ok()
        .flatten()
        .map(|d| d.value().into_owned())
}

/// A name back in the parts of [`Subject`]. Attributes Locksmith does not use are ignored.
pub fn subject_of(name: &Name) -> Subject {
    let s = |r: der::Result<Option<x509_cert::ext::pkix::name::DirectoryString>>| {
        r.ok().flatten().map(|d| d.value().into_owned())
    };
    Subject {
        common_name: common_name(name).unwrap_or_default(),
        organization: s(name.organization()),
        organizational_unit: s(name.organization_unit()),
        country: name.country().ok().flatten().map(|c| c.to_string()),
        state: s(name.state_or_province()),
        locality: s(name.locality()),
    }
}

/// RFC 4514 text of a name, for display.
pub fn display(name: &Name) -> String {
    name.to_string()
}

/// Parse RFC 4514 text (`CN=x,O=y`) into a name.
pub fn parse(text: &str) -> Result<Name, Error> {
    Name::from_str(text).map_err(Error::from)
}

/// DER of a name, for comparing two names byte for byte.
pub fn der(name: &Name) -> Result<Vec<u8>, Error> {
    Ok(name.to_der()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names_are_normalized_and_checked() {
        assert_eq!(
            normalize_dns("Api.Example.COM", true).unwrap(),
            "api.example.com"
        );
        assert_eq!(
            normalize_dns("*.example.com", true).unwrap(),
            "*.example.com"
        );
        assert_eq!(normalize_dns("localhost", true).unwrap(), "localhost");
        for bad in [
            "",
            "*.com",
            "a.*.com",
            "-a.com",
            "a-.com",
            "a..com",
            "a.com.",
            "ex ample.com",
            "ex_ample.com",
            "*",
        ] {
            assert!(normalize_dns(bad, true).is_err(), "{bad}");
        }
        assert!(normalize_dns("*.example.com", false).is_err());
        assert!(normalize_dns(&"a".repeat(64), true).is_err());
    }

    #[test]
    fn subject_builds_and_reads_back() {
        let s = Subject {
            common_name: "Acme Root CA".into(),
            organization: Some("Acme".into()),
            country: Some("IL".into()),
            ..Subject::default()
        };
        let name = s.to_name().unwrap();
        assert_eq!(display(&name), "CN=Acme Root CA,O=Acme,C=IL");
        assert_eq!(subject_of(&name), s);
        assert!(
            Subject {
                country: Some("Israel".into()),
                ..s.clone()
            }
            .to_name()
            .is_err()
        );
        assert!(Subject::common_name("").to_name().is_err());
        assert!(Subject::common_name("a\nb").to_name().is_err());
        assert!(Subject::common_name("x".repeat(65)).to_name().is_err());
    }

    #[test]
    fn alt_names_round_trip() {
        let a = AltNames {
            dns: vec!["API.example.com".into(), "api.example.com".into()],
            ip: vec!["10.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
            email: vec!["ops@Example.com".into()],
            uri: vec!["spiffe://example.com/api".into()],
        }
        .normalized()
        .unwrap();
        assert_eq!(a.dns, vec!["api.example.com"]);
        assert_eq!(a.email, vec!["ops@example.com"]);
        let back = AltNames::from_general_names(&a.to_general_names().unwrap()).unwrap();
        assert_eq!(back, a);
        for bad in [
            AltNames {
                uri: vec!["not a uri".into()],
                ..AltNames::default()
            },
            AltNames {
                email: vec!["nobody".into()],
                ..AltNames::default()
            },
            AltNames {
                dns: vec!["x".into(); MAX_ALT_NAMES + 1],
                ..AltNames::default()
            },
        ] {
            assert!(bad.normalized().is_err());
        }
    }

    #[test]
    fn dns_constraints() {
        let c = DnsConstraints {
            permitted: vec!["corp.example".into()],
            excluded: vec!["secret.corp.example".into()],
        };
        assert!(c.allows("corp.example"));
        assert!(c.allows("api.corp.example"));
        assert!(
            !c.allows("*.corp.example"),
            "the wildcard would cover the excluded name"
        );
        assert!(c.allows("*.dev.corp.example"));
        assert!(!c.allows("secret.corp.example"));
        assert!(!c.allows("x.secret.corp.example"));
        assert!(!c.allows("evilcorp.example"));
        assert!(!c.allows("example"));
        let narrower = DnsConstraints {
            permitted: vec!["dev.corp.example".into()],
            excluded: vec![],
        };
        assert!(c.contains(&narrower));
        assert!(!narrower.contains(&c));
        assert!(!c.contains(&DnsConstraints::default()));
        assert!(!c.contains(&DnsConstraints {
            permitted: vec!["corp.example".into()],
            excluded: vec![],
        }));
        assert!(DnsConstraints::default().contains(&c));
        let back = DnsConstraints::from_extension(&c.to_extension().unwrap()).unwrap();
        assert_eq!(back, c);
    }
}
