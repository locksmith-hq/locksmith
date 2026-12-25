//! Keys a repository scan found, sealed so that only the gateway can compare them with the stored secrets.
//!
//! `smith scan` seals them in the CI job to the workspace's X-Wing key; the API passes the blobs on and can open
//! neither. The binding is made from the scan source's handle, which the job knows, in place of the workspace's id,
//! which it does not: a blob for another source does not open, and neither does anything else sealed to this key,
//! whose binding starts with an id.
//!
//! Nothing here logs; errors never carry key or value bytes.

use crate::share::{SealedShare, ShareBinding, open_with, seal_share};
use crate::{EnvelopeError, SealPrivateKey, SealPublicKey, SecretBytes};

/// The shortest value compared: shorter ones match by accident.
pub const MIN_FOUND_LEN: usize = 16;
/// The longest value compared.
pub const MAX_FOUND_LEN: usize = 16 * 1024;
/// The most values in one blob.
pub const MAX_FOUND: usize = 250;

/// The most bytes of values in one blob: a report is a small request. A longer list goes in several.
pub const MAX_FOUND_TOTAL: usize = 48 * 1024;

/// `fingerprint || length (u32, big-endian)`, then the value.
const PREFIX: usize = 32 + 4;

/// One key: the fingerprint the scan report names it by, and the key. No `Debug`.
pub struct Found {
    pub fingerprint: [u8; 32],
    pub value: SecretBytes,
}

fn binding(source: &str) -> ShareBinding {
    let id = ls_crypto::kdf::hkdf(source.as_bytes(), "locksmith.scan-found.v1");
    let (org, bind) = id.expose().split_at(16);
    let half = |b: &[u8]| -> [u8; 16] { std::array::from_fn(|i| b[i]) };
    ShareBinding {
        org_id: half(org),
        bind_id: half(bind),
        version: 1,
    }
}

/// Whether a value of this length is compared at all.
pub fn comparable(len: usize) -> bool {
    (MIN_FOUND_LEN..=MAX_FOUND_LEN).contains(&len)
}

/// `value` as it is compared: without the spaces and line ends around it, and a private key in PEM from its first line to
/// its last without any, since the same key is written with line breaks, with `\\n` or on one line. A certificate or the
/// parameters of a curve can stand before the key: only the key counts.
pub fn canonical(value: &[u8]) -> SecretBytes {
    const BEGIN: &[u8] = b"-----BEGIN";
    let find = |from: &[u8], what: &[u8]| from.windows(what.len()).position(|w| w == what);
    let is_private_key = |at: &usize| {
        let after = &value[at + BEGIN.len()..];
        let label = &after[..find(after, b"-----").unwrap_or(0)];
        find(label, b"PRIVATE").is_some()
    };
    let begins = value.windows(BEGIN.len()).enumerate();
    if let Some(start) = begins
        .filter_map(|(at, w)| (w == BEGIN).then_some(at))
        .find(is_private_key)
    {
        let key = &value[start..];
        let key = &key[..find(key, b"-----END").unwrap_or(key.len())];
        let mut out = Vec::with_capacity(key.len());
        let mut rest = key;
        while let Some((first, after)) = rest.split_first() {
            if let Some(after) = rest.strip_prefix(b"\\n") {
                rest = after;
                continue;
            }
            if !first.is_ascii_whitespace() {
                out.push(*first);
            }
            rest = after;
        }
        return SecretBytes::new(out);
    }
    SecretBytes::new(value.trim_ascii().to_vec())
}

/// Seals what a scan of `source` (its handle) found to the workspace's public key.
pub fn seal_found(
    source: &str,
    public: &SealPublicKey,
    found: &[Found],
) -> Result<SealedShare, EnvelopeError> {
    if found.len() > MAX_FOUND || !found.iter().all(|f| comparable(f.value.expose().len())) {
        return Err(EnvelopeError::Seal);
    }
    let total: usize = found.iter().map(|f| f.value.expose().len()).sum();
    if total > MAX_FOUND_TOTAL {
        return Err(EnvelopeError::Seal);
    }
    // The whole length at once: a buffer that grows leaves copies behind.
    let mut plain = Vec::with_capacity(total + PREFIX * found.len());
    for f in found {
        let value = f.value.expose();
        plain.extend_from_slice(&f.fingerprint);
        plain.extend_from_slice(&(value.len() as u32).to_be_bytes());
        plain.extend_from_slice(value);
    }
    seal_share(&binding(source), public, &SecretBytes::new(plain))
}

/// Opens what [`seal_found`] sealed for `source`, all of it or nothing.
pub fn open_found(
    source: &str,
    private: &SealPrivateKey,
    sealed: &SealedShare,
) -> Result<Vec<Found>, EnvelopeError> {
    let plain = open_with(
        private,
        &binding(source),
        &sealed.ciphertext,
        &sealed.wrapped_dek,
    )?;
    let mut rest = plain.expose();
    let mut found = Vec::new();
    while !rest.is_empty() {
        let (fingerprint, after) = rest
            .split_first_chunk::<32>()
            .ok_or(EnvelopeError::Truncated)?;
        let (len, after) = after
            .split_first_chunk::<4>()
            .ok_or(EnvelopeError::Truncated)?;
        let len = u32::from_be_bytes(*len) as usize;
        if !comparable(len) || found.len() == MAX_FOUND {
            return Err(EnvelopeError::Integrity);
        }
        let (value, after) = after
            .split_at_checked(len)
            .ok_or(EnvelopeError::Truncated)?;
        found.push(Found {
            fingerprint: *fingerprint,
            value: SecretBytes::new(value.to_vec()),
        });
        rest = after;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SealKeyKind;

    fn key() -> SealPrivateKey {
        SealPrivateKey::from_secret(SealKeyKind::XWing, crate::SecretKey32::from_bytes([42; 32]))
    }

    fn one(value: &[u8]) -> Found {
        Found {
            fingerprint: [7; 32],
            value: SecretBytes::new(value.to_vec()),
        }
    }

    #[test]
    fn a_private_key_is_the_same_however_it_is_written() {
        let (begin, end) = (
            "-----BEGIN PRIV\u{41}TE KEY-----",
            "-----END PRIV\u{41}TE KEY-----",
        );
        let forms = [
            format!("{begin}\nMIIB\nCdEf\n{end}\n"),
            format!("  {begin}\r\nMIIB\r\nCdEf\r\n{end}"),
            format!("{begin}\\nMIIB\\nCdEf\\n{end}\\n"),
            // As the scan sends it.
            format!("{}MIIBCdEf", begin.replace(' ', "")),
            // As a tool that makes a key, and a server that wants its certificate first, write it.
            format!(
                "-----BEGIN EC PARAMETERS-----\nBggq\n-----END EC PARAMETERS-----\n{begin}\nMIIB\nCdEf\n{end}\n"
            ),
            format!(
                "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n{begin}\nMIIB\nCdEf\n{end}\n"
            ),
        ];
        for form in &forms {
            assert!(canonical(form.as_bytes()).expose() == canonical(forms[0].as_bytes()).expose());
        }
        assert!(canonical(b" a b\\n ").expose() == b"a b\\n");
        assert!(
            canonical(b"-----BEGIN CERTIFICATE-----\nMI")
                .expose()
                .contains(&b'\n')
        );
    }

    #[test]
    fn found_keys_open_for_their_source_and_key_only() {
        let found = [one(b"canary-found-value-1"), one(b"canary-found-value-two")];
        let sealed = seal_found("lscan_a", &key().public_key(), &found).unwrap();
        for part in [&sealed.ciphertext, &sealed.wrapped_dek] {
            assert!(!part.windows(12).any(|w| w == b"canary-found"));
        }
        let opened = open_found("lscan_a", &key(), &sealed).unwrap();
        assert_eq!(opened.len(), 2);
        assert_eq!(opened[1].fingerprint, [7; 32]);
        assert!(opened[1].value.expose() == b"canary-found-value-two");
        assert!(open_found("lscan_b", &key(), &sealed).is_err());
        let other = SealPrivateKey::from_secret(
            SealKeyKind::XWing,
            crate::SecretKey32::from_bytes([1; 32]),
        );
        assert!(open_found("lscan_a", &other, &sealed).is_err());
    }

    #[test]
    fn values_that_are_not_compared_are_not_sealed() {
        let public = key().public_key();
        assert!(seal_found("s", &public, &[one(&[b'a'; MIN_FOUND_LEN - 1])]).is_err());
        assert!(seal_found("s", &public, &[one(&vec![b'a'; MAX_FOUND_LEN + 1])]).is_err());
        let many: Vec<_> = (0..=MAX_FOUND)
            .map(|_| one(&[b'a'; MIN_FOUND_LEN]))
            .collect();
        assert!(seal_found("s", &public, &many).is_err());
        assert!(seal_found("s", &public, &many[1..]).is_ok());
        let long: Vec<_> = (0..4).map(|_| one(&[b'a'; MAX_FOUND_LEN])).collect();
        assert!(seal_found("s", &public, &long).is_err());
        assert!(seal_found("s", &public, &long[1..]).is_ok());
    }

    #[test]
    fn a_malformed_list_opens_to_nothing() {
        let mut long = [0u8; PREFIX].to_vec();
        long[35] = 20;
        long.extend_from_slice(&[b'a'; 19]);
        let short = [0u8; PREFIX].to_vec();
        for plain in [vec![0u8; 10], vec![0u8; 34], short, long] {
            let sealed =
                seal_share(&binding("s"), &key().public_key(), &SecretBytes::new(plain)).unwrap();
            assert!(open_found("s", &key(), &sealed).is_err());
        }
    }
}
