//! PEM (RFC 7468) encoding and decoding.

use crate::Error;

/// Encode `der` as PEM with `label` (`CERTIFICATE`, `X509 CRL`, ...), LF line endings.
pub fn encode(label: &str, der: &[u8]) -> String {
    der::pem::encode_string(label, der::pem::LineEnding::LF, der)
        .expect("PEM encoding of in-memory bytes does not fail")
}

/// Decode one PEM block, returning its label and DER. Text around the block is refused.
pub fn decode(pem: &str) -> Result<(String, Vec<u8>), Error> {
    let (label, der) =
        der::pem::decode_vec(pem.trim().as_bytes()).map_err(|e| Error::Encoding(e.to_string()))?;
    Ok((label.to_owned(), der))
}

/// Split a PEM bundle (a chain) into its certificates' blocks.
pub fn split_blocks(bundle: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in bundle.lines() {
        if line.starts_with("-----BEGIN ") {
            cur.clear();
        }
        cur.push_str(line);
        cur.push('\n');
        if line.starts_with("-----END ") {
            out.push(std::mem::take(&mut cur));
        }
    }
    out
}
