//! JSON Web Tokens signed with an RSA key (RS256, RFC 7518 section 3.3): a GitHub App's and a Google service account's
//! sign-in.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use zeroize::Zeroizing;

fn key_pair(pem: &str) -> Result<RsaKeyPair, String> {
    let pkcs8 = pem.contains("BEGIN PRIVATE KEY");
    if !pkcs8 && !pem.contains("BEGIN RSA PRIVATE KEY") {
        return Err("private key is not a PKCS#1 or PKCS#8 RSA PEM".into());
    }
    let b64: Zeroizing<String> = Zeroizing::new(
        pem.lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect(),
    );
    let der = Zeroizing::new(
        STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| "private key PEM is not valid base64".to_string())?,
    );
    let kp = if pkcs8 {
        RsaKeyPair::from_pkcs8(&der)
    } else {
        RsaKeyPair::from_der(&der)
    };
    kp.map_err(|_| "private key is not a valid RSA key".to_string())
}

/// A token of `header` and `claims` (JSON texts), signed with the key in `pem` (PKCS#1 or PKCS#8). An error never
/// carries the key.
pub fn sign(pem: &str, header: &str, claims: &str) -> Result<Zeroizing<String>, String> {
    let kp = key_pair(pem)?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    let mut sig = vec![0u8; kp.public().modulus_len()];
    kp.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut sig,
    )
    .map_err(|_| "JWT signing failed".to_string())?;
    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig)
    )))
}
