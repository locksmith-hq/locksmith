//! Known-answer vectors built independently by `vectors/gen_kms_vectors.py` (pyca/cryptography).
//! They pin the token format, the key derivations and every algorithm to outside code.

use ls_kms::{KeyMaterial, KeyRing, KeySpec, SecretKey32, TokenHeader, verify_token};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    spec: String,
    seed: String,
    version: u32,
    /// Field names avoid secret-scanner keywords: these are public test values.
    #[serde(rename = "kid")]
    key_id: String,
    context: String,
    message: String,
    #[serde(rename = "pk")]
    public_key: Option<String>,
    /// `rsa-3072`: the stored private key, encrypted under the seed.
    sealed: Option<String>,
    #[serde(rename = "out")]
    token: String,
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex")
}

#[test]
fn every_vector_matches() {
    let file: File = serde_json::from_str(include_str!("../vectors/kms-v1.json")).expect("json");
    assert_eq!(file.vectors.len(), 27);
    let mut seen = std::collections::BTreeSet::new();
    for v in &file.vectors {
        let spec = KeySpec::parse(&v.spec).expect("known spec");
        seen.insert(spec.as_str());
        let seed: [u8; 32] = h(&v.seed).try_into().expect("32-byte seed");
        let key_id: [u8; 16] = h(&v.key_id).try_into().expect("16-byte id");
        let (context, message, token) = (h(&v.context), h(&v.message), h(&v.token));
        let mut ring = KeyRing::new(key_id, spec, v.version, 1);
        ring.insert(
            v.version,
            KeyMaterial::from_stored(
                spec,
                SecretKey32::from_bytes(seed),
                v.sealed.as_deref().map(h).as_deref(),
            )
            .expect("material"),
        )
        .expect("insert");
        let header = TokenHeader::parse(&token).expect("header");
        assert_eq!(
            (header.spec, header.key_version, header.key_id),
            (spec, v.version, key_id)
        );

        if let Some(pk) = &v.public_key {
            assert_eq!(
                ring.public_key(v.version).expect("pk"),
                h(pk),
                "{} public key",
                v.spec
            );
        }
        match spec {
            KeySpec::Aes256Gcm | KeySpec::XWing => {
                let out = ring.decrypt(&token, &context).expect("decrypt");
                assert_eq!(out.plaintext.expose(), &message[..], "{}", v.spec);
                assert!(ring.decrypt(&token, b"other").is_err());
            }
            KeySpec::HmacSha256 => {
                assert_eq!(
                    ring.generate_mac(&message).expect("mac"),
                    token,
                    "exact tag"
                );
                assert!(ring.verify_mac(&message, &token).expect("verify"));
            }
            KeySpec::Ed25519 | KeySpec::EcdsaP256 | KeySpec::Rsa3072 => {
                // Deterministic (ECDSA with RFC 6979 nonces): the bytes must match exactly.
                assert_eq!(ring.sign(&message).expect("sign"), token);
                assert!(ring.verify(&message, &token).expect("verify"));
            }
            KeySpec::MlDsa65 | KeySpec::MlDsa87 | KeySpec::Ed25519MlDsa65 => {
                // pyca's ML-DSA is hedged (randomized), so check both ways instead of bytes.
                assert!(
                    ring.verify(&message, &token).expect("verify"),
                    "{} pyca sig",
                    v.spec
                );
                let ours = ring.sign(&message).expect("sign");
                let pk = ring.public_key(v.version).expect("pk");
                assert!(
                    verify_token(&[key_id], spec, |_| Some(pk.clone()), &message, &ours)
                        .expect("v")
                );
                let mut bad = message.clone();
                bad.push(0);
                assert!(!ring.verify(&bad, &token).expect("verify"));
            }
        }
    }
    assert_eq!(seen.len(), KeySpec::ALL.len(), "every spec has vectors");
}
