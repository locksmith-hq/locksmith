//! Interoperability with the IETF LAMPS test vectors: keys, signatures and self-signed
//! certificates made by other implementations must check here, and keys derived here from the
//! vectors' seeds must match theirs byte for byte.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_pki::{Algorithm, KeySeed, SigningKey, verify::verify};
use zeroize::Zeroizing;

struct Vector {
    alg: Algorithm,
    pk: Vec<u8>,
    sk: Vec<u8>,
    s: Vec<u8>,
    s_ctx: Vec<u8>,
    x5c: Vec<u8>,
}

fn vectors() -> (Vec<u8>, Vec<Vector>) {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/lamps-vectors.json")).unwrap();
    let d = |v: &serde_json::Value| B64.decode(v.as_str().unwrap()).unwrap();
    let m = d(&json["m"]);
    let tests = json["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| Vector {
            alg: match t["tcId"].as_str().unwrap() {
                "id-ML-DSA-44" => Algorithm::MlDsa44,
                "id-ML-DSA-65" => Algorithm::MlDsa65,
                "id-ML-DSA-87" => Algorithm::MlDsa87,
                "id-MLDSA65-ECDSA-P256-SHA512" => Algorithm::MlDsa65EcdsaP256,
                other => panic!("unexpected vector {other}"),
            },
            pk: d(&t["pk"]),
            sk: d(&t["sk"]),
            s: d(&t["s"]),
            s_ctx: d(&t["sWithContext"]),
            x5c: d(&t["x5c"]),
        })
        .collect();
    (m, tests)
}

/// Our seed layout from a vector's private key: the ML-DSA seed, then for the composite the
/// 32-byte scalar out of the `ECPrivateKey` (RFC 5915) that follows it.
fn seed_of(v: &Vector) -> KeySeed {
    let bytes = match v.alg {
        Algorithm::MlDsa65EcdsaP256 => {
            let (ml, ec_der) = v.sk.split_at(32);
            // SEQUENCE { INTEGER 1, OCTET STRING (32) privateKey, ... }
            assert_eq!(&ec_der[2..7], &[0x02, 0x01, 0x01, 0x04, 0x20]);
            [ml, &ec_der[7..39]].concat()
        }
        _ => v.sk.clone(),
    };
    KeySeed::from_bytes(v.alg, Zeroizing::new(bytes)).unwrap()
}

#[test]
fn all_four_vectors_are_present() {
    assert_eq!(vectors().1.len(), 4);
}

#[test]
fn keys_derived_from_vector_seeds_match_the_vectors() {
    for v in vectors().1 {
        let key = SigningKey::from_seed(&seed_of(&v)).unwrap();
        assert_eq!(key.public_key(), v.pk.as_slice(), "{}", v.alg);
    }
}

#[test]
fn vector_signatures_verify_here() {
    let (m, vs) = vectors();
    for v in vs {
        assert!(verify(v.alg, &v.pk, &m, &v.s), "{}", v.alg);
        // A signature made with a non-empty context is a different signature: it must not
        // pass as one over the message alone (X.509 always uses the empty context).
        assert!(!verify(v.alg, &v.pk, &m, &v.s_ctx), "{}", v.alg);
    }
}

#[test]
fn our_signatures_verify_against_vector_keys() {
    let (m, vs) = vectors();
    for v in vs {
        let key = SigningKey::from_seed(&seed_of(&v)).unwrap();
        let sig = key.sign(&m).unwrap();
        assert!(verify(v.alg, &v.pk, &m, &sig), "{}", v.alg);
    }
}

#[test]
fn pkcs8_export_matches_the_vectors() {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/lamps-vectors.json")).unwrap();
    for (v, t) in vectors().1.iter().zip(json["tests"].as_array().unwrap()) {
        let want = B64.decode(t["sk_pkcs8"].as_str().unwrap()).unwrap();
        let got = seed_of(v).to_pkcs8_der().unwrap();
        assert_eq!(hex::encode(&*got), hex::encode(&want), "{}", v.alg);
    }
}

#[test]
fn vector_certificates_parse_and_self_verify() {
    for v in vectors().1 {
        let cert = ls_pki::cert::Certificate::from_der(&v.x5c).unwrap();
        assert_eq!(cert.signature_algorithm(), Some(v.alg));
        assert_eq!(cert.public_key(), v.pk.as_slice());
        assert!(
            cert.verify_signed_by(cert.subject_public_key_info()),
            "{}",
            v.alg
        );
        assert!(ls_pki::cert::verify_chain(std::slice::from_ref(&cert), cert.validity().0).is_ok());
    }
}
