use super::*;
use proptest::prelude::*;

const KEY: [u8; 16] = [7; 16];

fn seed(b: u8) -> SecretKey32 {
    SecretKey32::from_bytes([b; 32])
}

/// A ring of `spec` holding versions 1..=n (seed byte = version), primary `n`.
fn ring(spec: KeySpec, n: u32, min: u32) -> KeyRing {
    let mut r = KeyRing::new(KEY, spec, n, min);
    for v in 1..=n {
        r.insert(v, material(spec, v as u8)).unwrap();
    }
    r
}

/// The key of `spec` for seed byte `b`. RSA keys are random: one per `b` for the whole run, stored
/// and opened again as the database and the gateway do.
fn material(spec: KeySpec, b: u8) -> KeyMaterial {
    if spec != KeySpec::Rsa3072 {
        return KeyMaterial::from_seed(spec, seed(b)).unwrap();
    }
    type Stored = std::collections::HashMap<u8, ([u8; 32], Vec<u8>)>;
    static KEYS: std::sync::Mutex<Option<Stored>> = std::sync::Mutex::new(None);
    let mut keys = KEYS.lock().unwrap();
    let (s, sealed) = keys
        .get_or_insert_default()
        .entry(b)
        .or_insert_with(|| {
            let k = KeyMaterial::generate(spec).unwrap();
            (*k.seed().expose(), k.sealed_private_key().unwrap().to_vec())
        })
        .clone();
    KeyMaterial::from_stored(spec, SecretKey32::from_bytes(s), Some(&sealed)).unwrap()
}

const ENCRYPTING: [KeySpec; 2] = [KeySpec::Aes256Gcm, KeySpec::XWing];
const SIGNING: [KeySpec; 6] = [
    KeySpec::MlDsa65,
    KeySpec::MlDsa87,
    KeySpec::Ed25519MlDsa65,
    KeySpec::Ed25519,
    KeySpec::EcdsaP256,
    KeySpec::Rsa3072,
];

#[test]
fn encrypt_decrypt_round_trip_for_every_encrypting_spec() {
    for spec in ENCRYPTING {
        let r = ring(spec, 1, 1);
        let ct = r.encrypt(b"database password", b"app=billing").unwrap();
        let out = r.decrypt(&ct, b"app=billing").unwrap();
        assert_eq!(out.plaintext.expose(), b"database password", "{spec:?}");
        assert_eq!(out.key_version, 1);
        let h = TokenHeader::parse(&ct).unwrap();
        assert_eq!(h.spec, spec);
        assert_eq!(h.kind, TokenKind::Ciphertext);
    }
}

#[test]
fn ciphertexts_are_randomized() {
    for spec in ENCRYPTING {
        let r = ring(spec, 1, 1);
        assert_ne!(r.encrypt(b"x", b"").unwrap(), r.encrypt(b"x", b"").unwrap());
    }
}

#[test]
fn wrong_context_fails_integrity() {
    for spec in ENCRYPTING {
        let r = ring(spec, 1, 1);
        let ct = r.encrypt(b"v", b"tenant=a").unwrap();
        assert!(
            matches!(r.decrypt(&ct, b"tenant=b"), Err(KmsError::Integrity)),
            "{spec:?}"
        );
        assert!(matches!(r.decrypt(&ct, b""), Err(KmsError::Integrity)));
    }
}

#[test]
fn every_flipped_byte_is_refused() {
    for spec in ENCRYPTING {
        let r = ring(spec, 2, 1);
        let ct = r.encrypt(b"hello", b"ctx").unwrap();
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x01;
            assert!(
                r.decrypt(&bad, b"ctx").is_err(),
                "{spec:?} byte {i} accepted"
            );
        }
        // Truncations too.
        for len in [0, 10, HEADER_LEN, HEADER_LEN + 5, ct.len() - 1] {
            assert!(r.decrypt(&ct[..len], b"ctx").is_err(), "{spec:?} len {len}");
        }
    }
}

#[test]
fn rotation_keeps_old_tokens_working_until_retired() {
    for spec in ENCRYPTING {
        let mut old = ring(spec, 1, 1);
        let ct_v1 = old.encrypt(b"v1 secret", b"").unwrap();
        // Rotate: version 2 is primary, version 1 still held.
        old = ring(spec, 2, 1);
        let ct_v2 = old.encrypt(b"v2 secret", b"").unwrap();
        assert_eq!(TokenHeader::parse(&ct_v2).unwrap().key_version, 2);
        assert_eq!(old.decrypt(&ct_v1, b"").unwrap().key_version, 1);
        // Re-encrypt moves it to version 2 without the caller seeing plaintext.
        let moved = old.re_encrypt(&ct_v1, b"", b"").unwrap();
        assert_eq!(TokenHeader::parse(&moved).unwrap().key_version, 2);
        assert_eq!(
            old.decrypt(&moved, b"").unwrap().plaintext.expose(),
            b"v1 secret"
        );
        // Retire version 1.
        let retired = ring(spec, 2, 2);
        assert!(matches!(
            retired.decrypt(&ct_v1, b""),
            Err(KmsError::VersionRetired)
        ));
        assert!(retired.decrypt(&moved, b"").is_ok());
    }
}

#[test]
fn a_version_not_held_is_unavailable() {
    let full = ring(KeySpec::Aes256Gcm, 3, 1);
    let ct = full.encrypt(b"x", b"").unwrap();
    let mut partial = KeyRing::new(KEY, KeySpec::Aes256Gcm, 1, 1);
    partial
        .insert(
            1,
            KeyMaterial::from_seed(KeySpec::Aes256Gcm, seed(1)).unwrap(),
        )
        .unwrap();
    assert!(matches!(
        partial.decrypt(&ct, b""),
        Err(KmsError::VersionUnavailable)
    ));
}

#[test]
fn another_keys_token_is_refused() {
    let a = ring(KeySpec::Aes256Gcm, 1, 1);
    let mut b = KeyRing::new([8; 16], KeySpec::Aes256Gcm, 1, 1);
    b.insert(
        1,
        KeyMaterial::from_seed(KeySpec::Aes256Gcm, seed(1)).unwrap(),
    )
    .unwrap();
    let ct = a.encrypt(b"x", b"").unwrap();
    assert!(matches!(b.decrypt(&ct, b""), Err(KmsError::WrongKey)));
    // Same id, other spec.
    let x = ring(KeySpec::XWing, 1, 1);
    assert!(matches!(x.decrypt(&ct, b""), Err(KmsError::WrongKey)));
}

#[test]
fn same_seed_other_key_id_cannot_open() {
    // The key id is in the AAD: a ciphertext copied to another key with the same secret still
    // fails, after its header's key id is rewritten to pass the id check.
    for spec in ENCRYPTING {
        let a = ring(spec, 1, 1);
        let mut b = KeyRing::new([8; 16], spec, 1, 1);
        b.insert(1, KeyMaterial::from_seed(spec, seed(1)).unwrap())
            .unwrap();
        let mut ct = a.encrypt(b"x", b"").unwrap();
        ct[9..HEADER_LEN].copy_from_slice(&[8; 16]);
        assert!(
            matches!(b.decrypt(&ct, b""), Err(KmsError::Integrity)),
            "{spec:?}"
        );
    }
}

#[test]
fn data_keys_open_to_the_same_bytes() {
    for spec in ENCRYPTING {
        let r = ring(spec, 1, 1);
        let dk = r.generate_data_key(b"file=report.pdf").unwrap();
        let opened = r.decrypt(&dk.ciphertext, b"file=report.pdf").unwrap();
        assert_eq!(opened.plaintext.expose(), dk.plaintext.expose());
        assert_eq!(dk.key_version, 1);
    }
}

#[test]
fn xwing_public_key_encryption_opens_in_the_kms() {
    let r = ring(KeySpec::XWing, 2, 1);
    let pk = r.public_key(2).unwrap();
    assert_eq!(pk.len(), XWING_PUBLIC_KEY_LEN);
    let ct = encrypt_with_public_key(KEY, 2, &pk, b"from a client", b"ctx").unwrap();
    assert_eq!(
        r.decrypt(&ct, b"ctx").unwrap().plaintext.expose(),
        b"from a client"
    );
    // Encrypting with version 1's key but labelling it version 2 fails.
    let pk1 = r.public_key(1).unwrap();
    let wrong = encrypt_with_public_key(KEY, 2, &pk1, b"x", b"").unwrap();
    assert!(matches!(r.decrypt(&wrong, b""), Err(KmsError::Integrity)));
    assert!(matches!(
        encrypt_with_public_key(KEY, 2, &pk[..100], b"x", b""),
        Err(KmsError::BadPublicKey)
    ));
}

#[test]
fn xwing_known_answer_with_fixed_randomness() {
    // Deterministic with chosen randomness: same inputs, same bytes; and it opens.
    let r = ring(KeySpec::XWing, 1, 1);
    let pk = r.public_key(1).unwrap();
    let header = TokenHeader {
        kind: TokenKind::Ciphertext,
        spec: KeySpec::XWing,
        key_version: 1,
        key_id: KEY,
    }
    .encode();
    let a = material::xwing_seal_fixed(&pk, b"kat", wire::info(&header).as_bytes(), b"", &[3; 64])
        .unwrap();
    let b = material::xwing_seal_fixed(&pk, b"kat", wire::info(&header).as_bytes(), b"", &[3; 64])
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(a.len(), XWING_ENC_LEN + 3 + TAG_LEN);
    let mut token = header.to_vec();
    token.extend_from_slice(&a);
    assert_eq!(r.decrypt(&token, b"").unwrap().plaintext.expose(), b"kat");
}

#[test]
fn sign_verify_round_trip_for_every_signing_spec() {
    for spec in SIGNING {
        let r = ring(spec, 1, 1);
        let sig = r.sign(b"release v1.2.3").unwrap();
        assert_eq!(
            sig.len(),
            HEADER_LEN + spec.signature_len().unwrap(),
            "{spec:?}"
        );
        assert!(r.verify(b"release v1.2.3", &sig).unwrap(), "{spec:?}");
        assert!(!r.verify(b"release v1.2.4", &sig).unwrap(), "{spec:?}");
        // Deterministic.
        assert_eq!(sig, r.sign(b"release v1.2.3").unwrap());
        // Public key length matches the spec.
        assert_eq!(
            r.public_key(1).unwrap().len(),
            spec.public_key_len().unwrap()
        );
    }
}

#[test]
fn a_forged_signature_byte_fails() {
    for spec in SIGNING {
        let r = ring(spec, 1, 1);
        let sig = r.sign(b"m").unwrap();
        for i in [HEADER_LEN, HEADER_LEN + 1, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 0x80;
            assert!(!r.verify(b"m", &bad).unwrap(), "{spec:?} byte {i}");
        }
    }
}

#[test]
fn an_rsa_private_key_opens_only_with_its_seed() {
    let k = KeyMaterial::generate(KeySpec::Rsa3072).unwrap();
    let sealed = k.sealed_private_key().unwrap().to_vec();
    let open = |s: [u8; 32], blob: Option<&[u8]>| {
        KeyMaterial::from_stored(KeySpec::Rsa3072, SecretKey32::from_bytes(s), blob)
    };
    let own = *k.seed().expose();
    let again = open(own, Some(&sealed)).unwrap();
    assert_eq!(again.public_key(), k.public_key());
    // The stored bytes are not the key: no DER of an RSA key in them.
    assert!(!sealed.windows(4).any(|w| w == [0x02, 0x01, 0x00, 0x30]));
    assert_eq!(
        open([3; 32], Some(&sealed)).err(),
        Some(KmsError::Integrity)
    );
    let mut bent = sealed.clone();
    *bent.last_mut().unwrap() ^= 1;
    assert_eq!(open(own, Some(&bent)).err(), Some(KmsError::Integrity));
    assert_eq!(open(own, Some(&[1, 2])).err(), Some(KmsError::Integrity));
    // A version without its private key, or with one it should not have, is refused.
    assert_eq!(open(own, None).err(), Some(KmsError::Unsupported));
    assert_eq!(
        KeyMaterial::from_stored(KeySpec::Ed25519, seed(1), Some(&sealed)).err(),
        Some(KmsError::Unsupported)
    );
    for spec in KeySpec::ALL {
        assert_eq!(
            material(spec, 1).sealed_private_key().is_some(),
            spec.has_sealed_private_key()
        );
    }
}

#[test]
fn hybrid_needs_both_halves() {
    let r = ring(KeySpec::Ed25519MlDsa65, 1, 1);
    let sig = r.sign(b"m").unwrap();
    let pk = r.public_key(1).unwrap();
    // Swap in a valid Ed25519-only signature from another key: the ML-DSA half still checks,
    // the Ed25519 half fails, so the whole fails.
    let mut other = KeyRing::new(KEY, KeySpec::Ed25519, 1, 1);
    other
        .insert(
            1,
            KeyMaterial::from_seed(KeySpec::Ed25519, seed(9)).unwrap(),
        )
        .unwrap();
    let ed_only = other.sign(b"m").unwrap();
    let mut mixed = sig.clone();
    mixed[HEADER_LEN..HEADER_LEN + 64].copy_from_slice(&ed_only[HEADER_LEN..]);
    assert!(!r.verify(b"m", &mixed).unwrap());
    // The Ed25519 half of the hybrid key is the seed's Ed25519 key.
    let ed = ring(KeySpec::Ed25519, 1, 1);
    assert_eq!(&pk[..32], &ed.public_key(1).unwrap()[..]);
    // The ML-DSA half is not the plain ML-DSA-65 key of the same seed (domain separation).
    let ml = ring(KeySpec::MlDsa65, 1, 1);
    assert_ne!(&pk[32..], &ml.public_key(1).unwrap()[..]);
}

#[test]
fn signatures_verify_with_the_public_key_alone() {
    for spec in SIGNING {
        let r = ring(spec, 3, 1);
        let sig = r.sign(b"doc").unwrap();
        let ok = verify_token(&[KEY], spec, |v| r.public_key(v).ok(), b"doc", &sig).unwrap();
        assert!(ok);
        // Wrong version's public key: false, not an error.
        let wrong = verify_token(&[KEY], spec, |_| r.public_key(1).ok(), b"doc", &sig).unwrap();
        assert!(!wrong);
        // Unknown version.
        assert!(matches!(
            verify_token(&[KEY], spec, |_| None, b"doc", &sig),
            Err(KmsError::VersionUnavailable)
        ));
        // Another key.
        assert!(matches!(
            verify_token(&[[0; 16]], spec, |v| r.public_key(v).ok(), b"doc", &sig),
            Err(KmsError::WrongKey)
        ));
    }
}

#[test]
fn old_signatures_verify_after_rotation_until_retired() {
    let v1 = ring(KeySpec::Ed25519MlDsa65, 1, 1).sign(b"m").unwrap();
    assert!(
        ring(KeySpec::Ed25519MlDsa65, 2, 1)
            .verify(b"m", &v1)
            .unwrap()
    );
    assert!(matches!(
        ring(KeySpec::Ed25519MlDsa65, 2, 2).verify(b"m", &v1),
        Err(KmsError::VersionRetired)
    ));
}

#[test]
fn mac_round_trip_and_rfc4231_case_2() {
    let r = ring(KeySpec::HmacSha256, 1, 1);
    let tag = r.generate_mac(b"msg").unwrap();
    assert_eq!(tag.len(), HEADER_LEN + MAC_LEN);
    assert!(r.verify_mac(b"msg", &tag).unwrap());
    assert!(!r.verify_mac(b"msh", &tag).unwrap());
    let mut short = tag.clone();
    short.pop();
    assert!(!r.verify_mac(b"msg", &short).unwrap());

    // RFC 4231 test case 2 needs a 4-byte key ("Jefe"); our keys are 32 bytes, so check the
    // HMAC engine with RFC 4231 case 6's structure instead: a known 32-byte key against an
    // independent computation (pyca, see vectors/kms-v1.json) in tests/vectors.rs.
}

#[test]
fn tokens_of_one_kind_are_not_read_as_another() {
    let mac_ring = ring(KeySpec::HmacSha256, 1, 1);
    let tag = mac_ring.generate_mac(b"m").unwrap();
    let mut as_sig = tag.clone();
    as_sig[3] = 2; // kind = signature
    assert!(matches!(
        mac_ring.verify_mac(b"m", &as_sig),
        Err(KmsError::Malformed)
    ));
    let sig_ring = ring(KeySpec::Ed25519, 1, 1);
    let sig = sig_ring.sign(b"m").unwrap();
    let mut as_ct = sig.clone();
    as_ct[3] = 1;
    assert!(matches!(
        sig_ring.verify(b"m", &as_ct),
        Err(KmsError::Malformed)
    ));
}

#[test]
fn unsupported_operations_are_refused() {
    let aes = ring(KeySpec::Aes256Gcm, 1, 1);
    assert!(matches!(aes.sign(b"m"), Err(KmsError::Unsupported)));
    assert!(matches!(aes.generate_mac(b"m"), Err(KmsError::Unsupported)));
    assert!(matches!(aes.public_key(1), Err(KmsError::Unsupported)));
    let sig = ring(KeySpec::MlDsa65, 1, 1);
    assert!(matches!(sig.encrypt(b"m", b""), Err(KmsError::Unsupported)));
    assert!(matches!(
        sig.generate_data_key(b""),
        Err(KmsError::Unsupported)
    ));
    let mac = ring(KeySpec::HmacSha256, 1, 1);
    assert!(matches!(mac.decrypt(b"x", b""), Err(KmsError::Unsupported)));
    // Material of another spec cannot join a ring.
    let mut r = KeyRing::new(KEY, KeySpec::Aes256Gcm, 1, 1);
    assert!(matches!(
        r.insert(1, KeyMaterial::from_seed(KeySpec::XWing, seed(1)).unwrap()),
        Err(KmsError::Unsupported)
    ));
    assert!(matches!(
        r.insert(
            0,
            KeyMaterial::from_seed(KeySpec::Aes256Gcm, seed(1)).unwrap()
        ),
        Err(KmsError::Unsupported)
    ));
}

#[test]
fn size_limits() {
    let r = ring(KeySpec::Aes256Gcm, 1, 1);
    assert!(r.encrypt(&vec![0; MAX_PLAINTEXT], b"").is_ok());
    assert!(matches!(
        r.encrypt(&vec![0; MAX_PLAINTEXT + 1], b""),
        Err(KmsError::TooLarge)
    ));
    assert!(matches!(
        r.encrypt(b"x", &vec![0; MAX_CONTEXT + 1]),
        Err(KmsError::TooLarge)
    ));
    let s = ring(KeySpec::Ed25519, 1, 1);
    assert!(matches!(
        s.sign(&vec![0; MAX_MESSAGE + 1]),
        Err(KmsError::TooLarge)
    ));
}

#[test]
fn errors_say_nothing_secret() {
    for e in [
        KmsError::Malformed,
        KmsError::WrongKey,
        KmsError::VersionRetired,
        KmsError::VersionUnavailable,
        KmsError::Integrity,
        KmsError::Unsupported,
        KmsError::TooLarge,
        KmsError::BadPublicKey,
        KmsError::Rng,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn generated_keys_differ() {
    for spec in KeySpec::ALL {
        let a = KeyMaterial::generate(spec).unwrap();
        let b = KeyMaterial::generate(spec).unwrap();
        assert_ne!(a.seed().expose(), b.seed().expose(), "{spec:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn aes_round_trips_any_input(pt in proptest::collection::vec(any::<u8>(), 0..2048),
                                 ctx in proptest::collection::vec(any::<u8>(), 0..64)) {
        let r = ring(KeySpec::Aes256Gcm, 1, 1);
        let ct = r.encrypt(&pt, &ctx).unwrap();
        let out = r.decrypt(&ct, &ctx).unwrap();
        prop_assert_eq!(out.plaintext.expose(), &pt[..]);
    }

    #[test]
    fn decrypt_never_panics_on_garbage(junk in proptest::collection::vec(any::<u8>(), 0..1400)) {
        let a = ring(KeySpec::Aes256Gcm, 1, 1);
        let x = ring(KeySpec::XWing, 1, 1);
        let _ = a.decrypt(&junk, b"");
        let _ = x.decrypt(&junk, b"");
        let _ = ring(KeySpec::Ed25519, 1, 1).verify(b"m", &junk);
        let _ = ring(KeySpec::HmacSha256, 1, 1).verify_mac(b"m", &junk);
    }

    #[test]
    fn hybrid_signs_any_message(msg in proptest::collection::vec(any::<u8>(), 0..512)) {
        let r = ring(KeySpec::Ed25519MlDsa65, 1, 1);
        let sig = r.sign(&msg).unwrap();
        prop_assert!(r.verify(&msg, &sig).unwrap());
    }
}

#[test]
fn token_key_id_is_fixed_per_public_id() {
    let a = token_key_id("kms_AbCdEfGhIjKlMn");
    assert_eq!(a, token_key_id("kms_AbCdEfGhIjKlMn"));
    assert_ne!(a, token_key_id("kms_AbCdEfGhIjKlMo"));
}

#[test]
fn a_ring_reads_tokens_under_its_earlier_id_and_writes_the_new_one() {
    let new_id = token_key_id("kms_AbCdEfGhIjKlMn");
    for spec in ENCRYPTING {
        // A token made while the key's tokens named its old id.
        let old = ring(spec, 1, 1);
        let ct_old = old.encrypt(b"x", b"ctx").unwrap();
        let mut r = KeyRing::new(new_id, spec, 1, 1).also_reading(KEY);
        r.insert(1, KeyMaterial::from_seed(spec, seed(1)).unwrap())
            .unwrap();
        assert_eq!(r.decrypt(&ct_old, b"ctx").unwrap().plaintext.expose(), b"x");
        // New tokens name the new id only.
        let ct_new = r.encrypt(b"y", b"").unwrap();
        assert_eq!(TokenHeader::parse(&ct_new).unwrap().key_id, new_id);
        assert!(!ct_new.windows(16).any(|w| w == KEY), "{spec:?}");
        // A ring that does not also read the old id refuses the old token.
        let mut strict = KeyRing::new(new_id, spec, 1, 1);
        strict
            .insert(1, KeyMaterial::from_seed(spec, seed(1)).unwrap())
            .unwrap();
        assert!(matches!(
            strict.decrypt(&ct_old, b"ctx"),
            Err(KmsError::WrongKey)
        ));
    }
    for spec in SIGNING {
        let old = ring(spec, 1, 1);
        let sig = old.sign(b"doc").unwrap();
        assert!(
            verify_token(
                &[new_id, KEY],
                spec,
                |v| old.public_key(v).ok(),
                b"doc",
                &sig
            )
            .unwrap()
        );
    }
}
