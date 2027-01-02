use super::*;

#[test]
fn names_follow_the_table_rule() {
    for ok in ["a", "Z9", "signing-key.v2", "x_y"] {
        assert!(check_name(ok).is_ok(), "{ok}");
    }
    for bad in ["", ".a", "-a", "a b", "é", &"a".repeat(101)] {
        assert!(check_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn grant_operations_must_fit_the_spec() {
    let ops = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        check_operations(KeySpec::Aes256Gcm, &ops(&["decrypt", "encrypt", "encrypt"])).unwrap(),
        vec![Operation::Encrypt, Operation::Decrypt]
    );
    assert!(check_operations(KeySpec::Aes256Gcm, &ops(&["sign"])).is_err());
    assert!(check_operations(KeySpec::MlDsa65, &ops(&["sign", "verify"])).is_ok());
    assert!(check_operations(KeySpec::HmacSha256, &ops(&["encrypt"])).is_err());
    assert!(check_operations(KeySpec::XWing, &ops(&[])).is_err());
    assert!(check_operations(KeySpec::XWing, &ops(&["nope"])).is_err());
}

#[test]
fn operation_names_match_the_migration() {
    let sql = include_str!("../../../migrations/0073_kms_keys.sql");
    for op in Operation::ALL {
        assert!(
            sql.contains(&format!("'{}'", op.as_str())),
            "{}",
            op.as_str()
        );
    }
    // The key types a key may have, as the last migration that adds one lists them.
    let sql = include_str!("../../../migrations/0142_kms_rsa_ecdsa.sql");
    for spec in KeySpec::ALL {
        assert!(
            sql.contains(&format!("'{}'", spec.as_str())),
            "{}",
            spec.as_str()
        );
    }
}

#[test]
fn seed_bindings_are_per_key_and_version() {
    let (org, k1, k2) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let a = seed_binding(org, k1, 1);
    assert_eq!(a.purpose, Purpose::DekWrap);
    assert_ne!(a.secret_id, seed_binding(org, k2, 1).secret_id);
    assert_ne!(a.version, seed_binding(org, k1, 2).version);
}

#[test]
fn use_reasons_are_codes() {
    for r in [
        KmsUseReason::NoGrant,
        KmsUseReason::OperationNotAllowed,
        KmsUseReason::KeyDisabled,
        KmsUseReason::KeyPendingDeletion,
        KmsUseReason::VersionRetired,
        KmsUseReason::BadInput,
        KmsUseReason::Integrity,
        KmsUseReason::KeyService,
        KmsUseReason::OperationsLimit,
    ] {
        let _ = r.code();
    }
}
