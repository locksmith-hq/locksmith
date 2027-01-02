use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const WEAK: KdfParams = KdfParams {
    m_kib: 64,
    t: 1,
    p: 1,
};
const CANARY_NAME: &str = "CANARY_KEY_NAME_98765";
const CANARY_PROJECT: &str = "canary-project-xyz";

struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ls-vault-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        Tmp(p.join("vault"))
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn make(t: &Tmp) -> (Vault, RecoveryPhrase) {
    let phrase = RecoveryPhrase::generate().unwrap();
    let v = Vault::create(&t.0, b"pw", WEAK, true, &phrase).unwrap();
    (v, phrase)
}

fn raw_files_contain(dir: &Path, needle: &str) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let b = std::fs::read(e.unwrap().path()).unwrap();
        b.windows(needle.len()).any(|w| w == needle.as_bytes())
    })
}

#[test]
fn roundtrip_versions_and_names_absent_from_disk() {
    let t = Tmp::new("rt");
    let (mut v, _) = make(&t);
    v.add_project(CANARY_PROJECT).unwrap();
    assert_eq!(
        v.put_secret(CANARY_PROJECT, "development", CANARY_NAME, b"one")
            .unwrap(),
        1
    );
    assert_eq!(
        v.put_secret(CANARY_PROJECT, "development", CANARY_NAME, b"two")
            .unwrap(),
        2
    );
    assert_eq!(
        v.get_secret(CANARY_PROJECT, "development", CANARY_NAME)
            .unwrap()
            .expose(),
        b"two"
    );
    let h = v
        .history(CANARY_PROJECT, "development", CANARY_NAME)
        .unwrap();
    assert_eq!(
        h.iter().map(|x| (x.version, x.current)).collect::<Vec<_>>(),
        [(2, true), (1, false)]
    );
    // Two versions, two distinct wrapped DEKs and nonces.
    let rows: Vec<(Vec<u8>, Vec<u8>)> = v
        .conn
        .prepare("SELECT encrypted_dek, dek_nonce FROM secret_versions")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_ne!(rows[0].0, rows[1].0);
    assert_ne!(rows[0].1, rows[1].1);
    drop(v);
    for needle in [CANARY_NAME, CANARY_PROJECT, "development", "one", "two"] {
        if needle.len() > 3 {
            assert!(
                !raw_files_contain(&t.0, needle),
                "{needle} found in raw bytes"
            );
        }
    }
    let v = Vault::open_passphrase(&t.0, b"pw", true).unwrap();
    assert_eq!(
        v.get_secret(CANARY_PROJECT, "development", CANARY_NAME)
            .unwrap()
            .expose(),
        b"two"
    );
}

#[test]
fn wrong_passphrase_and_recovery_unlock() {
    let t = Tmp::new("unlock");
    let (v, phrase) = make(&t);
    drop(v);
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"nope", true),
        Err(Error::BadCredentials)
    ));
    assert!(Vault::open_recovery(&t.0, &phrase).is_ok());
    let other = RecoveryPhrase::generate().unwrap();
    assert!(matches!(
        Vault::open_recovery(&t.0, &other),
        Err(Error::BadCredentials)
    ));
}

#[test]
fn header_tamper_is_detected() {
    let t = Tmp::new("tamper");
    let (v, _) = make(&t);
    drop(v);
    let hp = t.0.join(HEADER_FILE);
    let orig = std::fs::read(&hp).unwrap();

    // Flip the last byte (inside the MAC).
    let mut b = orig.clone();
    *b.last_mut().unwrap() ^= 1;
    std::fs::write(&hp, &b).unwrap();
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"pw", true),
        Err(Error::HeaderTampered)
    ));

    // Alter a MAC-only field (created_at) and re-sign it with the wrong key.
    std::fs::write(&hp, &orig).unwrap();
    let (mut body, _) = header::read(&t.0).unwrap();
    body.created_at += 1;
    header::write(&t.0, &body, &SecretKey32::from_bytes([9; 32])).unwrap();
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"pw", true),
        Err(Error::HeaderTampered)
    ));

    // Altered KDF parameter: unlock fails, no secrets returned.
    std::fs::write(&hp, &orig).unwrap();
    let (mut body, _) = header::read(&t.0).unwrap();
    body.kdf.p = 2;
    let vk = Vault::open_passphrase(&t.0, b"pw", true).unwrap().vk;
    header::write(&t.0, &body, &vk).unwrap();
    assert!(Vault::open_passphrase(&t.0, b"pw", true).is_err());
    // Absurd cost is refused before any allocation.
    body.kdf.m_kib = u32::MAX;
    header::write(&t.0, &body, &vk).unwrap();
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"pw", true),
        Err(Error::Header(_))
    ));
}

#[test]
fn transplanted_payload_fails() {
    let t = Tmp::new("transplant");
    let (mut v, _) = make(&t);
    v.add_project("p").unwrap();
    v.add_env("p", "production").unwrap();
    v.put_secret("p", "development", "A", b"dev-value").unwrap();
    v.put_secret("p", "production", "A", b"prod-value").unwrap();
    v.conn
            .execute(
                "UPDATE secret_versions SET payload=(SELECT payload FROM secret_versions v2
                   JOIN secrets s ON s.id=v2.secret_id JOIN environments e ON e.id=s.environment_id
                   WHERE e.name='development'), payload_nonce=(SELECT payload_nonce FROM secret_versions v2
                   JOIN secrets s ON s.id=v2.secret_id JOIN environments e ON e.id=s.environment_id
                   WHERE e.name='development')
                 WHERE secret_id=(SELECT s.id FROM secrets s JOIN environments e ON e.id=s.environment_id
                   WHERE e.name='production')",
                [],
            )
            .unwrap();
    assert!(matches!(
        v.get_secret("p", "production", "A"),
        Err(Error::Crypto(CryptoError::Integrity))
    ));
    assert_eq!(
        v.get_secret("p", "development", "A").unwrap().expose(),
        b"dev-value"
    );
}

#[test]
fn passphrase_change_keeps_ciphertext_and_recovery_works() {
    let t = Tmp::new("passwd");
    let (mut v, phrase) = make(&t);
    v.put_secret_default();
    let before: Vec<u8> = v
        .conn
        .query_row("SELECT payload FROM secret_versions", [], |r| r.get(0))
        .unwrap();
    v.change_passphrase(b"new", WEAK, true).unwrap();
    drop(v);
    assert!(Vault::open_passphrase(&t.0, b"pw", true).is_err());
    let v = Vault::open_passphrase(&t.0, b"new", true).unwrap();
    let after: Vec<u8> = v
        .conn
        .query_row("SELECT payload FROM secret_versions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(before, after);
    drop(v);
    assert!(Vault::open_recovery(&t.0, &phrase).is_ok());
}

impl Vault {
    fn put_secret_default(&mut self) {
        self.add_project("d").unwrap();
        self.put_secret("d", "development", "K", b"v").unwrap();
    }
}

#[test]
fn crash_mid_transaction_leaves_no_partial_secret() {
    let t = Tmp::new("atomic");
    let (mut v, _) = make(&t);
    v.add_project("d").unwrap();
    // A batch whose second item is invalid must roll back the first.
    let items = vec![
        ("OK_ONE".to_string(), SecretBytes::new(b"1".to_vec())),
        ("bad name!".to_string(), SecretBytes::new(b"2".to_vec())),
    ];
    assert!(v.put_secrets("d", "development", &items).is_err());
    assert!(v.list_secrets(None, None).unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn perms_are_enforced() {
    let t = Tmp::new("perms");
    let (v, _) = make(&t);
    drop(v);
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(t.0.clone()), 0o700);
    assert_eq!(mode(t.0.join(DB_FILE)), 0o600);
    assert_eq!(mode(t.0.join(HEADER_FILE)), 0o600);
    let db = t.0.join(DB_FILE);
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"pw", true),
        Err(Error::Perms(_))
    ));
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&t.0, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        Vault::open_passphrase(&t.0, b"pw", true),
        Err(Error::Perms(_))
    ));
}

#[test]
fn forward_migration_writes_backup_first() {
    let t = Tmp::new("migrate");
    let (v, _) = make(&t);
    drop(v);
    let three = [
        SCHEMA_V1,
        crate::audit::SCHEMA_V2,
        "CREATE TABLE extra(x INTEGER);",
    ];
    let v = Vault::open(&t.0, Unlock::Passphrase(b"pw", true), &three).unwrap();
    let ver: u32 = v
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, 3);
    let baks: Vec<_> = std::fs::read_dir(&t.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("vault.db.bak-"))
        .collect();
    assert_eq!(baks.len(), 1, "{baks:?}");
    // The backup is the pre-migration DB: openable under the same key, still at v1.
    let key = hkdf(v.vk.expose(), label::SQLCIPHER);
    let b = open_encrypted(&t.0.join(&baks[0]), key.expose()).unwrap();
    let bver: u32 = b
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(bver, 2);
    drop((v, b));
    // And an older build refuses a newer vault.
    assert!(matches!(
        Vault::open(&t.0, Unlock::Passphrase(b"pw", true), MIGRATIONS),
        Err(Error::Schema(_))
    ));
    assert!(check_perms(&t.0).is_ok(), "backup must be 0600");
}

#[cfg(unix)]
mod perms_hardening_tests {
    use super::*;

    #[test]
    fn symlink_in_vault_dir_is_refused() {
        let dir = std::env::temp_dir().join(format!("ls-vault-symlink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", dir.join("vault.db")).unwrap();
        let err = check_perms(&dir).unwrap_err();
        assert!(format!("{err}").contains("symlink"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
