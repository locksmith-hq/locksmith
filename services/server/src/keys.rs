//! Keys made on first start (decision SH-1): a self-hosted install sets nothing by hand.
//!
//! With [`ENV_DATA_DIR`] set (the image sets `/data`), the `locksmith` command makes every key and token it needs in
//! `<data dir>/keys` the first time it starts, and reads them on every later start. A variable set in the environment
//! always wins over its file, and then no file is made for it. Each file is created once, never rewritten: it is
//! written under a temporary name and hard-linked into place, so two processes starting together on one volume (the
//! API and the gateway) end up with the same key. The directory is `0700` and each file `0600`.
//!
//! What the files hold is the install's root of trust, labelled **containment**: whoever has the data volume and the
//! database can open every secret. Back the directory up with the database; a lost key file cannot be recovered.
//!
//! The operator may edit the file of a [`Key::replaceable`] key to replace it in steps (`old,new`, `new,old`, `new`).
//!
//! No value is ever logged; errors name the file, never its content.
//!
//! `locksmith keys export <file>` writes every key file to one JSON backup (`0600`, never to standard output) and
//! records when in `keys/exported-at`; `locksmith keys import <file>` restores a backup into a key directory that has
//! no keys yet. Until a first export, every `serve` start warns ([`never_exported`]).

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

/// Where the install keeps what it makes. Unset: nothing is made (local development and the cloud set every key).
pub const ENV_DATA_DIR: &str = "LOCKSMITH_DATA_DIR";

/// What a key file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// 32 random bytes, standard base64 (seeds and key-encryption keys).
    Seed32,
    /// 32 random bytes, URL-safe base64 without padding (43 characters: a bearer token).
    Token,
}

/// One generated value: its file under `keys/`, the variables it answers, and its kind.
struct Key {
    file: &'static str,
    vars: &'static [&'static str],
    kind: Kind,
    /// The file may hold several values separated by commas while the key is being replaced: the first is used, all
    /// are trusted.
    replaceable: bool,
}

impl Key {
    /// Whether `value` is what this key's file may hold.
    fn accepts(&self, value: &str) -> bool {
        if self.replaceable {
            value.split(',').all(|v| valid(v.trim(), self.kind))
        } else {
            valid(value, self.kind)
        }
    }
}

/// Every value a self-hosted install makes. The variable names are the services' own (see each crate's `config`).
const KEYS: &[Key] = &[
    // Wraps every data key (API and core wrap, the gateway unwraps).
    Key {
        file: "local-kek",
        vars: &["LOCKSMITH_LOCAL_KEK"],
        kind: Kind::Seed32,
        replaceable: false,
    },
    // Signs agent tokens (the core in this process falls back to the API's variable).
    Key {
        file: "agent-signing-key",
        vars: &["LOCKSMITH_AGENT_SIGNING_KEY"],
        kind: Kind::Seed32,
        replaceable: true,
    },
    // Signs each environment's seal key; its public half is the console's pinned verifying key.
    Key {
        file: "seal-signing-key",
        vars: &["LOCKSMITH_CORE_SEAL_SIGNING_KEY"],
        kind: Kind::Seed32,
        replaceable: true,
    },
    // Signs audit checkpoints: Ed25519 and ML-DSA-65 (post-quantum).
    Key {
        file: "checkpoint-ed25519",
        vars: &["LOCKSMITH_LOCAL_CHECKPOINT_KEY"],
        kind: Kind::Seed32,
        replaceable: false,
    },
    Key {
        file: "checkpoint-ml-dsa",
        vars: &["LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED"],
        kind: Kind::Seed32,
        replaceable: false,
    },
    // The gateway presents it to the API's internal routes; both read it.
    Key {
        file: "gateway-service-token",
        vars: &["LOCKSMITH_GATEWAY_SERVICE_TOKEN"],
        kind: Kind::Token,
        replaceable: true,
    },
    // Name and seal what the API and the gateway keep in the install's Valkey (console sessions, sign-in state, 2FA
    // codes, agents' short-lived credentials): Valkey holds only ciphertext under keys it cannot reverse. Lost, those entries are unreadable.
    Key {
        file: "redis-key",
        vars: &["LOCKSMITH_REDIS_KEY"],
        kind: Kind::Seed32,
        replaceable: false,
    },
    Key {
        file: "short-lived-store-key",
        vars: &["LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY"],
        kind: Kind::Seed32,
        replaceable: false,
    },
    // The request role's database password, set at each start when DATABASE_URL is not given ([`crate::app_role`]).
    Key {
        file: "db-app-password",
        vars: &[crate::app_role::ENV_APP_DB_PASSWORD],
        kind: Kind::Token,
        replaceable: false,
    },
];

/// The file under `keys/` that records the last export (Unix seconds). Holds no key material.
pub const EXPORTED_AT: &str = "exported-at";

/// What a backup file says it is.
const BACKUP_FORMAT: &str = "locksmith-keys";
const BACKUP_VERSION: u64 = 1;

/// Why the key store could not be prepared. Names only.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The directory could not be made or read.
    Dir(PathBuf),
    /// A key file could not be written or read.
    File(PathBuf),
    /// A key file exists but does not hold a value of its kind (edited or truncated).
    Invalid(PathBuf),
    /// No random bytes.
    Random,
    /// `keys export` has no key file to back up.
    NothingToExport(PathBuf),
    /// `keys export` would replace a file that exists.
    BackupExists(PathBuf),
    /// `keys import` was given a file that is not a key backup (or holds an unknown or invalid key).
    NotABackup(PathBuf),
    /// `keys import` found keys already in place: it never overwrites them.
    KeysExist(PathBuf),
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dir(p) => write!(
                f,
                "the key directory {} could not be made or read",
                p.display()
            ),
            Self::File(p) => write!(
                f,
                "the key file {} could not be written or read",
                p.display()
            ),
            Self::Invalid(p) => write!(f, "the key file {} does not hold a valid key", p.display()),
            Self::Random => f.write_str("no random bytes for a new key"),
            Self::NothingToExport(p) => {
                write!(f, "there is no key file in {} to export", p.display())
            }
            Self::BackupExists(p) => write!(
                f,
                "{} already exists: choose a new file name (an export never replaces a file)",
                p.display()
            ),
            Self::NotABackup(p) => write!(
                f,
                "{} is not a Locksmith key backup, or holds an unknown or damaged key",
                p.display()
            ),
            Self::KeysExist(p) => write!(
                f,
                "{} already holds keys: an import only fills an empty key directory and never replaces a key",
                p.display()
            ),
        }
    }
}

/// The values read or made, by variable name. No `Debug`, `Display` or `Clone`.
#[derive(Default)]
pub struct KeyStore {
    values: HashMap<&'static str, Zeroizing<String>>,
    made: Vec<&'static str>,
}

impl KeyStore {
    /// The stored value of `var`, if the store has one.
    pub fn get(&self, var: &str) -> Option<String> {
        self.values.get(var).map(|v| v.as_str().to_owned())
    }

    /// The files made by this start (empty on every later start).
    pub fn made(&self) -> &[&'static str] {
        &self.made
    }
}

/// A lookup that answers from the environment first, then from `store`.
pub fn overlay(
    env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    store: KeyStore,
) -> impl Fn(&str) -> Option<String> + Send + Sync + 'static {
    move |k| {
        env(k)
            .filter(|v| !v.trim().is_empty())
            .or_else(|| store.get(k))
    }
}

/// Read every key under `<dir>/keys`, making the ones that are missing. A key whose variable `env` already answers is
/// neither read nor made.
pub fn prepare(dir: &Path, env: impl Fn(&str) -> Option<String>) -> Result<KeyStore, KeyError> {
    let keys = dir.join("keys");
    make_private_dir(dir)?;
    make_private_dir(&keys)?;
    let mut store = KeyStore::default();
    for key in KEYS {
        if key
            .vars
            .iter()
            .all(|v| env(v).is_some_and(|x| !x.trim().is_empty()))
        {
            continue;
        }
        let path = keys.join(key.file);
        let value = match read(&path, key)? {
            Some(v) => v,
            None => {
                let v = make(key.kind)?;
                if create_once(&keys, key.file, &v)? {
                    store.made.push(key.file);
                    v
                } else {
                    // Another process made it first: use its value.
                    read(&path, key)?.ok_or_else(|| KeyError::File(path.clone()))?
                }
            }
        };
        for var in key.vars {
            store.values.insert(var, value.clone());
        }
    }
    Ok(store)
}

fn make_private_dir(dir: &Path) -> Result<(), KeyError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|_| KeyError::Dir(dir.to_owned()))
}

fn make(kind: Kind) -> Result<Zeroizing<String>, KeyError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut bytes[..]).map_err(|_| KeyError::Random)?;
    Ok(Zeroizing::new(match kind {
        Kind::Seed32 => B64.encode(&bytes[..]),
        Kind::Token => URL_SAFE_NO_PAD.encode(&bytes[..]),
    }))
}

fn valid(value: &str, kind: Kind) -> bool {
    let decoded = match kind {
        Kind::Seed32 => B64.decode(value),
        Kind::Token => URL_SAFE_NO_PAD.decode(value),
    };
    decoded
        .map(|b| Zeroizing::new(b).len() == 32)
        .unwrap_or(false)
}

/// The file's value, `None` when there is no file yet.
fn read(path: &Path, key: &Key) -> Result<Option<Zeroizing<String>>, KeyError> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let s = Zeroizing::new(s);
            let v = Zeroizing::new(s.trim().to_owned());
            if key.accepts(&v) {
                Ok(Some(v))
            } else {
                Err(KeyError::Invalid(path.to_owned()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(KeyError::File(path.to_owned())),
    }
}

/// Write `value` to `dir/name` unless it exists. True when this call made it.
fn create_once(dir: &Path, name: &str, value: &str) -> Result<bool, KeyError> {
    let target = dir.join(name);
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|_| KeyError::Random)?;
    let tmp = dir.join(format!(".{name}.{}", URL_SAFE_NO_PAD.encode(suffix)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options.open(&tmp).and_then(|mut f| {
        f.write_all(value.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    });
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(KeyError::File(target));
    }
    let linked = std::fs::hard_link(&tmp, &target);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(_) => Err(KeyError::File(target)),
    }
}

/// True when `<dir>/keys` holds a key file and no export was ever recorded: `serve` then warns.
pub fn never_exported(dir: &Path) -> bool {
    let keys = dir.join("keys");
    !keys.join(EXPORTED_AT).exists() && KEYS.iter().any(|k| keys.join(k.file).is_file())
}

/// The one warning `serve` prints while the keys were never exported: the command to run. No key material.
pub fn never_exported_warning(dir: &Path) -> String {
    let backup = dir.join("keys-backup.json");
    format!(
        "the keys in {keys} have never been exported. Without them no secret can be opened after a lost volume. Run \
         `locksmith keys export {backup}` (with Docker Compose: `docker compose exec locksmith locksmith keys export \
         /data/keys-backup.json`), copy the file off this host to a safe place, then delete it here.",
        keys = dir.join("keys").display(),
        backup = backup.display(),
    )
}

/// Write every key file under `<dir>/keys` to a new file `to` (`0600`; an existing file is never replaced), and
/// record the time in `keys/exported-at`. Returns the names of the files exported.
pub fn export(dir: &Path, to: &Path) -> Result<Vec<&'static str>, KeyError> {
    let keys = dir.join("keys");
    let mut names = Vec::new();
    // Values are base64 (checked by `read`), so they go into the JSON text without escaping.
    let mut body = Zeroizing::new(String::new());
    for key in KEYS {
        let Some(value) = read(&keys.join(key.file), key)? else {
            continue;
        };
        body.push_str(if names.is_empty() { "\n" } else { ",\n" });
        body.push_str("    \"");
        body.push_str(key.file);
        body.push_str("\": \"");
        body.push_str(&value);
        body.push('"');
        names.push(key.file);
    }
    if names.is_empty() {
        return Err(KeyError::NothingToExport(keys));
    }
    let now = unix_now();
    let mut text = Zeroizing::new(format!(
        "{{\n  \"format\": \"{BACKUP_FORMAT}\",\n  \"version\": {BACKUP_VERSION},\n  \"exported_at\": {now},\n  \"keys\": {{"
    ));
    text.push_str(&body);
    text.push_str("\n  }\n}\n");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(to).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            KeyError::BackupExists(to.to_owned())
        } else {
            KeyError::File(to.to_owned())
        }
    })?;
    if file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = std::fs::remove_file(to);
        return Err(KeyError::File(to.to_owned()));
    }
    record_export(&keys, now)?;
    Ok(names)
}

/// Restore a backup made by [`export`] into `<dir>/keys`, which must hold no key yet. Every key is checked before
/// any is written. Records the import as an export (the backup exists). Returns the names of the files restored.
pub fn import(dir: &Path, from: &Path) -> Result<Vec<&'static str>, KeyError> {
    #[derive(serde::Deserialize)]
    struct Backup {
        format: String,
        version: u64,
        keys: std::collections::BTreeMap<String, Value>,
    }
    /// A key value, held only in a zeroizing string.
    struct Value(Zeroizing<String>);
    impl<'de> serde::Deserialize<'de> for Value {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
        }
    }

    let not_a_backup = || KeyError::NotABackup(from.to_owned());
    let raw = Zeroizing::new(std::fs::read(from).map_err(|_| KeyError::File(from.to_owned()))?);
    let backup: Backup = serde_json::from_slice(&raw).map_err(|_| not_a_backup())?;
    if backup.format != BACKUP_FORMAT || backup.version != BACKUP_VERSION || backup.keys.is_empty()
    {
        return Err(not_a_backup());
    }
    let mut restore = Vec::new();
    for (name, value) in &backup.keys {
        let key = KEYS
            .iter()
            .find(|k| k.file == name)
            .ok_or_else(not_a_backup)?;
        if !key.accepts(value.0.trim()) {
            return Err(not_a_backup());
        }
        restore.push((key.file, value.0.trim()));
    }
    let keys = dir.join("keys");
    make_private_dir(dir)?;
    make_private_dir(&keys)?;
    if KEYS.iter().any(|k| keys.join(k.file).exists()) {
        return Err(KeyError::KeysExist(keys));
    }
    let mut names = Vec::new();
    for (file, value) in restore {
        if !create_once(&keys, file, value)? {
            return Err(KeyError::KeysExist(keys));
        }
        names.push(file);
    }
    record_export(&keys, unix_now())?;
    Ok(names)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Replace `keys/exported-at` with `secs` (written aside, then renamed into place).
fn record_export(keys: &Path, secs: u64) -> Result<(), KeyError> {
    let target = keys.join(EXPORTED_AT);
    let tmp = keys.join(format!(".{EXPORTED_AT}.tmp"));
    std::fs::write(&tmp, format!("{secs}\n"))
        .and_then(|()| std::fs::rename(&tmp, &target))
        .map_err(|_| {
            let _ = std::fs::remove_file(&tmp);
            KeyError::File(target)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn makes_every_key_once_and_reads_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let first = prepare(dir.path(), no_env).unwrap();
        assert_eq!(first.made().len(), KEYS.len());
        for key in KEYS {
            let v = first.get(key.vars[0]).unwrap();
            assert!(key.accepts(&v), "{}", key.file);
        }
        let second = prepare(dir.path(), no_env).unwrap();
        assert!(second.made().is_empty());
        for key in KEYS {
            assert_eq!(
                first.get(key.vars[0]),
                second.get(key.vars[0]),
                "{}",
                key.file
            );
        }
        // Two different installs never share a key.
        let other = prepare(tempfile::tempdir().unwrap().path(), no_env).unwrap();
        assert_ne!(
            other.get("LOCKSMITH_LOCAL_KEK"),
            first.get("LOCKSMITH_LOCAL_KEK")
        );
        assert!(second.get("LOCKSMITH_GATEWAY_SERVICE_TOKEN").unwrap().len() >= 32);
    }

    #[cfg(unix)]
    #[test]
    fn files_and_directory_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path(), no_env).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("keys")), 0o700);
        for key in KEYS {
            assert_eq!(
                mode(&dir.path().join("keys").join(key.file)),
                0o600,
                "{}",
                key.file
            );
        }
        // No temporary file is left behind.
        let names: Vec<_> = std::fs::read_dir(dir.path().join("keys"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), KEYS.len());
    }

    #[test]
    fn the_environment_wins_and_then_no_file_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let env = |k: &str| (k == "LOCKSMITH_LOCAL_KEK").then(|| "from-env".to_owned());
        let store = prepare(dir.path(), env).unwrap();
        assert!(store.get("LOCKSMITH_LOCAL_KEK").is_none());
        assert!(!dir.path().join("keys/local-kek").exists());
        let lookup = overlay(env, store);
        assert_eq!(lookup("LOCKSMITH_LOCAL_KEK").as_deref(), Some("from-env"));
        assert!(lookup("LOCKSMITH_AGENT_SIGNING_KEY").is_some());
        assert_eq!(lookup("SOMETHING_ELSE"), None);
    }

    #[test]
    fn a_damaged_file_stops_the_start_instead_of_being_replaced() {
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path(), no_env).unwrap();
        let path = dir.path().join("keys/local-kek");
        std::fs::write(&path, "not a key").unwrap();
        assert_eq!(
            prepare(dir.path(), no_env).err(),
            Some(KeyError::Invalid(path.clone()))
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "not a key",
            "never overwritten"
        );
    }

    #[test]
    fn a_second_writer_keeps_the_first_value() {
        let dir = tempfile::tempdir().unwrap();
        assert!(create_once(dir.path(), "k", "first").unwrap());
        assert!(!create_once(dir.path(), "k", "second").unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("k")).unwrap(),
            "first\n"
        );
    }

    #[test]
    fn export_then_import_restores_every_key_into_a_new_volume() {
        let dir = tempfile::tempdir().unwrap();
        let first = prepare(dir.path(), no_env).unwrap();
        assert!(never_exported(dir.path()));
        let backup = dir.path().join("backup.json");
        let names = export(dir.path(), &backup).unwrap();
        assert_eq!(names.len(), KEYS.len());
        assert!(!never_exported(dir.path()));
        assert!(dir.path().join("keys").join(EXPORTED_AT).is_file());

        let other = tempfile::tempdir().unwrap();
        assert_eq!(import(other.path(), &backup).unwrap().len(), KEYS.len());
        assert!(!never_exported(other.path()), "an import is a backup");
        let restored = prepare(other.path(), no_env).unwrap();
        assert!(
            restored.made().is_empty(),
            "nothing new is made after an import"
        );
        for key in KEYS {
            assert_eq!(
                first.get(key.vars[0]),
                restored.get(key.vars[0]),
                "{}",
                key.file
            );
        }
    }

    #[cfg(unix)]
    /// While a key is being replaced its file holds two values: the start reads them, and a backup carries both.
    #[test]
    fn a_key_being_replaced_is_read_exported_and_imported() {
        for key in KEYS {
            let dir = tempfile::tempdir().unwrap();
            let old = prepare(dir.path(), no_env)
                .unwrap()
                .get(key.vars[0])
                .unwrap();
            let both = format!("{old},{}", *make(key.kind).unwrap());
            let path = dir.path().join("keys").join(key.file);
            std::fs::write(&path, format!("{both}\n")).unwrap();
            let read = prepare(dir.path(), no_env);
            if !key.replaceable {
                assert_eq!(read.err(), Some(KeyError::Invalid(path)));
                continue;
            }
            assert_eq!(read.unwrap().get(key.vars[0]).unwrap(), both);

            let backup = dir.path().join("backup.json");
            export(dir.path(), &backup).unwrap();
            let restored = tempfile::tempdir().unwrap();
            import(restored.path(), &backup).unwrap();
            let restored = prepare(restored.path(), no_env).unwrap();
            assert_eq!(restored.get(key.vars[0]).unwrap(), both);

            std::fs::write(&path, format!("{old},")).unwrap();
            assert_eq!(
                prepare(dir.path(), no_env).err(),
                Some(KeyError::Invalid(path))
            );
        }
    }

    #[test]
    fn the_backup_is_private_and_never_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path(), no_env).unwrap();
        let backup = dir.path().join("backup.json");
        export(dir.path(), &backup).unwrap();
        let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let before = std::fs::read(&backup).unwrap();
        assert_eq!(
            export(dir.path(), &backup),
            Err(KeyError::BackupExists(backup.clone()))
        );
        assert_eq!(std::fs::read(&backup).unwrap(), before);
    }

    #[test]
    fn import_never_overwrites_keys_and_rejects_what_is_not_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        prepare(dir.path(), no_env).unwrap();
        let backup = dir.path().join("backup.json");
        export(dir.path(), &backup).unwrap();

        // A volume that already has keys keeps them.
        let busy = tempfile::tempdir().unwrap();
        let mine = prepare(busy.path(), no_env).unwrap();
        assert_eq!(
            import(busy.path(), &backup),
            Err(KeyError::KeysExist(busy.path().join("keys")))
        );
        let after = prepare(busy.path(), no_env).unwrap();
        assert_eq!(
            mine.get("LOCKSMITH_LOCAL_KEK"),
            after.get("LOCKSMITH_LOCAL_KEK")
        );

        // Not a backup, an unknown key, or a damaged key: nothing is written.
        let empty = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.json");
        for text in [
            "not json",
            r#"{"format":"other","version":1,"keys":{}}"#,
            r#"{"format":"locksmith-keys","version":1,"keys":{"unknown":"AAAA"}}"#,
            r#"{"format":"locksmith-keys","version":1,"keys":{"local-kek":"short"}}"#,
        ] {
            std::fs::write(&bad, text).unwrap();
            assert_eq!(
                import(empty.path(), &bad),
                Err(KeyError::NotABackup(bad.clone()))
            );
        }
        assert!(!empty.path().join("keys/local-kek").exists());
    }

    #[test]
    fn errors_and_the_warning_hold_no_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let store = prepare(dir.path(), no_env).unwrap();
        let kek = store.get("LOCKSMITH_LOCAL_KEK").unwrap();
        let warning = never_exported_warning(dir.path());
        assert!(warning.contains("locksmith keys export"));
        assert!(warning.contains("off this host"));
        assert!(!warning.contains(&kek));
        let backup = dir.path().join("backup.json");
        export(dir.path(), &backup).unwrap();
        let err = export(dir.path(), &backup).unwrap_err().to_string();
        assert!(!err.contains(&kek));
        // The record of the export holds a time, not a key.
        let at = std::fs::read_to_string(dir.path().join("keys").join(EXPORTED_AT)).unwrap();
        assert!(at.trim().parse::<u64>().is_ok());
    }

    #[test]
    fn nothing_to_export_without_key_files() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            !never_exported(dir.path()),
            "no keys, nothing to warn about"
        );
        assert_eq!(
            export(dir.path(), &dir.path().join("b.json")),
            Err(KeyError::NothingToExport(dir.path().join("keys")))
        );
        assert!(!dir.path().join("b.json").exists());
    }
}
