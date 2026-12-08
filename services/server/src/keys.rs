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
//! No value is ever logged; errors name the file, never its content.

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
}

/// Every value a self-hosted install makes. The variable names are the services' own (see each crate's `config`).
const KEYS: &[Key] = &[
    // Wraps every data key (API and core wrap, the gateway unwraps).
    Key {
        file: "local-kek",
        vars: &["LOCKSMITH_LOCAL_KEK"],
        kind: Kind::Seed32,
    },
    // Signs agent tokens (the core in this process falls back to the API's variable).
    Key {
        file: "agent-signing-key",
        vars: &["LOCKSMITH_AGENT_SIGNING_KEY"],
        kind: Kind::Seed32,
    },
    // Signs each environment's seal key; its public half is the console's pinned verifying key.
    Key {
        file: "seal-signing-key",
        vars: &["LOCKSMITH_CORE_SEAL_SIGNING_KEY"],
        kind: Kind::Seed32,
    },
    // Signs audit checkpoints: Ed25519 and ML-DSA-65 (post-quantum).
    Key {
        file: "checkpoint-ed25519",
        vars: &["LOCKSMITH_LOCAL_CHECKPOINT_KEY"],
        kind: Kind::Seed32,
    },
    Key {
        file: "checkpoint-ml-dsa",
        vars: &["LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED"],
        kind: Kind::Seed32,
    },
    // The gateway presents it to the API's internal routes; both read it.
    Key {
        file: "gateway-service-token",
        vars: &["LOCKSMITH_GATEWAY_SERVICE_TOKEN"],
        kind: Kind::Token,
    },
    // The request role's database password, set at each start when DATABASE_URL is not given ([`crate::app_role`]).
    Key {
        file: "db-app-password",
        vars: &[crate::app_role::ENV_APP_DB_PASSWORD],
        kind: Kind::Token,
    },
];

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
        let value = match read(&path, key.kind)? {
            Some(v) => v,
            None => {
                let v = make(key.kind)?;
                if create_once(&keys, key.file, &v)? {
                    store.made.push(key.file);
                    v
                } else {
                    // Another process made it first: use its value.
                    read(&path, key.kind)?.ok_or_else(|| KeyError::File(path.clone()))?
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
    getrandom::getrandom(&mut bytes[..]).map_err(|_| KeyError::Random)?;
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
fn read(path: &Path, kind: Kind) -> Result<Option<Zeroizing<String>>, KeyError> {
    match std::fs::read_to_string(path) {
        Ok(s) => {
            let s = Zeroizing::new(s);
            let v = Zeroizing::new(s.trim().to_owned());
            if valid(&v, kind) {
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
    getrandom::getrandom(&mut suffix).map_err(|_| KeyError::Random)?;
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
            assert!(valid(&v, key.kind), "{}", key.file);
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
}
