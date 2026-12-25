//! Keys read from, and written for, the real `ssh-keygen`.

use std::path::Path;
use std::process::Command;

use ls_ssh::{KeyError, PrivateKey, PublicKey};
use zeroize::Zeroizing;

fn keygen(args: &[&str]) -> String {
    let out = Command::new("ssh-keygen").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn make(dir: &Path, kind: &[&str], passphrase: &str) -> (Vec<u8>, String) {
    let file = dir.join(kind.join("-"));
    let path = file.to_str().unwrap();
    let mut args = vec!["-q", "-N", passphrase, "-C", "deploy key", "-f", path, "-t"];
    args.extend(kind);
    keygen(&args);
    (
        std::fs::read(&file).unwrap(),
        std::fs::read_to_string(file.with_extension("pub")).unwrap(),
    )
}

#[test]
fn a_key_from_ssh_keygen_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let (private, public) = make(dir.path(), &["ed25519"], "");
    let key = PrivateKey::from_openssh(&private).unwrap();
    assert_eq!(key.public(), PublicKey::parse(&public).unwrap());
}

#[test]
fn a_key_that_cannot_be_used_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let (locked, _) = make(dir.path(), &["ed25519"], "a passphrase");
    assert_eq!(
        PrivateKey::from_openssh(&locked).err(),
        Some(KeyError::Passphrase)
    );
    let (other, public) = make(dir.path(), &["ecdsa"], "");
    assert_eq!(
        PrivateKey::from_openssh(&other).err(),
        Some(KeyError::Unsupported)
    );
    assert_eq!(
        PublicKey::parse(&public).unwrap().kind(),
        "ecdsa-sha2-nistp256"
    );
    for not_a_key in [&b""[..], b"\xff", public.as_bytes(), &[b'a'; 20_000]] {
        assert_eq!(
            PrivateKey::from_openssh(not_a_key).err(),
            Some(KeyError::Malformed)
        );
    }
}

#[test]
fn ssh_keygen_reads_a_key_made_here() {
    let dir = tempfile::tempdir().unwrap();
    // Comments of every length up to a block, so every padding is written.
    for n in 0..9usize {
        let key = PrivateKey::from_seed(&Zeroizing::new([7; 32]));
        let file = dir.path().join(format!("made-{n}"));
        std::fs::write(&file, key.to_openssh(&"c".repeat(n), 1234).as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let path = file.to_str().unwrap();
        let theirs = keygen(&["-y", "-f", path]);
        assert_eq!(PublicKey::parse(&theirs).unwrap(), key.public());
        let shown = keygen(&["-l", "-f", path]);
        assert!(shown.contains(&key.public().fingerprint()), "{shown}");
        let again = PrivateKey::from_openssh(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(again.public(), key.public());
    }
}

#[test]
fn a_damaged_private_key_is_refused() {
    let whole = PrivateKey::from_seed(&Zeroizing::new([7; 32])).to_openssh("", 1);
    let lines: Vec<&str> = whole.lines().collect();
    for drop in 1..lines.len() {
        let mut kept = lines.clone();
        kept.remove(drop);
        assert!(PrivateKey::from_openssh(kept.join("\n").as_bytes()).is_err());
    }
}

#[test]
fn public_keys_of_other_kinds_or_sizes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, small) = make(dir.path(), &["rsa", "-b", "1024"], "");
    let (_, rsa) = make(dir.path(), &["rsa", "-b", "3072"], "");
    let (_, p384) = make(dir.path(), &["ecdsa", "-b", "384"], "");
    let rsa = PublicKey::parse(&rsa).unwrap();
    assert_eq!(rsa.kind(), "ssh-rsa");
    assert_eq!(PublicKey::parse(&rsa.to_string()).unwrap(), rsa);
    let mislabelled = rsa.to_string().replace("ssh-rsa", "ssh-ed25519");
    let long = format!("ssh-rsa {}", "A".repeat(5000));
    for line in [
        &small,
        &p384,
        &mislabelled,
        &long,
        "ssh-ed25519",
        "ssh-ed25519 ?",
        "",
    ] {
        assert!(PublicKey::parse(line).is_err(), "{line}");
    }
}

#[test]
fn errors_name_no_part_of_a_key() {
    assert_eq!(
        KeyError::Malformed.to_string(),
        "not an OpenSSH private key"
    );
    assert_eq!(
        KeyError::Passphrase.to_string(),
        "the private key has a passphrase"
    );
    assert_eq!(
        KeyError::Unsupported.to_string(),
        "the private key is not Ed25519"
    );
    assert_eq!(ls_ssh::Malformed.to_string(), "malformed SSH data");
}
