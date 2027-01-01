//! Self-update against a local HTTP fixture: valid, tampered hash, bad signature, interrupted download.

use ls_update::{Channel, Error, Outcome, Source, Updater};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The requests a server got, headers included.
type Seen = Arc<Mutex<Vec<String>>>;

/// Serves `files`; for paths in `truncate`, advertises the full length but sends half and closes.
fn serve(files: HashMap<String, Vec<u8>>, truncate: Vec<String>) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            let mut req = [0u8; 2048];
            let n = s.read(&mut req).unwrap_or(0);
            let line = String::from_utf8_lossy(&req[..n]);
            log.lock().unwrap().push(line.to_string());
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .trim_start_matches('/')
                .to_string();
            match files.get(&path) {
                Some(body) => {
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let send = if truncate.contains(&path) {
                        &body[..body.len() / 2]
                    } else {
                        &body[..]
                    };
                    let _ = s.write_all(send);
                }
                None => {
                    let _ = s.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    (format!("http://{addr}"), seen)
}

struct Fixture {
    base: String,
    seen: Seen,
    pubkey: String,
    exe: PathBuf,
    _dir: PathBuf,
}

const NEW_BIN: &[u8] = b"#!/bin/sh\necho 'smith 9.9.9'\n";
const OLD_BIN: &[u8] = b"#!/bin/sh\necho 'smith 0.0.1'\n";

fn fixture(name: &str, tamper_hash: bool, bad_sig: bool, truncate: bool) -> Fixture {
    release_fixture(name, "9.9.9", tamper_hash, bad_sig, truncate)
}

fn release_fixture(
    name: &str,
    version: &str,
    tamper_hash: bool,
    bad_sig: bool,
    truncate: bool,
) -> Fixture {
    full_fixture(name, version, tamper_hash, bad_sig, truncate, None)
}

const NEW_DAEMON: &[u8] = b"daemon 9.9.9";
const NEW_MCP: &[u8] = b"mcp 9.9.9";
const OLD_DAEMON: &[u8] = b"daemon 0.0.1";

/// A release that also lists the companion binaries; `tamper_mcp` gives locksmith-mcp a wrong hash.
fn companion_fixture(name: &str, tamper_mcp: bool) -> Fixture {
    full_fixture(name, "9.9.9", false, false, false, Some(tamper_mcp))
}

fn full_fixture(
    name: &str,
    version: &str,
    tamper_hash: bool,
    bad_sig: bool,
    truncate: bool,
    companions: Option<bool>,
) -> Fixture {
    let kp =
        minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
    let hash = hex::encode(Sha256::digest(NEW_BIN));
    let files = match companions {
        None => String::new(),
        Some(tamper_mcp) => format!(
            r#","files":{{"locksmithd-test-target":{{"sha256":"{}"}},"locksmith-mcp-test-target":{{"sha256":"{}"}}}}"#,
            hex::encode(Sha256::digest(NEW_DAEMON)),
            if tamper_mcp {
                "00".repeat(32)
            } else {
                hex::encode(Sha256::digest(NEW_MCP))
            }
        ),
    };
    let manifest = format!(
        r#"{{"version":"{version}","targets":{{"test-target":{{"name":"smith-test","sha256":"{}"}}}}{files}}}"#,
        if tamper_hash { "00".repeat(32) } else { hash }
    );
    let signed: &[u8] = if bad_sig {
        b"{\"version\":\"9.9.9\",\"targets\":{}}"
    } else {
        manifest.as_bytes()
    };
    let sig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        std::io::Cursor::new(signed),
        None,
        None,
    )
    .unwrap();
    let mut files = HashMap::new();
    files.insert("manifest.json".into(), manifest.into_bytes());
    files.insert("manifest.json.minisig".into(), sig.to_string().into_bytes());
    files.insert("smith-test".into(), NEW_BIN.to_vec());
    files.insert("locksmithd-test-target".into(), NEW_DAEMON.to_vec());
    files.insert("locksmith-mcp-test-target".into(), NEW_MCP.to_vec());
    let (base, seen) = serve(
        files,
        if truncate {
            vec!["smith-test".into()]
        } else {
            vec![]
        },
    );

    let dir = std::env::temp_dir().join(format!("ls-update-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("smith");
    std::fs::write(&exe, OLD_BIN).unwrap();
    std::fs::write(dir.join("locksmithd"), OLD_DAEMON).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    Fixture {
        base,
        seen,
        pubkey: kp.pk.to_base64(),
        exe,
        _dir: dir,
    }
}

fn updater(f: &Fixture) -> Updater {
    Updater {
        source: Source::Http(f.base.clone()),
        pubkey_b64: f.pubkey.clone(),
        target: "test-target".into(),
        current: semver::Version::new(0, 0, 1),
        channel: Channel::Stable,
    }
}

/// Files beside `smith` other than the installed binaries.
fn leftovers(f: &Fixture) -> usize {
    std::fs::read_dir(f.exe.parent().unwrap())
        .unwrap()
        .filter(|e| {
            let n = e.as_ref().unwrap().file_name();
            !["smith", "locksmithd", "locksmith-mcp"].contains(&n.to_str().unwrap())
        })
        .count()
}

#[test]
fn check_reports_available_without_installing() {
    let f = fixture("check", false, false, false);
    let out = updater(&f).check().unwrap();
    assert_eq!(
        out,
        Outcome::Available {
            current: "0.0.1".into(),
            latest: "9.9.9".into()
        }
    );
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
}

#[test]
fn valid_update_replaces_binary() {
    let f = fixture("valid", false, false, false);
    let out = updater(&f).install(&f.exe).unwrap();
    assert_eq!(
        out,
        Outcome::Installed {
            from: "0.0.1".into(),
            to: "9.9.9".into()
        }
    );
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BIN);
    assert_eq!(leftovers(&f), 0);
}

#[test]
fn tampered_hash_keeps_old_binary() {
    let f = fixture("hash", true, false, false);
    let err = updater(&f).install(&f.exe).unwrap_err();
    assert!(matches!(err, Error::HashMismatch { .. }), "{err}");
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
    assert_eq!(leftovers(&f), 0);
}

#[test]
fn bad_signature_is_rejected() {
    let f = fixture("sig", false, true, false);
    let err = updater(&f).install(&f.exe).unwrap_err();
    assert!(matches!(err, Error::BadSignature), "{err}");
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
}

#[test]
fn interrupted_download_keeps_old_binary() {
    let f = fixture("cut", false, false, true);
    assert!(updater(&f).install(&f.exe).is_err());
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
    assert_eq!(leftovers(&f), 0);
}

#[test]
fn embedded_pubkey_parses() {
    assert!(minisign_verify::PublicKey::from_base64(ls_update::EMBEDDED_PUBKEY.trim()).is_ok());
}

#[test]
fn stable_channel_ignores_a_beta() {
    let f = release_fixture("stable-beta", "9.9.9-beta.1", false, false, false);
    let out = updater(&f).install(&f.exe).unwrap();
    assert!(matches!(out, Outcome::UpToDate { .. }), "{out:?}");
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
}

#[test]
fn beta_channel_takes_a_beta() {
    let f = release_fixture("beta-beta", "9.9.9-beta.1", false, false, false);
    let u = Updater {
        channel: Channel::Beta,
        ..updater(&f)
    };
    assert!(matches!(u.check().unwrap(), Outcome::Available { .. }));
}

#[test]
fn update_replaces_the_companion_binaries_too() {
    let f = companion_fixture("companions", false);
    updater(&f).install(&f.exe).unwrap();
    let dir = f.exe.parent().unwrap();
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BIN);
    assert_eq!(std::fs::read(dir.join("locksmithd")).unwrap(), NEW_DAEMON);
    // Installed even where it was missing: smith needs it.
    assert_eq!(std::fs::read(dir.join("locksmith-mcp")).unwrap(), NEW_MCP);
    assert_eq!(leftovers(&f), 0);
}

#[test]
fn a_bad_companion_replaces_nothing() {
    let f = companion_fixture("bad-companion", true);
    let err = updater(&f).install(&f.exe).unwrap_err();
    assert!(matches!(err, Error::HashMismatch { .. }), "{err}");
    let dir = f.exe.parent().unwrap();
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
    assert_eq!(std::fs::read(dir.join("locksmithd")).unwrap(), OLD_DAEMON);
    assert!(!dir.join("locksmith-mcp").exists());
    assert_eq!(leftovers(&f), 0);
}

#[test]
fn a_release_without_companions_updates_smith_alone() {
    let f = fixture("no-companions", false, false, false);
    updater(&f).install(&f.exe).unwrap();
    let dir = f.exe.parent().unwrap();
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BIN);
    assert_eq!(std::fs::read(dir.join("locksmithd")).unwrap(), OLD_DAEMON);
}

/// A stand-in for the GitHub API with one release, `tag`. Its assets redirect to `storage`, as GitHub's do.
fn github(status: &'static str, tag: &str, storage: &str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let asset =
        |name: &str| serde_json::json!({ "name": name, "url": format!("{api}/assets/{name}") });
    let releases = serde_json::json!([{
        "tag_name": tag, "draft": false,
        "assets": [asset("manifest.json"), asset("manifest.json.minisig"), asset("smith-test")],
    }])
    .to_string();
    let seen = Seen::default();
    let (log, storage) = (seen.clone(), storage.to_string());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut s = stream.unwrap();
            let mut req = [0u8; 2048];
            let n = s.read(&mut req).unwrap_or(0);
            let req = String::from_utf8_lossy(&req[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            log.lock().unwrap().push(req);
            let (status, location, body) = match path.strip_prefix("/assets/") {
                Some(name) => ("302 Found", format!("Location: {storage}/{name}\r\n"), ""),
                None if path == "/repos/acme/app/releases?per_page=100" => {
                    (status, String::new(), releases.as_str())
                }
                None => ("404 Not Found", String::new(), ""),
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (api, seen)
}

fn from_github(f: &Fixture, api: &str, token: Option<&str>) -> Updater {
    Updater {
        source: Source::GitHub {
            api: api.into(),
            repo: "acme/app".into(),
            token: token.map(Into::into),
        },
        ..updater(f)
    }
}

#[test]
fn a_github_release_installs_and_its_token_stays_with_github() {
    let f = fixture("github", false, false, false);
    let (api, asked) = github("200 OK", "v9.9.9", &f.base);
    from_github(&f, &api, Some("tok-1"))
        .install(&f.exe)
        .unwrap();
    assert_eq!(std::fs::read(&f.exe).unwrap(), NEW_BIN);

    let sends = |r: &String| r.to_lowercase().contains("authorization: bearer tok-1");
    assert!(asked.lock().unwrap().iter().all(sends));
    let stored = f.seen.lock().unwrap();
    assert_eq!(stored.len(), 3);
    assert!(!stored.iter().any(sends));
}

#[test]
fn a_github_release_that_cannot_be_read_keeps_the_old_binary() {
    let f = fixture("github-refused", false, false, false);
    let error = |status, tag, channel| {
        let (api, _) = github(status, tag, &f.base);
        let mut u = from_github(&f, &api, None);
        u.channel = channel;
        u.install(&f.exe).unwrap_err().to_string()
    };
    let e = error("403 Forbidden", "v9.9.9", Channel::Stable);
    assert!(e.contains("export GH_TOKEN"), "{e}");
    // Only a beta is out, and this install takes none.
    let e = error("200 OK", "v9.9.9-beta.1", Channel::Stable);
    assert!(e.contains("no published release"), "{e}");
    assert_eq!(std::fs::read(&f.exe).unwrap(), OLD_BIN);
}
