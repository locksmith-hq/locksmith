//! Scans of a made-up home folder, and moves to a server on this computer.

use super::blocks::{Blocked, Now};
use super::*;
use crate::session::tests::Server;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_envelope::{
    Binding, DataKey, Header, KeyId, Purpose, SealKeySigner, SealPrivateKey, SecretKey32,
    open_dek_hpke, open_version, seal_key_message,
};
use std::sync::atomic::{AtomicU32, Ordering};

/// A home folder that is deleted at the end.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ls-findings-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }
    fn write(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.0.join(path)).unwrap()
    }
    fn scan(&self) -> Scan {
        let mut s = Scan::default();
        s.run(&self.0);
        s
    }
    fn found(&self) -> Vec<(String, usize)> {
        let report = self.scan().report(&self.0);
        report
            .findings
            .into_iter()
            .map(|f| (f.file, f.lines[0]))
            .collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// Built at run time, so a scanner of this repository finds no key in it.
fn stripe() -> String {
    format!("sk_{}_{}", "live", "9aZ3kQ7mLw2Rb4XcV8tY1pNd")
}

#[test]
fn keys_are_found_where_they_are_kept_and_nowhere_else() {
    let home = Home::new();
    let line = format!("A=1\nSTRIPE_SECRET_KEY={}\n", stripe());
    for path in [
        ".zshrc",
        ".aws/credentials",
        "code/shop/.env",
        "code/shop/.cursor/mcp.json",
        "code/shop/infra/prod.tfvars",
    ] {
        home.write(path, &line);
    }
    for path in [
        "code/shop/.env.example",
        "code/shop/src/main.rs",
        "code/shop/node_modules/x/.env",
        ".cache/x/.env",
        "Library/x/.env",
        ".claude/projects/chat.jsonl",
    ] {
        home.write(path, &line);
    }
    let found = home.found();
    let files: Vec<_> = found.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(
        files,
        [
            "~/.aws/credentials",
            "~/.zshrc",
            "~/code/shop/.cursor/mcp.json",
            "~/code/shop/.env",
            "~/code/shop/infra/prod.tfvars",
        ]
    );
    assert!(found.iter().all(|(_, line)| *line == 2));
}

#[test]
fn a_file_the_recorder_does_not_watch_is_told_from_one_that_nobody_read() {
    let home = Home::new();
    let line = format!("STRIPE_SECRET_KEY={}\n", stripe());
    home.write(".aws/credentials", &line);
    home.write(".zshrc", &line);
    home.write("shop/.env", &line);
    let report = home.scan().report(&home.0);
    let watched: Vec<_> = (report.findings.iter())
        .map(|f| (f.file.as_str(), f.watched))
        .collect();
    assert_eq!(
        watched,
        [
            ("~/.aws/credentials", Watched::NotSignIn),
            ("~/.zshrc", Watched::No),
            ("~/shop/.env", Watched::Yes)
        ]
    );
}

#[test]
fn samples_ignored_places_and_binaries_are_left_alone() {
    let home = Home::new();
    let line = format!("K={}\n", stripe());
    home.write("a/.env", "K=sk_live_your_key_goes_here_1234\n");
    home.write("b/.git/HEAD", "");
    home.write("b/.locksmithignore", "local/\n");
    home.write("b/local/.env", &line);
    home.write("c/.env", &format!("\0{line}"));
    assert_eq!(home.found(), []);
    home.write("b/.env", &line);
    let report = home.scan().report(&home.0);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].repository.as_deref(), Some("b"));
}

#[test]
fn a_finding_says_how_sure_it_is_and_the_line_that_hides_it() {
    let home = Home::new();
    home.write("a/.git/HEAD", "");
    let password = format!("DB_PASSWORD={}{}\n", "vR8#kP2m", "Zq7!wT4x");
    home.write("a/web/.env", &format!("K={}\n{password}", stripe()));
    home.write("my code/.env", &format!("K={}\n", stripe()));
    let mut found = home.scan().report(&home.0).findings;
    assert_eq!(found.len(), 3);
    // A pattern ends at a space, so no line can name this file.
    assert!(found.pop().unwrap().ignore.is_none());
    assert_eq!([found[0].sure, found[1].sure], [true, false]);
    assert!(found.iter().all(|f| f.modified.is_some()));
    for left in [1, 0] {
        let hide = found.pop().unwrap().ignore.unwrap();
        assert_eq!(hide.file, "~/a/.locksmithignore");
        assert!(hide.line.starts_with("/web/.env "), "{}", hide.line);
        let ignore = home.0.join("a/.locksmithignore");
        let old = std::fs::read_to_string(&ignore).unwrap_or_default();
        std::fs::write(&ignore, format!("{old}{}\n", hide.line)).unwrap();
        assert_eq!(home.found().len(), left + 1);
    }
}

#[cfg(unix)]
#[test]
fn a_linked_profile_is_read_once_at_its_real_place() {
    let home = Home::new();
    home.write("dotfiles/zshrc", &format!("export K={}\n", stripe()));
    std::os::unix::fs::symlink(home.0.join("dotfiles/zshrc"), home.0.join(".zshrc")).unwrap();
    assert_eq!(home.found(), [("~/dotfiles/zshrc".to_owned(), 1)]);
}

#[test]
fn the_window_never_gets_the_key() {
    let home = Home::new();
    let key = stripe();
    home.write("a/.env", &format!("K={key} # was {key}\n"));
    home.write("a/.mcp.json", &format!("{{\"apiKey\": \"{key}\"}}"));
    home.write("a/b.env", &format!("{key}\n"));
    let json = serde_json::to_string(&home.scan().report(&home.0)).unwrap();
    assert!(json.contains("K=••••"), "{json}");
    assert!(!json.contains(&key[8..]), "{json}");
}

#[test]
fn the_lines_around_a_key_are_of_its_file_as_it_is_now() {
    let (home, text) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let json = serde_json::to_string(&scan.around(id).unwrap()).unwrap();
    assert!(json.contains("\"key\""), "{json}");
    assert!(!json.contains(&stripe()[8..]), "{json}");
    home.write("shop/.env", &format!("NEW=1\n{text}"));
    let e = scan.around(id).unwrap_err();
    assert!(e.message.contains("changed since the scan"));
    assert!(scan.around(id).is_ok(), "it was read again");
    assert!(scan.around(999).is_err());
}

const ENVIRONMENT: &str = "/v1/projects/prj_1/environments/env_1";
const IDS: [[u8; 16]; 4] = [[1; 16], [2; 16], [3; 16], [9; 16]];

/// A server that takes sealed keys, and the private key that opens them.
fn workspace() -> (Server, SealPrivateKey) {
    let server = Server::start();
    let signer = SealKeySigner::from_seed(SecretKey32::from_bytes([7; 32]));
    let private = SealPrivateKey::generate().unwrap();
    let [org, env, secret, key] = IDS;
    let public = private.public_key();
    let signature = signer.sign(&seal_key_message(&org, &env, &KeyId(key), &public));
    let r = |b: [u8; 16]| URL_SAFE_NO_PAD.encode(b);
    let config = serde_json::json!({ "sealVerifyingKey": STANDARD.encode(signer.verifying_key()) });
    server.answer("/config.json", &[(200, &config.to_string())]);
    let seal_key = serde_json::json!({
        "key_ref": r(key), "org_ref": r(org), "environment_id": "env_1", "environment_ref": r(env),
        "signing_key_id": "x", "public_key": STANDARD.encode(public.to_bytes()),
        "signature": STANDARD.encode(signature),
    });
    server.answer(
        &format!("{ENVIRONMENT}/seal-key"),
        &[(200, &seal_key.to_string())],
    );
    let made = serde_json::json!({ "id": "sec_1", "seal_ref": r(secret) }).to_string();
    server.answer(&format!("{ENVIRONMENT}/secrets"), &[(201, &made)]);
    server.answer(&format!("{ENVIRONMENT}/secrets/sec_1"), &[(204, "")]);
    (server, private)
}

fn versions() -> String {
    format!("{ENVIRONMENT}/secrets/sec_1/sealed-versions")
}

fn target(name: &str) -> Target {
    Target {
        project: "prj_1".into(),
        environment: "env_1".into(),
        name: name.into(),
    }
}

fn open(private: &SealPrivateKey, request: &str) -> Vec<u8> {
    let body: serde_json::Value =
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap();
    let blob = |k: &str| STANDARD.decode(body[k].as_str().unwrap()).unwrap();
    let payload = Binding {
        org_id: IDS[0],
        secret_id: IDS[2],
        version: 1,
        purpose: Purpose::SecretPayload,
    };
    let wrap = Binding {
        purpose: Purpose::DekWrap,
        ..payload
    };
    let dek = open_dek_hpke(private, &wrap, &blob("wrapped_dek")).unwrap();
    let sealed = blob("ciphertext");
    let dek = DataKey::from_parts(Header::parse(&sealed).unwrap().key_id, dek);
    open_version(&dek, &payload, &sealed)
        .unwrap()
        .expose()
        .to_vec()
}

/// A home with one key on line 2 of `.env`, between two other lines.
fn one_key() -> (Home, String) {
    let home = Home::new();
    let text = format!("A=1\nSTRIPE={}\nB=2\n", stripe());
    home.write("shop/.env", &text);
    (home, text)
}

#[test]
fn a_moved_key_is_sealed_for_the_workspace_and_gone_from_the_file() {
    let (server, private) = workspace();
    server.answer(&versions(), &[(201, "{}")]);
    let (home, _) = one_key();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(0o640);
        std::fs::set_permissions(home.0.join("shop/.env"), mode).unwrap();
    }
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let outcome = scan
        .move_key(&server.signed_in(), id, &target("STRIPE"))
        .unwrap();
    assert_eq!(outcome, Outcome::Moved);
    assert_eq!(home.read("shop/.env"), "A=1\nB=2\n");
    assert!(scan.findings.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(home.0.join("shop/.env"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o640);
    }
    assert_eq!(std::fs::read_dir(home.0.join("shop")).unwrap().count(), 1);

    let sent = server.last(&versions());
    assert_eq!(open(&private, &sent), stripe().as_bytes());
    assert!(sent.contains(r#""service":"stripe""#));
    let made = server.last(&format!("{ENVIRONMENT}/secrets"));
    assert!(made.ends_with(r#"{"name":"STRIPE"}"#), "{made}");
    for request in [sent, made] {
        assert!(!request.contains(&stripe()));
    }
}

#[test]
fn a_console_apart_from_its_api_proves_the_key_and_never_gets_the_token() {
    let (api, private) = workspace();
    api.answer("/config.json", &[(404, "")]);
    api.answer(&versions(), &[(201, "{}")]);
    let console = Server::start();
    let signer = SealKeySigner::from_seed(SecretKey32::from_bytes([7; 32]));
    let session = console.signed_in_for(&api, &STANDARD.encode(signer.verifying_key()));
    let (home, _) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let outcome = scan.move_key(&session, id, &target("STRIPE")).unwrap();
    assert_eq!(outcome, Outcome::Moved);
    assert_eq!(open(&private, &api.last(&versions())), stripe().as_bytes());
    let asked = console.last("/config.json").to_lowercase();
    assert!(asked.starts_with("get /config.json"));
    assert!(!asked.contains("authorization"), "{asked}");
}

#[test]
fn a_key_that_waits_for_approval_stays_in_the_file() {
    let (server, _) = workspace();
    let waits = r#"{"type":"https://x/problems/approval-required","change_id":"chg_1"}"#;
    server.answer(&versions(), &[(403, waits)]);
    let (home, text) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let outcome = scan
        .move_key(&server.signed_in(), id, &target("STRIPE"))
        .unwrap();
    assert_eq!(outcome, Outcome::WaitsForApproval);
    assert_eq!(home.read("shop/.env"), text);
    assert_eq!(server.last(&format!("{ENVIRONMENT}/secrets/sec_1")), "");
}

#[test]
fn a_refused_key_changes_neither_the_file_nor_the_workspace() {
    let taken = format!("{ENVIRONMENT}/secrets");
    let (home, text) = one_key();
    for (path, status, says) in [
        (taken.clone(), 409, "STRIPE already exists"),
        (taken, 403, "You may not add secrets"),
        (format!("{ENVIRONMENT}/seal-key"), 404, "no longer there"),
        (versions(), 423, "hold"),
        (versions(), 409, "try again"),
        (versions(), 500, "could not save"),
    ] {
        let (server, _) = workspace();
        server.answer(&path, &[(status, r#"{"detail":"from the server"}"#)]);
        let mut scan = home.scan();
        let id = scan.findings[0].id;
        let e = scan
            .move_key(&server.signed_in(), id, &target("STRIPE"))
            .unwrap_err();
        assert!(e.message.contains(says), "{status}: {}", e.message);
        assert!(!e.message.contains("from the server"));
        assert_eq!(home.read("shop/.env"), text);
        assert_eq!(scan.findings.len(), 1);
        // The empty secret made for it is deleted again.
        let undone = server.last(&format!("{ENVIRONMENT}/secrets/sec_1"));
        assert_eq!(undone.starts_with("DELETE"), path == versions(), "{status}");
    }
}

#[test]
fn an_empty_secret_that_could_not_be_deleted_is_named() {
    let (server, _) = workspace();
    server.answer(&versions(), &[(500, "")]);
    server.answer(&format!("{ENVIRONMENT}/secrets/sec_1"), &[(500, "")]);
    let (home, _) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let e = scan
        .move_key(&server.signed_in(), id, &target("STRIPE"))
        .unwrap_err();
    assert!(
        e.message.contains("A secret named STRIPE may be left"),
        "{}",
        e.message
    );
}

#[test]
fn nothing_is_sent_to_a_key_the_server_cannot_prove() {
    let (home, text) = one_key();
    let other = SealKeySigner::from_seed(SecretKey32::from_bytes([8; 32])).verifying_key();
    let other = format!(r#"{{"sealVerifyingKey":"{}"}}"#, STANDARD.encode(other));
    for (config, says) in [
        (other.as_str(), "could not be verified"),
        ("{}", "cannot take keys"),
    ] {
        let (server, _) = workspace();
        server.answer("/config.json", &[(200, config)]);
        let mut scan = home.scan();
        let id = scan.findings[0].id;
        let e = scan
            .move_key(&server.signed_in(), id, &target("STRIPE"))
            .unwrap_err();
        assert!(e.message.contains(says), "{}", e.message);
        assert_eq!(server.last(&versions()), "");
        assert_eq!(home.read("shop/.env"), text);
    }
}

#[test]
fn a_name_or_a_place_that_is_none_sends_nothing() {
    let (server, _) = workspace();
    let (home, _) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let session = server.signed_in();
    let odd = Target {
        project: "prj_1/../x".into(),
        ..target("OK")
    };
    for to in [target(""), target("lower"), target("A B"), odd] {
        let e = scan.move_key(&session, id, &to).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest);
    }
    assert_eq!(server.last(&format!("{ENVIRONMENT}/secrets")), "");
}

#[test]
fn a_file_changed_since_the_scan_is_read_again_and_not_touched() {
    let (server, _) = workspace();
    let (home, text) = one_key();
    let mut scan = home.scan();
    let id = scan.findings[0].id;
    let new = format!("NEW=1\n{text}");
    home.write("shop/.env", &new);
    let e = scan
        .move_key(&server.signed_in(), id, &target("STRIPE"))
        .unwrap_err();
    assert!(e.message.contains("changed since the scan"));
    assert_eq!(home.read("shop/.env"), new);
    assert_eq!(scan.findings[0].key.spots[0].line, 3);
    assert_eq!(scan.findings[0].id, id, "it is the same key");
}

#[test]
fn a_key_that_cannot_be_moved_is_removed_and_the_rest_of_the_file_stays() {
    let home = Home::new();
    let edge = |s: &str| format!("-----{s} RSA {}-----", "PRIVATE KEY");
    let body = "MIIEowIBAAKCAQEA0Zt7kQ2mLw9Rb4XcV8tY1pNd3sF6gH5j\n".repeat(3);
    let pem = format!("before\n{}\n{body}{}\nafter\n", edge("BEGIN"), edge("END"));
    home.write("a/dev.pem", &pem);
    home.write("a/.env", &format!("STRIPE={}\n", stripe()));
    let mut scan = home.scan();
    let shown = scan.report(&home.0).findings;
    assert_eq!([shown[0].removes, shown[1].removes], [Some(1), Some(5)]);
    assert!(shown[1].change.is_none());
    let json = serde_json::to_string(&shown).unwrap();
    assert!(!json.contains("MIIE"), "{json}");

    let (server, _) = workspace();
    let e = scan
        .move_key(&server.signed_in(), shown[1].id, &target("K"))
        .unwrap_err();
    assert!(e.message.contains("cannot be moved"), "{}", e.message);

    home.write("a/dev.pem", &format!("new\n{pem}"));
    let kept = scan.remove_keys(&[shown[1].id], &home.0);
    assert_eq!(kept[0].file.as_deref(), Some("~/a/dev.pem"));
    assert!(kept[0].why.contains("changed since the scan"));
    assert_eq!(home.read("a/dev.pem"), format!("new\n{pem}"));

    let id = scan.findings[1].id;
    assert!(scan.remove_keys(&[id], &home.0).is_empty());
    assert_eq!(home.read("a/dev.pem"), "new\nbefore\nafter\n");
    assert_eq!(scan.findings.len(), 1);
}

#[test]
fn many_keys_go_at_once_and_a_file_that_changed_keeps_all_of_its_own() {
    let home = Home::new();
    let [k1, k2, k3] = [1, 2, 3].map(|n| format!("sk_{}_{n}{}", "live", "aZ3kQ7mLw2Rb4XcV8tY1pNd"));
    home.write("a/.env", &format!("A=1\nX={k1}\nB=2\nY={k2}\nZ={k3}\n"));
    home.write("b/.env", &format!("X={k1}\nY={k2}\n"));
    let json = format!(r#"{{"api_key": "{k1}", "args": ["--key", "{k2}"], "n": 1}}"#);
    home.write("c/.mcp.json", &json);
    home.write("d/.env", &format!("STAYS={k1}\n"));
    let mut scan = home.scan();
    let of = |scan: &Scan, file: &str| -> Vec<u64> {
        let all = scan.report(&home.0).findings;
        let its = all.iter().filter(|f| f.file == file);
        its.map(|f| f.id).collect()
    };
    let (a, b) = (of(&scan, "~/a/.env"), of(&scan, "~/b/.env"));
    let c = of(&scan, "~/c/.mcp.json");
    assert_eq!([a.len(), b.len(), c.len()], [3, 2, 2]);
    // Only the second key of this file moved to another line.
    let changed = format!("X={k1}\nNEW=1\nY={k2}\n");
    home.write("b/.env", &changed);

    // In no order, one twice, and one of an older scan.
    let ids = [a[2], c[1], b[0], a[0], b[1], c[0], a[0], 999];
    let kept = scan.remove_keys(&ids, &home.0);
    assert_eq!(home.read("a/.env"), "A=1\nB=2\nY=".to_owned() + &k2 + "\n");
    assert_eq!(home.read("b/.env"), changed);
    assert_eq!(
        home.read("c/.mcp.json"),
        r#"{"api_key": "", "args": ["--key", ""], "n": 1}"#
    );
    let files: Vec<_> = kept.iter().map(|k| k.file.as_deref()).collect();
    assert_eq!(files, [Some("~/b/.env"), None]);
    assert!(
        kept.iter()
            .all(|k| k.why.contains("changed since the scan"))
    );
    // What is left can be removed with its new numbers.
    assert_eq!(scan.findings.len(), 4);
    let rest = of(&scan, "~/b/.env");
    assert!(scan.remove_keys(&rest, &home.0).is_empty());
    assert_eq!(home.read("b/.env"), "NEW=1\n");
}

#[test]
fn cuts_that_overlap_take_out_their_text_once() {
    let home = Home::new();
    home.write("a", "0123456789");
    remove(
        &home.0.join("a"),
        b"0123456789",
        vec![6..8, 1..5, 2..3, 4..6],
    )
    .unwrap();
    assert_eq!(home.read("a"), "089");
}

#[test]
fn only_the_file_of_a_finding_can_be_opened_and_only_while_it_is_there() {
    let (home, _) = one_key();
    let scan = home.scan();
    let id = scan.findings[0].id;
    let path = home.0.join("shop/.env");
    assert_eq!(scan.file(id).unwrap(), path);
    assert_eq!(scan.file(id + 1).unwrap_err().kind, Kind::BadRequest);
    std::fs::remove_file(&path).unwrap();
    let e = scan.file(id).unwrap_err();
    assert!(e.message.contains("no longer there"), "{}", e.message);
}

#[test]
fn a_file_written_during_the_move_keeps_what_was_written() {
    let (home, text) = one_key();
    let path = home.0.join("shop/.env");
    assert!(remove(&path, b"something else", vec![Range { start: 0, end: 1 }]).is_err());
    assert_eq!(home.read("shop/.env"), text);
    assert_eq!(std::fs::read_dir(home.0.join("shop")).unwrap().count(), 1);
}

#[test]
fn a_scan_is_kept_for_half_a_day() {
    let home = Home::new();
    let mut scan = home.scan();
    assert!(scan.is_fresh());
    assert!(!Scan::default().is_fresh());
    scan.at = SystemTime::now().checked_sub(FRESH);
    assert!(!scan.is_fresh());
}

impl Home {
    /// A scan that hears the hooks, as the app's does.
    fn hearing(&self) -> (Scan, Log) {
        let log = Log::at(&self.0.join("config"));
        let mut s = Scan {
            log: Some(log.clone()),
            ..Scan::default()
        };
        s.run(&self.0);
        (s, log)
    }
    fn path(&self, path: &str) -> String {
        self.0.join(path).to_str().unwrap().to_owned()
    }
    /// The file, the rule and the agent of each finding.
    fn shown(&self, s: &Scan) -> Vec<(String, &'static str, Option<String>)> {
        let of = |t: &LastBlock| {
            serde_json::to_value(t).unwrap()["agent"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        s.report(&self.0)
            .findings
            .iter()
            .map(|f| (f.file.clone(), f.rule, f.blocked.as_ref().map(of)))
            .collect()
    }
}

#[test]
fn a_key_an_agent_tried_to_read_is_added_and_says_which_agent() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    // A scan does not look in there.
    home.write("shop/vendor/.env", &key);
    let (mut s, log) = home.hearing();
    assert_eq!(
        home.shown(&s),
        [("~/shop/.env".into(), "stripe-live-key", None)]
    );
    assert!(!s.round(&home.0), "nothing happened");
    log.add("claude-code", &home.path("shop/.env"));
    log.add("codex", &home.path("shop/vendor/.env"));
    assert!(s.round(&home.0));
    let both = [
        (
            "~/shop/.env".into(),
            "stripe-live-key",
            Some("Claude Code".into()),
        ),
        (
            "~/shop/vendor/.env".into(),
            "stripe-live-key",
            Some("Codex".into()),
        ),
    ];
    assert_eq!(home.shown(&s), both);
    assert!(!s.round(&home.0), "it was heard already");
    // A new scan still knows.
    s.run(&home.0);
    assert_eq!(home.shown(&s), both);
    let text = serde_json::to_string(&s.report(&home.0)).unwrap();
    assert!(!text.contains(&stripe()));
}

#[test]
fn a_refused_file_without_a_known_key_is_no_finding() {
    let home = Home::new();
    home.write("shop/.env", "PIN=1234\n");
    let (mut s, log) = home.hearing();
    log.add("claude-code", &home.path("shop/.env"));
    log.add("codex", "the GitHub token");
    s.round(&home.0);
    assert!(home.shown(&s).is_empty());
    s.run(&home.0);
    assert!(home.shown(&s).is_empty());
    // When a key is put in it later, the refusals of that file are told with it.
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    log.add("codex", &home.path("shop/.env"));
    s.round(&home.0);
    let blocked = serde_json::to_value(&s.report(&home.0).findings[0].blocked).unwrap();
    assert_eq!(
        (&blocked["agent"], &blocked["times"]),
        (&"Codex".into(), &2.into())
    );
}

#[test]
fn hearing_the_hooks_reads_only_what_an_agent_tried() {
    let home = Home::new();
    home.write("shop/.env", "PORT=1\n");
    home.write("blog/.env", "PORT=1\n");
    let (mut s, log) = home.hearing();
    std::thread::sleep(Duration::from_millis(20));
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", &key);
    assert!(!s.hear(&home.0, &mut Vec::new()), "nothing new in the log");
    log.add("claude-code", &home.path("shop/.env"));
    assert!(s.hear(&home.0, &mut Vec::new()));
    let shop = (
        "~/shop/.env".into(),
        "stripe-live-key",
        Some("Claude Code".into()),
    );
    assert_eq!(home.shown(&s), [shop]);
}

#[test]
fn a_removed_key_is_gone_and_what_was_refused_stays_history() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\nPORT=1\n", stripe()));
    let (mut s, log) = home.hearing();
    log.add("claude-code", &home.path("shop/.env"));
    s.round(&home.0);
    let id = s.report(&home.0).findings[0].id;
    std::thread::sleep(Duration::from_millis(20));
    assert!(s.remove_keys(&[id], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), "PORT=1\n");
    assert!(home.shown(&s).is_empty());
    s.run(&home.0);
    assert!(home.shown(&s).is_empty());
    assert_eq!(log.read().len(), 1);
}

#[test]
fn a_file_that_changes_is_read_again_by_itself() {
    let home = Home::new();
    home.write("shop/.env", "PORT=1\n");
    let mut s = home.scan();
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    assert!(s.round(&home.0));
    assert_eq!(s.report(&home.0).findings.len(), 1);
    std::fs::remove_file(home.0.join("shop/.env")).unwrap();
    assert!(s.round(&home.0));
    assert!(s.report(&home.0).findings.is_empty());
    assert!(!s.round(&home.0));
}

#[test]
fn a_line_anybody_wrote_opens_no_other_file() {
    let home = Home::new();
    home.write("notes.txt", &format!("STRIPE_KEY={}\n", stripe()));
    home.write("Documents/shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    std::fs::write(home.0.join("Documents/notes.txt"), "x").unwrap();
    let (_, log) = home.hearing();
    let mut s = Scan {
        log: Some(log.clone()),
        asked_about: &["Documents"],
        at: Some(SystemTime::now()),
        ..Scan::default()
    };
    for path in ["notes.txt", "Documents/notes.txt", "Documents/shop/.env"] {
        log.add("someone", &home.path(path));
    }
    s.round(&home.0);
    // Nor is a folder looked in that the system asks about, whatever the line says.
    assert!(home.shown(&s).is_empty() && s.store.files().is_empty());
}

#[test]
fn a_key_keeps_its_number_when_its_file_is_written_again() {
    let home = Home::new();
    let other = format!("sk_{}_{}", "live", "2bT8vN5qXz7Kd3WmR9cJ4hLs");
    home.write("shop/.env", &format!("A={}\nB={other}\n", stripe()));
    let mut s = home.scan();
    let ids = |s: &Scan| s.findings.iter().map(|f| f.id).collect::<Vec<_>>();
    let [a, b] = ids(&s)[..] else { panic!() };
    s.run(&home.0);
    assert_eq!(ids(&s), [a, b]);
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("PORT=1\nB={other}\nA={}\n", stripe()));
    assert!(s.round(&home.0));
    assert_eq!(ids(&s), [b, a], "each by its key, not by its place");
    // The number still leads to the key, where it is now.
    assert!(s.remove_keys(&[a], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), format!("PORT=1\nB={other}\n"));
    // Another key in the same place is another finding.
    std::thread::sleep(Duration::from_millis(20));
    home.write("shop/.env", &format!("PORT=1\nB={}\n", stripe()));
    assert_eq!(s.remove_keys(&[b], &home.0).len(), 1);
    assert!(!ids(&s).contains(&b));
}

#[test]
fn a_key_that_stands_in_a_file_more_than_once_is_one_finding() {
    let home = Home::new();
    let key = stripe();
    let text = format!("STRIPE_KEY={key}\nA=1\nPAYMENTS_PASSWORD=\"{key}\"\nB=2\n");
    home.write("shop/.env", &text);
    // One place in this file is an argument, which is not offered to be moved.
    let json = format!(r#"{{"api_key": "{key}", "args": ["--key", "{key}"], "n": 1}}"#);
    home.write("tool/.mcp.json", &json);
    let mut s = home.scan();
    let report = s.report(&home.0);
    let [shop, tool] = &report.findings[..] else {
        panic!("{report:?}")
    };
    assert_eq!((&shop.lines[..], shop.removes), (&[1, 3][..], Some(2)));
    assert_eq!((shop.rule, shop.sure), ("stripe-live-key", true));
    let change = shop.change.as_ref().unwrap();
    assert_eq!(
        (change.name.as_str(), change.edits.len()),
        ("STRIPE_KEY", 2)
    );
    assert_eq!(tool.lines, [1, 1]);
    assert!(tool.change.is_none());
    assert!(s.remove_keys(&[shop.id, tool.id], &home.0).is_empty());
    assert_eq!(home.read("shop/.env"), "A=1\nB=2\n");
    assert_eq!(
        home.read("tool/.mcp.json"),
        r#"{"api_key": "", "args": ["--key", ""], "n": 1}"#
    );
    assert!(s.findings.is_empty());
}

#[test]
fn a_moved_key_leaves_every_place_it_stood_in() {
    let (server, private) = workspace();
    let home = Home::new();
    home.write("shop/.env", &format!("X={0}\nA=1\nY={0}\n", stripe()));
    let mut s = home.scan();
    let id = s.findings[0].id;
    let outcome = s.move_key(&server.signed_in(), id, &target("STRIPE"));
    assert_eq!(outcome.unwrap(), Outcome::Moved);
    assert_eq!(home.read("shop/.env"), "A=1\n");
    assert_eq!(
        open(&private, &server.last(&versions())),
        stripe().as_bytes()
    );
}

/// The app started again, with what it kept.
fn started(home: &Home) -> Scan {
    let mut s = Scan::at(&home.0.join("config"), &["Documents"]);
    s.run(&home.0);
    s
}

/// The file, the name and the end of each resolved finding.
fn resolved(home: &Home, s: &Scan) -> Vec<(String, Option<String>, How)> {
    let all = s.report(&home.0).resolved.into_iter();
    all.map(|r| (r.file, r.name, r.how)).collect()
}

fn wait() {
    std::thread::sleep(Duration::from_millis(20));
}

#[test]
fn a_finding_that_was_removed_is_resolved_and_open_again_when_it_is_back() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", &key);
    let s = started(&home);
    let since = s.report(&home.0).findings[0].since;
    assert!(since.is_some() && resolved(&home, &s).is_empty());
    // By hand, one while the app is open and one while it is not.
    let mut s = started(&home);
    assert_eq!(s.report(&home.0).findings[0].since, since);
    wait();
    home.write("shop/.env", "PORT=1\n");
    s.round(&home.0);
    std::fs::remove_file(home.0.join("blog/.env")).unwrap();
    let s = started(&home);
    let gone = |file: &str| (file.into(), Some("STRIPE_KEY".into()), How::Removed);
    let mut all = resolved(&home, &s);
    all.sort_by(|a, b| b.0.cmp(&a.0));
    assert_eq!(all, [gone("~/shop/.env"), gone("~/blog/.env")]);
    assert!(home.shown(&s).is_empty());
    home.write("shop/.env", &key);
    let s = started(&home);
    assert_eq!(resolved(&home, &s), [gone("~/blog/.env")]);
    assert_eq!(home.shown(&s).len(), 1);
    // Nothing of a key is kept, and only the user can read the list.
    let file = home.0.join("config").join(store::NAME);
    let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
    assert!(text.contains("STRIPE_KEY") && !text.contains(&stripe()[8..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn what_was_looked_at_is_remembered_also_in_the_database_of_the_version_before() {
    let home = Home::new();
    let config = home.0.join("config");
    let open = || Store::open(&config).unwrap();
    open().add_folder("work", true).unwrap();
    open()
        .db
        .execute_batch("DROP TABLE looked; DROP TABLE sought; PRAGMA user_version = 1;")
        .unwrap();
    assert!(open().looked().is_empty());
    assert_eq!(open().folders(), ["work"]);
    let marks =
        |all: std::ops::Range<u64>| all.map(|n| format!("rec_{n} 0 1 0")).collect::<Vec<_>>();
    open().look(&marks(0..1), 1).unwrap();
    open().look(&marks(1..2), 2).unwrap();
    // One far too long is none.
    open().look(&["x".repeat(301)], 3).unwrap();
    assert_eq!(open().looked(), ["rec_1 0 1 0", "rec_0 0 1 0"]);
    // Only the newest stay.
    open().look(&marks(1000..1499), 4).unwrap();
    let kept = open().looked();
    assert_eq!((kept.len(), kept[499].as_str()), (500, "rec_1 0 1 0"));
}

#[test]
fn a_finding_the_user_hides_is_not_called_removed() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    started(&home);
    home.write(".locksmithignore", "/shop/.env stripe-live-key\n");
    let s = started(&home);
    assert!(home.shown(&s).is_empty() && resolved(&home, &s).is_empty());
}

#[test]
fn a_moved_key_is_resolved_as_moved() {
    let (server, _) = workspace();
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let mut s = started(&home);
    let id = s.report(&home.0).findings[0].id;
    let done = s.move_key(&server.signed_in(), id, &target("STRIPE_KEY"));
    assert_eq!(done.unwrap(), Outcome::Moved);
    let moved = ("~/shop/.env".into(), Some("STRIPE_KEY".into()), How::Moved);
    assert_eq!(resolved(&home, &s), [moved]);
}

#[test]
fn a_key_that_gets_another_name_is_not_resolved() {
    let home = Home::new();
    home.write("shop/.env", &format!("OLD={}\n", stripe()));
    let mut s = started(&home);
    let since = |s: &Scan| s.report(&home.0).findings[0].since;
    let first = since(&s);
    assert!(first.is_some());
    wait();
    home.write("shop/.env", &format!("NEW={}\n", stripe()));
    s.round(&home.0);
    assert!(resolved(&home, &s).is_empty());
    assert_eq!(since(&s), first);
}

#[test]
fn a_finding_keeps_its_page_when_it_is_resolved_and_when_it_is_back() {
    let home = Home::new();
    let (one, two) = (stripe(), stripe().replace('a', "b"));
    let file = "shop/.env";
    home.write(file, &format!("KEY={one}\nKEY={two}\n"));
    let mut s = started(&home);
    let open = |s: &Scan| -> Vec<u64> {
        let all = s.report(&home.0).findings.into_iter();
        all.map(|f| f.page).collect()
    };
    let gone = |s: &Scan| -> Vec<u64> {
        let all = s.report(&home.0).resolved.into_iter();
        all.map(|r| r.page).collect()
    };
    let [first, second] = open(&s)[..] else {
        panic!("two keys of one name are two findings")
    };
    assert_ne!(first, second);
    // The one that stays is not taken for the one that went, though they are called the same.
    let id = s.findings[0].id;
    assert!(s.remove_keys(&[id], &home.0).is_empty());
    assert_eq!((open(&s), gone(&s)), (vec![second], vec![first]));
    wait();
    home.write(file, &format!("KEY={one}\nKEY={two}\n"));
    s.round(&home.0);
    let mut back = open(&s);
    back.sort_unstable();
    assert_eq!((back, gone(&s)), (vec![first, second], vec![]));
    // Two of one name that go together come back as the two they were, one after the other too.
    let both = format!("KEY={one}\nKEY={two}\n");
    for (text, left) in [
        ("", 0),
        (both.as_str(), 2),
        ("", 0),
        (&format!("KEY={one}\n"), 1),
        (&both, 2),
    ] {
        wait();
        home.write(file, text);
        s.round(&home.0);
        assert_eq!((open(&s).len(), gone(&s).len()), (left, 2 - left));
        let mut all = [open(&s), gone(&s)].concat();
        all.sort_unstable();
        assert_eq!(all, [first, second]);
    }
    let second = open(&s)[1];
    // Another key in its place has its page and not its number, so what was asked for the old one is not done to it.
    let id = s.findings[1].id;
    wait();
    home.write(file, &format!("KEY={one}\nKEY={}\n", two.replace('b', "c")));
    s.round(&home.0);
    assert_eq!(open(&s)[1], second);
    assert_ne!(s.findings[1].id, id);
    // The app started again names what it kept.
    let s = started(&home);
    assert!(open(&s).iter().all(|p| *p > 0) && open(&s)[0] != open(&s)[1]);
}

#[test]
fn a_resolved_finding_leaves_the_list_after_a_month() {
    let home = Home::new();
    let day = |n: u64| millis(SystemTime::now() - Duration::from_secs(n * 24 * 60 * 60)).unwrap();
    let entry = |file: &str, at: u64| {
        format!(
            r#"{{"path":"/{file}/.env","rule":"npm-token","name":null,"since":1,"resolved":{{"how":"moved","at":{at}}}}}"#
        )
    };
    let all = format!("[{},{}]", entry("old", day(31)), entry("new", day(29)));
    home.write("config/findings.json", &all);
    let kept = ("/new/.env".into(), None, How::Moved);
    assert_eq!(resolved(&home, &started(&home)), [kept]);
}

/// The app started again, and the window asks for the list.
fn opened(home: &Home) -> Scan {
    let mut s = Scan::at(&home.0.join("config"), &["Documents"]);
    s.refresh(&home.0, false);
    s
}

#[test]
fn after_a_start_the_list_is_there_without_another_scan() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    home.write("shop/.env", &key);
    home.write("blog/.env", "PORT=1\n");
    let s = started(&home);
    let first = s.report(&home.0);
    drop(s);
    wait();
    home.write("blog/.env", &key);
    home.write("later/.env", &key);
    let mut s = opened(&home);
    let now = s.report(&home.0);
    // What changed is read, and nothing else is looked for until the next scan.
    let files: Vec<_> = now.findings.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(files, ["~/shop/.env", "~/blog/.env"]);
    assert_eq!((now.at, now.files), (first.at, first.files));
    let (was, is) = (&first.findings[0], &now.findings[0]);
    assert_eq!(
        (was.page, was.since, &was.lines),
        (is.page, is.since, &is.lines)
    );
    assert!(s.around(is.id).is_ok());
    s.refresh(&home.0, true);
    assert_eq!(home.shown(&s).len(), 3);
    // Another build of the app may find more.
    s.store.db.execute("UPDATE scan SET app = 1", []).unwrap();
    drop(s);
    home.write("last/.env", &key);
    assert_eq!(home.shown(&opened(&home)).len(), 4);
}

#[test]
fn what_was_in_files_before_the_database_is_brought_over_once() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    home.write("Documents/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let open = format!(
        r#"[{{"path":{:?},"rule":"stripe-live-key","name":"STRIPE_KEY","since":7,"resolved":null}}]"#,
        home.path("shop/.env")
    );
    let (hidden, other) = ("a".repeat(24), "b".repeat(24));
    home.write("config/findings.json", &open);
    home.write("config/scanned-folders.json", r#"["Documents"]"#);
    home.write("config/dismissed.json", &format!(r#"{{"{hidden}":5}}"#));
    let s = opened(&home);
    let report = s.report(&home.0);
    let since = |file: &str| {
        report
            .findings
            .iter()
            .find(|f| f.file == file)
            .unwrap()
            .since
    };
    assert_eq!(since("~/shop/.env"), Some(7));
    assert!(since("~/Documents/.env") > Some(7) && report.folders[0].added);
    assert!(s.store.is_dismissed(&hidden) && !s.store.is_dismissed(&other));
    let mut left: Vec<_> = std::fs::read_dir(home.0.join("config")).unwrap().collect();
    left.retain(|e| {
        let name = e.as_ref().unwrap().file_name();
        name.to_string_lossy().ends_with(".json")
    });
    assert!(left.is_empty());
}

#[test]
fn a_broken_database_is_made_anew_and_one_of_a_newer_app_stays() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let file = format!("config/{}", store::NAME);
    home.write(&file, &"no database at all ".repeat(100));
    drop(started(&home));
    assert_eq!(home.shown(&opened(&home)).len(), 1);
    let s = started(&home);
    s.store.db.pragma_update(None, "user_version", 99).unwrap();
    drop(s);
    let before = std::fs::read(home.0.join(&file)).unwrap();
    // The app works, and says that it cannot keep what the user chose.
    let mut s = opened(&home);
    assert_eq!(home.shown(&s).len(), 1);
    home.write("Documents/a.txt", "x");
    let why = s.add_folder("Documents", true, &home.0).unwrap_err();
    assert_eq!(why.message, "This could not be saved. Try again.");
    assert_eq!(std::fs::read(home.0.join(&file)).unwrap(), before);
}

#[test]
fn a_database_that_fails_later_does_not_stop_the_app() {
    let home = Home::new();
    home.write("shop/.env", &format!("STRIPE_KEY={}\n", stripe()));
    let mut s = started(&home);
    s.store
        .db
        .execute_batch("DROP TABLE file; DROP TABLE finding")
        .unwrap();
    s.refresh(&home.0, true);
    assert_eq!(home.shown(&s).len(), 1);
    assert!(s.add_folder("Documents", true, &home.0).is_err());
}

#[test]
fn a_block_says_how_its_file_is_now() {
    let home = Home::new();
    let key = format!("STRIPE_KEY={}\n", stripe());
    for file in ["open/.env", "gone/.env", "Documents/.env"] {
        home.write(file, &key);
    }
    home.write("clean/.env", "PORT=1\n");
    home.write("before/.env", &key);
    home.write("other.txt", "x");
    let mut s = started(&home);
    let log = Log::at(&home.0.join("config"));
    let now = |s: &Scan, what: &str, at: u64| {
        let what = home.path(what).into();
        let mut all = s.states(&[Blocked { what, at }], &home.0);
        let state = all.remove(0)?;
        // Each state that is about a key leads to its page.
        let keys = matches!(state.now, Now::Exposed | Now::Moved | Now::Removed);
        assert_eq!(state.pages.len(), usize::from(keys));
        Some(state.now)
    };
    wait();
    // Resolved before an agent tried: the block is not about that key.
    home.write("before/.env", "PORT=1\n");
    s.round(&home.0);
    wait();
    let at = millis(SystemTime::now()).unwrap();
    for file in ["open", "gone", "clean", "before", "Documents", "missing"] {
        log.add("codex", &home.path(&format!("{file}/.env")));
    }
    assert!(s.round(&home.0));
    assert_eq!(now(&s, "gone/.env", at), Some(Now::Exposed));
    wait();
    home.write("gone/.env", "PORT=1\n");
    s.round(&home.0);
    for (what, is) in [
        ("open/.env", Some(Now::Exposed)),
        ("gone/.env", Some(Now::Removed)),
        ("clean/.env", Some(Now::Clean)),
        ("before/.env", Some(Now::Clean)),
        ("Documents/.env", Some(Now::NotScanned)),
        // Never read here, so the window does not learn whether it is there.
        ("missing/.env", Some(Now::NotScanned)),
        ("other.txt", Some(Now::NotScanned)),
    ] {
        assert_eq!(now(&s, what, at), is, "{what}");
    }
    std::fs::remove_file(home.path("clean/.env")).unwrap();
    s.round(&home.0);
    assert_eq!(now(&s, "clean/.env", at), Some(Now::Missing));
    let token = Blocked {
        what: "the GitHub token".into(),
        at,
    };
    assert_eq!(s.states(&[token], &home.0), [None]);
    // Only keys in files are findings.
    assert_eq!(home.shown(&s).len(), 1);
}

#[test]
fn a_finding_from_a_block_stays_when_the_block_is_old() {
    let home = Home::new();
    home.write("shop/vendor/.env", &format!("K={}\n", stripe()));
    let mut s = started(&home);
    let log = Log::at(&home.0.join("config"));
    log.add("codex", &home.path("shop/vendor/.env"));
    s.round(&home.0);
    assert_eq!(home.shown(&s).len(), 1);
    std::fs::write(log.path(), "").unwrap();
    let s = started(&home);
    let found = ("~/shop/vendor/.env".into(), "stripe-live-key", None);
    assert_eq!(home.shown(&s), [found]);
}

#[test]
fn a_folder_the_user_adds_is_scanned_from_then_on() {
    let home = Home::new();
    home.write("Documents/shop/.env", &format!("K={}\n", stripe()));
    let mut s = started(&home);
    assert!(home.shown(&s).is_empty());
    s.add_folder("Documents", true, &home.0).unwrap();
    assert_eq!(home.shown(&s).len(), 1);
    let mut s = started(&home);
    assert_eq!(home.shown(&s).len(), 1);
    assert!(s.report(&home.0).folders[0].added);
    // Taken out again, its findings are not known any more, which is not the same as removed.
    s.add_folder("Documents", false, &home.0).unwrap();
    assert!(home.shown(&s).is_empty() && resolved(&home, &s).is_empty());
    for other in ["..", "shop", "/etc"] {
        assert!(s.add_folder(other, true, &home.0).is_err(), "{other}");
    }
    std::fs::remove_dir_all(home.0.join("Documents")).unwrap();
    let why = s.add_folder("Documents", true, &home.0).unwrap_err();
    assert_eq!(why.message, "This folder is not there.");
    assert!(!s.report(&home.0).folders[0].added);
}

#[test]
fn the_window_hears_of_everything_that_was_refused() {
    let home = Home::new();
    let log = Log::at(&home.0.join("config"));
    log.start().unwrap();
    log.add("codex", "/gone/.env");
    log.add("claude-code", "the GitHub token");
    let mut lines = log.read();
    // Any program of the user can write there.
    lines[1].agent = "<b>".into();
    lines[1].what.push('\n');
    let all = serde_json::to_value(refusals::kept(&lines)).unwrap();
    assert_eq!(all[0]["agent"], "Codex");
    assert_eq!(all[0]["what"], "/gone/.env");
    assert_eq!(all[0]["at"], lines[0].t / 1_000_000);
    assert_eq!(all[1]["agent"], "An agent");
    assert_eq!(all[1]["what"], "the GitHub token");
}
