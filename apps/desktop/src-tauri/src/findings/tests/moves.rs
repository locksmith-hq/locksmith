//! Moving a key to the workspace, and out of its file.

use super::*;

const ENVIRONMENT: &str = "/v1/projects/prj_1/environments/env_1";

const IDS: [[u8; 16]; 4] = [[1; 16], [2; 16], [3; 16], [9; 16]];

/// A server that takes sealed keys, and the private key that opens them.
pub(super) fn workspace() -> (Server, SealPrivateKey) {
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

pub(super) fn versions() -> String {
    format!("{ENVIRONMENT}/secrets/sec_1/sealed-versions")
}

pub(super) fn target(name: &str) -> Target {
    Target {
        project: "prj_1".into(),
        environment: "env_1".into(),
        name: name.into(),
    }
}

pub(super) fn open(private: &SealPrivateKey, request: &str) -> Vec<u8> {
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
pub(super) fn one_key() -> (Home, String) {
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
