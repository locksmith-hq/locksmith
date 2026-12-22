//! e2e: `--json` prints exactly one JSON document on stdout, whatever the command and the state
//! of the machine, plus what the text output of the same commands must say.
#![cfg(unix)]

mod common;
use common::*;
use serde_json::Value;
use std::process::Output;

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn doc(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{e}: {:?} / {}", s(&o.stdout), s(&o.stderr)))
}

#[cfg(target_os = "linux")]
/// Runs in `h` with its own runtime folder (no daemon of the machine is reached) and no keystore.
fn smith(h: &Home, args: &[&str]) -> Output {
    h.cmd(args)
        .env("LOCKSMITH_RUNTIME_DIR", h.0.join("run"))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .current_dir(&h.0)
        .output()
        .unwrap()
}

#[test]
fn every_answer_is_one_document() {
    let h = Home::new();
    let aws = h.0.join("aws-config");
    for args in [
        &["revoke", "--all"][..],
        &["lock"],
        &["status"],
        &["daemon", "status"],
        &["token", "ls"],
        &["token", "revoke", "--all"],
        &["http", "ca", "uninstall"],
        &["http", "ca", "status"],
        &["logout", "--agent"],
        &["init", "--binding-only"],
        &["env-template"],
        &["aws", "setup", "--profile", "t"],
        &["aws", "teardown", "--profile", "t"],
    ] {
        let mut c = h.cmd(&["--json"]);
        let o = c
            .args(args)
            .env("LOCKSMITH_RUNTIME_DIR", h.0.join("run"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .env("AWS_CONFIG_FILE", &aws)
            .current_dir(&h.0)
            .output()
            .unwrap();
        assert!(doc(&o).is_object(), "{args:?}");
    }
}

#[test]
fn export_and_times() {
    let h = Home::new();
    h.ready();
    assert!(h.add("K", VALUE).status.success());
    let file = h.0.join("out.env");
    let o = h.run(&["--json", "export", "--out", file.to_str().unwrap()], "");
    assert_eq!(doc(&o)["exported"], 1);
    assert!(!s(&o.stdout).contains(VALUE));

    // Text shows a time a user can read; --json keeps the number.
    let time = regex::Regex::new(r"\d{4}-\d\d-\d\d \d\d:\d\d UTC").unwrap();
    for args in [&["ls"][..], &["history", "K"], &["audit", "ls"]] {
        let o = h.run(args, "");
        assert!(time.is_match(&s(&o.stdout)), "{args:?}: {}", s(&o.stdout));
    }
    let o = h.run(&["--json", "ls"], "");
    assert!(doc(&o)["secrets"][0]["updated_at"].is_i64());
}

/// Linux only: elsewhere `whoami` would open the keystore of whoever runs the tests.
#[test]
#[cfg(target_os = "linux")]
fn whoami_and_logout_of_an_agent() {
    let h = Home::new();
    let none = smith(&h, &["--json", "whoami"]);
    assert_eq!(none.status.code(), Some(5));
    assert!(doc(&none)["agent"].is_null());
    let state = h.0.join("agent.json");
    std::fs::write(
        &state,
        r#"{"access_token":"TOKEN_CANARY","expires_at_unix":1,"control_plane_url":"https://api.test","gateway_url":"https://gw.test"}"#,
    )
    .unwrap();
    std::fs::set_permissions(&state, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let who = smith(&h, &["--json", "whoami"]);
    assert_eq!(doc(&who)["agent"]["expired"], true);
    let out = smith(&h, &["logout", "--agent"]);
    assert!(out.status.success(), "{}", s(&out.stderr));
    assert!(!state.exists());
    for o in [who, out] {
        assert!(!format!("{}{}", s(&o.stdout), s(&o.stderr)).contains("TOKEN_CANARY"));
    }
}

#[test]
fn reveal_is_refused_to_every_known_agent() {
    let h = Home::new();
    for var in [
        "CLAUDECODE",
        "GEMINI_CLI",
        "OPENCODE",
        "AI_AGENT",
        "LOCKSMITH_SESSION",
    ] {
        let o = h.cmd(&["reveal", "K"]).env(var, "1").output().unwrap();
        assert_eq!(o.status.code(), Some(3), "{var}");
        assert!(s(&o.stderr).contains("AI agent"), "{var}: {}", s(&o.stderr));
    }
}
