//! The program as a person or an agent runs it.
use agent_audit_core::store::Writer;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn recorder(to: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_locksmith-agent-audit"));
    c.env("LOCKSMITH_RECORDINGS", to)
        .env("HOME", to)
        .env("USERPROFILE", to)
        .env_remove("SUDO_UID")
        .stdin(Stdio::null());
    c
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_command_it_does_not_know_gets_the_help_and_an_error() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        &["nonsense"][..],
        &["run"],
        &["run", "--"],
        &["check", "a", "b"],
        &[],
    ] {
        let o = recorder(d.path()).args(args).output().unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(text(&o).contains("locksmith-agent-audit run"));
    }
    for args in [
        ["watch", "--agent"],
        ["watch", "--agent="],
        ["show", "--to"],
    ] {
        assert!(
            !recorder(d.path())
                .args(args)
                .output()
                .unwrap()
                .status
                .success(),
            "{args:?}"
        );
    }
    let long = "x".repeat(40);
    assert!(
        text(
            &recorder(d.path())
                .args(["watch", "--agent", &long])
                .output()
                .unwrap()
        )
        .contains("characters")
    );
    assert!(
        recorder(d.path())
            .arg("help")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        text(&recorder(d.path()).arg("--version").output().unwrap())
            .starts_with("locksmith-agent-audit ")
    );
}

#[test]
fn nothing_recorded_is_an_error_for_every_command_that_reads() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        &["list"][..],
        &["show"],
        &["show", "x"],
        &["why", "x"],
        &["why", "x", "y"],
        &["look"],
        &["look", "x"],
        &["check"],
        &["check", "x"],
    ] {
        let o = recorder(&d.path().join("none"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(1), "{args:?}");
    }
}

#[test]
fn status_is_the_same_for_a_person_and_a_program() {
    let d = tempfile::tempdir().unwrap();
    let words = text(&recorder(d.path()).arg("status").output().unwrap());
    assert!(words.contains("Recordings: "), "{words}");
    let data: serde_json::Value = serde_json::from_slice(
        &recorder(d.path())
            .args(["status", "--json"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(data["running"].is_boolean() && data["installed"].is_boolean());
    assert!(data["state"].is_string() && data["program"].is_string());
    // What is installed, if anything, is not the program of this test.
    assert_eq!(data["current"], false);
    assert_eq!(data["recordings"], d.path().to_str().unwrap());
}

#[test]
fn a_hook_writes_the_call_down_and_never_stops_the_agent() {
    let d = tempfile::tempdir().unwrap();
    let call = |agent: &str, event: &str, input: &str| {
        let mut c = recorder(d.path())
            .args(["hook", agent, event])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    let token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"; // gitleaks:allow (made up)
    let input = format!(
        r#"{{"session_id":"s","tool_name":"Bash","tool_input":{{"command":"push {token}"}},"tool_use_id":"1"}}"#
    );
    let o = call("codex", "PreToolUse", &input);
    assert!(o.status.success() && o.stdout.is_empty());
    let written = std::fs::read_to_string(d.path().join("calls/codex-s.jsonl")).unwrap();
    assert!(written.contains("push ") && !written.contains(token));
    for (agent, event, input) in [
        ("nobody", "x", "{}"),
        ("codex", "PreToolUse", "not json"),
        ("codex", "SessionStart", ""),
    ] {
        assert!(
            call(agent, event, input).status.success(),
            "{agent} {event}"
        );
    }
}

#[test]
fn hooks_are_listed_and_set_up_for_the_person_or_a_project() {
    let d = tempfile::tempdir().unwrap();
    let list = text(&recorder(d.path()).args(["hooks", "list"]).output().unwrap());
    assert_eq!(list.lines().count(), 10);
    assert!(
        recorder(d.path())
            .args(["hooks", "install", "codex"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(d.path().join(".codex/hooks.json").exists());
    let refused = recorder(d.path())
        .args(["hooks", "install", "kiro"])
        .output()
        .unwrap();
    assert!(!refused.status.success() && text(&refused).contains("--project"));
}

/// On a machine this records; in a container the kernel refuses, and then the agent must not have run at all.
#[cfg(target_os = "linux")]
#[test]
fn an_agent_that_cannot_be_recorded_is_not_started() {
    let me = Command::new("id").arg("-u").output().unwrap();
    if me.stdout != b"0\n" {
        return; // It would ask for a password.
    }
    let d = tempfile::tempdir().unwrap();
    let proof = d.path().join("ran");
    let o = recorder(&d.path().join("r"))
        .args(["run", "--name", "test", "--", "touch"])
        .arg(&proof)
        .output()
        .unwrap();
    assert_eq!(o.status.success(), proof.exists(), "{}", text(&o));
    if !proof.exists() {
        assert!(text(&o).contains("was not started"), "{}", text(&o));
    }
    assert!(
        !recorder(d.path())
            .args(["run", "--", "no-such-program-here"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[cfg(unix)]
#[test]
fn what_needs_administrator_rights_says_so() {
    use std::os::unix::process::CommandExt;
    let d = tempfile::tempdir().unwrap();
    for args in [
        &["watch"][..],
        &["install"],
        &["install", "--agent", "mine"],
        &["update"],
        &["setup", "https://x.test", "--token-from", "none"],
        &["uninstall"],
    ] {
        let mut c = recorder(d.path());
        c.args(args);
        if Command::new("id").arg("-u").output().unwrap().stdout == b"0\n" {
            // Whoever built the program can start it, even from a home folder that is closed to others.
            let built = std::fs::metadata(env!("CARGO_BIN_EXE_locksmith-agent-audit")).unwrap();
            c.uid(match std::os::unix::fs::MetadataExt::uid(&built) {
                0 => 65534,
                owner => owner,
            });
        }
        let o = c.output().unwrap();
        assert!(
            !o.status.success() && text(&o).contains("administrator rights"),
            "{args:?}: {}",
            text(&o)
        );
    }
}

#[test]
fn where_recordings_go_when_nobody_says() {
    let d = tempfile::tempdir().unwrap();
    let o = recorder(d.path())
        .env_remove("LOCKSMITH_RECORDINGS")
        .args(["status", "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let folder = v["recordings"].as_str().unwrap();
    assert!(
        folder.to_lowercase().contains("locksmith")
            && !folder.starts_with(d.path().to_str().unwrap()),
        "{folder}"
    );
}

/// Not being recorded must never go unnoticed: the command runs with a recording, or not at all.
#[cfg(unix)]
#[test]
fn a_command_that_cannot_be_recorded_is_not_started() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    // Nobody gives administrator rights here, and nobody is asked for a password.
    let (bin, kept, made) = (
        d.path().join("bin"),
        d.path().join("kept"),
        d.path().join("made"),
    );
    std::fs::create_dir(&bin).unwrap();
    std::fs::write(bin.join("sudo"), "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(bin.join("sudo"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let o = recorder(d.path())
        .env("PATH", path)
        .env("LOCKSMITH_RECORDINGS", &kept)
        .args(["run", "--", "touch"])
        .arg(&made)
        .output()
        .unwrap();
    let recordings = std::fs::read_dir(&kept).map_or(0, |f| f.count());
    assert_eq!(o.status.success(), made.exists(), "{}", text(&o));
    assert_eq!(made.exists(), recordings > 0, "{}", text(&o));
}

/// `run` starts the command through `held`, which waits until its recording has begun.
#[cfg(unix)]
#[test]
fn a_held_command_waits_and_then_says_when_it_does_not_exist() {
    let d = tempfile::tempdir().unwrap();
    let c = recorder(d.path())
        .args(["held", "--", "no-such-program"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let state = || {
        let o = Command::new("ps")
            .args(["-o", "state=", "-p", &c.id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_owned()
    };
    let from = std::time::Instant::now();
    while !state().starts_with('T') {
        assert!(
            from.elapsed().as_secs() < 20,
            "it did not wait: {}",
            state()
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let go = Command::new("kill")
        .args(["-CONT", &c.id().to_string()])
        .status()
        .unwrap();
    assert!(go.success());
    let o = c.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(127));
    assert!(text(&o).contains("no-such-program"));
}

#[test]
fn a_limit_is_a_number_above_nothing() {
    let d = tempfile::tempdir().unwrap();
    for args in [["watch", "--days", "0"], ["watch", "--megabytes", "many"]] {
        let o = recorder(d.path()).args(args).output().unwrap();
        assert!(!o.status.success());
        assert!(text(&o).contains("needs a number above 0"), "{args:?}");
    }
    // Good ones go on to the next refusal: nothing was recorded.
    let o = recorder(d.path())
        .args(["list", "--days", "7", "--megabytes", "9", "--names-only"])
        .output()
        .unwrap();
    assert!(!text(&o).contains("needs a number"));
}

/// `connect`, `send` and `disconnect` as an administrator types them. Without those rights each one is refused.
#[cfg(unix)]
#[test]
fn a_computer_is_connected_sends_what_is_left_and_is_disconnected() {
    use std::io::{BufRead, BufReader, Read};
    let admin = std::fs::metadata("/proc/self").map_or_else(
        |_| std::env::var("USER").is_ok_and(|u| u == "root"),
        |m| std::os::unix::fs::MetadataExt::uid(&m) == 0,
    );
    let d = tempfile::tempdir().unwrap();
    let to = d.path().join("kept");
    let connect = |url: &str, token: &str| {
        let mut c = recorder(&to)
            .args(["connect", url])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may refuse before it reads.
        let _ = writeln!(c.stdin.take().unwrap(), "{token}");
        text(&c.wait_with_output().unwrap())
    };
    let run = |args: &[&str]| text(&recorder(&to).args(args).output().unwrap());
    if !admin {
        assert!(connect("https://x.test", "lsrec_a").contains("administrator"));
        assert!(run(&["disconnect"]).contains("administrator"));
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for (n, c) in listener.incoming().enumerate() {
            let mut c = c.unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut size = 0;
            loop {
                let mut l = String::new();
                r.read_line(&mut l).unwrap();
                if let Some(n) = l.to_lowercase().strip_prefix("content-length:") {
                    size = n.trim().parse().unwrap();
                }
                if l.trim().is_empty() {
                    break;
                }
            }
            r.read_exact(&mut vec![0; size]).unwrap();
            // A token that does not work, then one that does.
            let code = if n == 0 { 401 } else { 200 };
            write!(
                c,
                "HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
            )
            .unwrap();
        }
    });
    assert!(connect("http://api.example.com", "lsrec_a").contains("https://"));
    assert!(connect(&url, "ghp_a").contains("starts with lsrec_"));
    assert!(run(&["send"]).contains("not connected"));
    assert!(connect(&url, "lsrec_bad").contains("does not know this computer"));
    // A token that failed is not kept.
    assert!(run(&["disconnect"]).contains("not connected"));
    // Nothing is installed when the server does not know the token, and what is not installed is not replaced.
    let v: serde_json::Value = serde_json::from_str(&run(&["status", "--json"])).unwrap();
    if v["installed"] == false {
        assert!(run(&["setup", "ftp://x.test"]).contains("https://"));
        assert!(run(&["update"]).contains("not installed"));
        assert!(run(&["uninstall", "--disconnect"]).contains("not installed"));
        assert_eq!(run(&["status", "--json"]), v.to_string() + "\n");
    }
    // Another program gives the token in a file.
    let file = d.path().join("token");
    std::fs::write(&file, "lsrec_good\n").unwrap();
    let from = ["connect", &url, "--token-from", file.to_str().unwrap()];
    assert!(run(&from).contains("also kept at"));
    assert!(run(&["disconnect"]).contains("stay on this computer"));
    assert!(connect(&url, "lsrec_good").contains("also kept at"));
    let keep = |name: &str, rows: &[&str]| {
        let mut w = Writer::create(&to.join(name)).unwrap();
        for r in rows {
            w.put(serde_json::from_str(r).unwrap()).unwrap();
        }
        w.flush().unwrap();
    };
    let other = r#"{"t":1,"pid":1,"do":"read","path":"/p/a.rs"}"#;
    let read = r#"{"t":2,"pid":1,"do":"secret_read","path":"/p/.env","program":"cat"}"#;
    let may = r#"{"t":3,"pid":1,"do":"may_send","to":"192.0.2.1:443","holds":["/p/.env"]}"#;
    keep("9999-x.jsonl", &[other, read, other, may]);
    // No secret was read in this one, so it stays here.
    keep("9999-y.jsonl", &[other]);
    let sent = run(&["send"]);
    assert!(sent.contains("Sent 2 rows"), "{sent}");
    let status = run(&["status"]);
    assert!(status.contains("Also kept at: http") && !status.contains("lsrec_"));
    assert!(run(&["status", "--json"]).contains("\"server\":\"http"));
    assert!(run(&["disconnect"]).contains("stay on this computer"));
    assert!(!run(&["status"]).contains("Also kept"));
}

#[cfg(target_os = "linux")]
#[test]
fn a_machine_that_cannot_join_is_not_set_up() {
    let d = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let mut c = recorder(d.path());
        let o = c
            .env_remove("LOCKSMITH_AGENT_AUDIT_KEY")
            .args(args)
            .output();
        let o = o.unwrap();
        assert!(!o.status.success(), "{args:?}");
        text(&o)
    };
    let both = ["start", "https://x.test", "--short-lived", "--lasting"];
    assert!(run(&both).contains("either --short-lived or --lasting"));
    // SAFETY: takes nothing and only returns a number.
    if unsafe { libc::geteuid() } != 0 {
        assert!(run(&["start", "https://x.test"]).contains("administrator"));
        return;
    }
    assert!(run(&["start"]).contains("say which server"));
    assert!(run(&["start", "http://x.test"]).contains("https://"));
    assert!(run(&["start", "https://x.test"]).contains("needs an enrollment key"));
    let key = d.path().join("key");
    std::fs::write(&key, "lsrec_a").unwrap();
    let wrong = [
        "start",
        "https://x.test",
        "--key-from",
        key.to_str().unwrap(),
    ];
    assert!(run(&wrong).contains("starts with lsenr_"));
    assert!(!d.path().join("start.json").exists());
}
