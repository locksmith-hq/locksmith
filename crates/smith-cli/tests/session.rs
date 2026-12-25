//! e2e for the daemon and sessions: real `smith` and `locksmithd` binaries, one throwaway
//! LOCKSMITH_HOME (and runtime dir) per test, daemon killed on drop.

mod common;
use common::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Once;
use std::time::{Duration, Instant};

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn bin_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_smith"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn locksmithd() -> PathBuf {
    static BUILD: Once = Once::new();
    let p = bin_dir().join("locksmithd");
    BUILD.call_once(|| {
        if !p.exists() {
            let cargo = std::env::var("CARGO").unwrap_or("cargo".into());
            assert!(
                Command::new(cargo)
                    .args(["build", "-p", "locksmithd"])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    });
    p
}

/// A home plus its own runtime dir; kills whatever daemon it started.
struct Env {
    h: Home,
    run: PathBuf,
    work: PathBuf,
}

impl Env {
    fn new() -> Env {
        // smith auto-starts the sibling locksmithd; `cargo test` does not build other packages'
        // binaries, so build it once up front (racing per-test builds made CI flaky).
        locksmithd();
        let h = Home::new();
        let run = std::env::temp_dir().join(format!(
            "lsr-{}",
            h.0.file_name()
                .unwrap()
                .to_string_lossy()
                .replace("smith-e2e-", "")
        ));
        let work = h.0.join("work");
        std::fs::create_dir_all(&work).unwrap();
        Env { h, run, work }
    }

    fn smith(&self, args: &[&str]) -> Command {
        let mut c = self.h.cmd(&[]);
        c.args(args)
            .current_dir(&self.work)
            .env("LOCKSMITH_RUNTIME_DIR", &self.run)
            .env(
                "PATH",
                format!("{}:{}", bin_dir().display(), std::env::var("PATH").unwrap()),
            );
        c
    }

    fn out(&self, args: &[&str]) -> Output {
        let mut c = self.smith(args);
        c.stdin(Stdio::null());
        c.output().unwrap()
    }

    /// `smith session start [extra] -- sh -c script`, passphrase on stdin; returns the child.
    fn session(&self, extra: &[&str], script: &str) -> std::process::Child {
        let mut args = vec!["--passphrase-stdin", "session", "start"];
        args.extend_from_slice(extra);
        args.extend(["--", "sh", "-c", script]);
        let mut c = self.smith(&args).spawn().unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(format!("{PW}\n").as_bytes())
            .unwrap();
        c
    }

    fn daemon(&self) -> Command {
        let mut c = Command::new(locksmithd());
        c.env("LOCKSMITH_HOME", &self.h.0)
            .env("LOCKSMITH_RUNTIME_DIR", &self.run)
            .env("LOCKSMITH_INSECURE_TEST_KDF", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        c
    }

    fn daemon_pid(&self) -> Option<i32> {
        std::fs::read_to_string(self.run.join("locksmithd.lock"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn kill_daemon(&self, sig: &str) {
        if let Some(p) = self.daemon_pid() {
            let _ = Command::new("kill")
                .args([&format!("-{sig}"), &p.to_string()])
                .status();
        }
    }

    /// Vault with two keys, K and K2.
    fn setup(&self) -> String {
        let phrase = self.h.ready();
        assert!(self.h.add("K", "fake_key_value_one_4242").status.success());
        assert!(self.h.add("K2", "fake_key_value_two_4343").status.success());
        phrase
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        self.kill_daemon("KILL");
        let _ = std::fs::remove_dir_all(&self.run);
    }
}

fn wait_for(p: &Path) {
    let t = Instant::now();
    while !p.exists() {
        assert!(
            t.elapsed() < Duration::from_secs(30),
            "timed out waiting for {}",
            p.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

const INNER: &str = r#"smith run --only K -- sh -c 'test -n "$K" && echo injected'"#;

#[test]
fn second_instance_exits_with_message() {
    let e = Env::new();
    e.h.ready();
    let mut first = e.daemon().spawn().unwrap();
    wait_for(&e.run.join("locksmithd.sock"));
    let o = e.daemon().output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(
        s(&o.stderr).contains("already running (pid"),
        "{}",
        s(&o.stderr)
    );
    let _ = first.kill();
    let _ = first.wait();
}

#[test]
fn restart_fails_closed() {
    let e = Env::new();
    e.setup();
    let ready = e.work.join("ready");
    let go = e.work.join("go");
    let script = format!(
        "touch {}; while [ ! -e {} ]; do sleep 0.1; done; {INNER}; echo \"rc=$?\"",
        ready.display(),
        go.display()
    );
    let agent = e.session(&[], &script);
    wait_for(&ready);
    e.kill_daemon("KILL");
    let mut d = e.daemon().spawn().unwrap();
    wait_for(&e.run.join("locksmithd.sock"));
    std::fs::write(&go, "").unwrap();
    let o = agent.wait_with_output().unwrap();
    let out = s(&o.stdout);
    assert!(out.contains("rc=4"), "stdout={out} stderr={}", s(&o.stderr));
    let _ = d.kill();
    let _ = d.wait();
}

#[test]
fn descendant_allowed_without_prompt_and_value_never_printed() {
    let e = Env::new();
    e.setup();
    let o = e.session(&[], INNER).wait_with_output().unwrap();
    let (out, err) = (s(&o.stdout), s(&o.stderr));
    assert!(o.status.success(), "{err}");
    assert_eq!(out.trim(), "injected");
    assert!(!out.contains("fake_key_value") && !err.contains("fake_key_value"));
}

#[test]
fn outsider_with_forged_session_is_denied() {
    let e = Env::new();
    e.setup();
    let ready = e.work.join("ready");
    let go = e.work.join("go");
    let script = format!(
        "touch {}; while [ ! -e {} ]; do sleep 0.1; done",
        ready.display(),
        go.display()
    );
    let agent = e.session(&[], &script);
    wait_for(&ready);
    let st = e.out(&["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    let id = v["sessions"][0]["id"].as_str().unwrap().to_string();
    let mut c = e.smith(&["run", "--only", "K", "--", "true"]);
    c.env("LOCKSMITH_SESSION", &id).stdin(Stdio::null());
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(4), "{}", s(&o.stderr));
    std::fs::write(&go, "").unwrap();
    agent.wait_with_output().unwrap();
}

/// An unlocked daemon must not hand a lease to any attested smith (e.g. one an agent
/// double-forked out of its tree): every session start proves the passphrase again.
#[test]
fn session_start_needs_passphrase_even_when_unlocked() {
    let e = Env::new();
    e.setup();
    let ready = e.work.join("ready");
    let go = e.work.join("go");
    let script = format!(
        "touch {}; while [ ! -e {} ]; do sleep 0.1; done",
        ready.display(),
        go.display()
    );
    let agent = e.session(&[], &script);
    wait_for(&ready);
    let mut p = e
        .smith(&["--passphrase-stdin", "session", "start", "--", "true"])
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(b"not the passphrase\n")
        .unwrap();
    let o = p.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(3), "{}", s(&o.stderr));
    let st = e.out(&["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(
        v["sessions"].as_array().unwrap().len(),
        1,
        "no second lease"
    );
    std::fs::write(&go, "").unwrap();
    agent.wait_with_output().unwrap();
}

#[test]
fn ttl_expiry_exits_4() {
    let e = Env::new();
    e.setup();
    let script = format!("sleep 3; {INNER}; echo \"rc=$?\"");
    let o = e
        .session(&["--ttl", "2s"], &script)
        .wait_with_output()
        .unwrap();
    assert!(
        s(&o.stdout).contains("rc=4"),
        "{} {}",
        s(&o.stdout),
        s(&o.stderr)
    );
}

#[test]
fn revoke_blocks_next_run_and_is_audited() {
    let e = Env::new();
    e.setup();
    let ready = e.work.join("ready");
    let go = e.work.join("go");
    let script = format!(
        "smith run --only K,K2 -- true; touch {}; while [ ! -e {} ]; do sleep 0.1; done; {INNER}; echo \"rc=$?\"",
        ready.display(),
        go.display()
    );
    let agent = e.session(&[], &script);
    wait_for(&ready);
    let o = e.out(&["revoke", "--all"]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    std::fs::write(&go, "").unwrap();
    let o = agent.wait_with_output().unwrap();
    assert!(s(&o.stdout).contains("rc=4"), "{}", s(&o.stdout));

    // Daemon is still unlocked, so the listing comes from it with no passphrase.
    let o = e.out(&["audit", "ls", "--json", "--limit", "100"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let ev = v["events"].as_array().unwrap();
    let n = |a: &str| ev.iter().filter(|e| e["action"] == a).count();
    assert_eq!(n("REVOKE"), 1);
    assert_eq!(n("ACCESS"), 2);
    assert!(n("BLOCKED") >= 1);
    assert!(!s(&o.stdout).contains("fake_key_value"));
}

#[test]
fn status_lists_two_sessions() {
    let e = Env::new();
    e.setup();
    let mut gos = vec![];
    let mut agents = vec![];
    for i in 0..2 {
        let go = e.work.join(format!("go{i}"));
        let ready = e.work.join(format!("ready{i}"));
        let script = format!(
            "touch {}; while [ ! -e {} ]; do sleep 0.1; done",
            ready.display(),
            go.display()
        );
        agents.push(e.session(&["--ttl", "1h"], &script));
        wait_for(&ready);
        gos.push(go);
    }
    let o = e.out(&["status", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["locked"], false);
    let ss = v["sessions"].as_array().unwrap();
    assert_eq!(ss.len(), 2, "{v}");
    for k in [
        "id",
        "root_pid",
        "command",
        "project",
        "env",
        "scopes",
        "created_at",
        "expires_at",
    ] {
        assert!(ss[0].get(k).is_some(), "missing {k}");
    }
    assert!(s(&e.out(&["status"]).stdout).contains("default/development"));
    gos.iter().for_each(|g| std::fs::write(g, "").unwrap());
    agents.into_iter().for_each(|a| {
        a.wait_with_output().unwrap();
    });
}

#[test]
fn lock_then_run_needs_new_session_and_audit_full_verify_passes() {
    let e = Env::new();
    let phrase = e.setup();
    assert!(
        e.session(&[], INNER)
            .wait_with_output()
            .unwrap()
            .status
            .success()
    );
    assert!(e.out(&["lock"]).status.success());
    assert!(s(&e.out(&["status"]).stdout).contains("vault: locked"));

    // Locked daemon: audit verify falls back to opening the vault directly.
    let o = e.h.run(&["audit", "verify"], "");
    assert!(o.status.success(), "{}", s(&o.stderr));
    let o = e.h.run_pw(&phrase, &["audit", "verify", "--full"], "");
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert!(s(&o.stdout).contains("audit ledger ok"));
}

#[test]
fn idle_timeout_locks_the_vault() {
    let e = Env::new();
    e.setup();
    let mut d = e.daemon();
    d.env("LOCKSMITH_IDLE_LOCK_SECS", "1");
    let mut d = d.spawn().unwrap();
    wait_for(&e.run.join("locksmithd.sock"));
    let mut sess = e.session(&[], "true");
    assert!(sess.wait().unwrap().success());
    std::thread::sleep(Duration::from_secs(3));
    assert!(s(&e.out(&["status"]).stdout).contains("vault: locked"));
    let _ = d.kill();
    let _ = d.wait();
}

/// tasks.md 2.3: the daemon is non-dumpable, so the same user cannot open its memory, while an
/// ordinary child of this test can be opened (the control: Yama allows descendants).
#[cfg(target_os = "linux")]
#[test]
fn same_user_cannot_read_daemon_memory() {
    // Root has CAP_SYS_PTRACE, which bypasses non-dumpable, so the property is untestable as root
    // (Claude cloud VMs run as root). GitHub CI runs as a normal user and still covers it.
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    if status
        .lines()
        .any(|l| l.starts_with("Uid:") && l.split_whitespace().nth(1) == Some("0"))
    {
        eprintln!("skipped: running as root, non-dumpable cannot be tested");
        return;
    }
    let e = Env::new();
    e.h.ready();
    let mut d = e.daemon().spawn().unwrap();
    wait_for(&e.run.join("locksmithd.sock"));
    let pid = e.daemon_pid().unwrap();
    let r = std::fs::File::open(format!("/proc/{pid}/mem"));
    assert_eq!(
        r.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::PermissionDenied),
        "opened /proc/{pid}/mem of the daemon"
    );
    let mut control = Command::new("sleep").arg("5").spawn().unwrap();
    assert!(std::fs::File::open(format!("/proc/{}/mem", control.id())).is_ok());
    let _ = control.kill();
    let _ = control.wait();
    let _ = d.kill();
    let _ = d.wait();
}

/// An agent-started lease sets no env var in the agent's shell: `smith run` must still take the
/// daemon path, by ancestry. (A human session stands in: same lease, env var stripped.)
#[test]
fn leased_by_ancestry_without_env_var_uses_daemon() {
    let e = Env::new();
    e.setup();
    let script =
        r#"env -u LOCKSMITH_SESSION smith run --only K -- sh -c 'test -n "$K" && echo injected'"#;
    let o = e.session(&[], script).wait_with_output().unwrap();
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert_eq!(s(&o.stdout).trim(), "injected");
}

/// No lease: behaviour is unchanged, smith takes the direct path (never the daemon-run path,
/// whose refusal says "session start"), whether the daemon is down or up but unleased.
#[test]
fn without_lease_falls_back_to_direct_path() {
    let e = Env::new();
    e.setup();
    let direct = |e: &Env| {
        let o = e
            .smith(&["run", "--only", "K", "--", "true"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert!(
            !s(&o.stderr).contains("session start"),
            "took the daemon path: {}",
            s(&o.stderr)
        );
    };
    direct(&e); // daemon down
    let mut d = e.daemon().spawn().unwrap();
    wait_for(&e.run.join("locksmithd.sock"));
    direct(&e); // daemon up, no lease
    let _ = d.kill();
    let _ = d.wait();
}

/// A daemon that cannot start says why, not only that it did not.
#[test]
fn the_reason_a_daemon_did_not_start_is_shown() {
    locksmithd();
    let h = Home::new();
    let o = h
        .cmd(&["http", "status"])
        .env("LOCKSMITH_RUNTIME_DIR", h.0.join("x".repeat(110)))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("did not start: socket path is"), "{err}");
}

/// With an unlocked daemon the scanner and the agent hooks know the vault's own values, ask for no passphrase, and
/// name the key, never the value. A denied command is in the ledger without the value it had.
#[test]
fn an_unlocked_daemon_finds_vault_values_for_scans_and_hooks() {
    const V: &str = "fake_key_value_one_4242"; // K in `setup`; no known key format, so only the vault can tell
    let e = Env::new();
    e.setup();
    std::fs::write(
        e.work.join("notes.txt"),
        format!("one\ntwo\nuse {V} here\n"),
    )
    .unwrap();
    std::fs::write(e.work.join("clean.txt"), "nothing\n").unwrap();
    assert!(e.session(&[], "true").wait().unwrap().success());

    let o = e.out(&["scan"]);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert_eq!(s(&o.stdout), "notes.txt:3: K\n");
    let o = e.out(&["--json", "scan", "clean.txt"]);
    assert_eq!(
        s(&o.stdout).trim(),
        r#"{"clean":true,"findings":[],"hidden":0}"#
    );

    let hook = |event: &str, input: serde_json::Value| {
        let mut c = e.smith(&["hook", "claude-code", event]).spawn().unwrap();
        let mut stdin = c.stdin.take().unwrap();
        stdin.write_all(input.to_string().as_bytes()).unwrap();
        drop(stdin);
        let o = c.wait_with_output().unwrap();
        assert!(!s(&o.stdout).contains(V) && !s(&o.stderr).contains(V));
        s(&o.stdout)
    };
    let ask = |v: &str| serde_json::json!({ "cwd": e.work, "prompt": format!("try {v}") });
    assert!(hook("UserPromptSubmit", ask(V)).contains("block"));
    assert_eq!(hook("UserPromptSubmit", ask("something")), "");
    let read = |f: &str| {
        serde_json::json!({ "cwd": e.work, "tool_name": "Read",
                            "tool_input": { "file_path": e.work.join(f) } })
    };
    assert!(hook("PreToolUse", read("notes.txt")).contains("deny"));
    assert_eq!(hook("PreToolUse", read("clean.txt")), "");

    let ledger = || s(&e.out(&["audit", "ls", "--json", "--limit", "50"]).stdout);
    assert!(
        ledger().contains("HOOK_DENY") && !ledger().contains(V),
        "{}",
        ledger()
    );

    // Locked: nobody can say what the vault holds, so a scan asks for the passphrase again.
    assert!(e.out(&["lock"]).status.success());
    let o = e.out(&["scan"]);
    assert!(!s(&o.stdout).contains("notes.txt") && !o.status.success());
    assert_eq!(e.h.smith_in(&e.work, &["scan"]).status.code(), Some(1));
}

/// `smith daemon install` writes a systemd user unit for the daemon beside smith and has systemd start it.
#[cfg(target_os = "linux")]
#[test]
fn the_daemon_starts_at_login_until_uninstalled() {
    use std::os::unix::fs::PermissionsExt as _;
    let e = Env::new();
    let (fake, log) = (e.h.0.join("fake"), e.h.0.join("systemctl.log"));
    std::fs::create_dir(&fake).unwrap();
    let tool = |code: u8| {
        let f = fake.join("systemctl");
        let body = format!("#!/bin/sh\necho \"$@\" >> {}\nexit {code}\n", log.display());
        std::fs::write(&f, body).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let smith = |args: &[&str]| {
        let mut c = e.smith(args);
        let path = format!("{}:{}", fake.display(), std::env::var("PATH").unwrap());
        c.env("PATH", path)
            .env("XDG_CONFIG_HOME", e.h.0.join("config"));
        c.stdin(Stdio::null()).output().unwrap()
    };
    tool(0);
    let o = smith(&["daemon", "install"]);
    assert!(o.status.success(), "{}", s(&o.stderr));
    let unit = e.h.0.join("config/systemd/user/locksmithd.service");
    let body = std::fs::read_to_string(&unit).unwrap();
    let runs = format!(
        "ExecStart=\"{}\"",
        locksmithd().canonicalize().unwrap().display()
    );
    assert!(body.contains(&runs), "{body}");
    let asked = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        asked,
        "--user daemon-reload\n--user enable --now locksmithd\n"
    );
    assert!(smith(&["daemon", "uninstall"]).status.success());
    assert!(!unit.exists());
    // No systemd for this user (a container): said, not hidden.
    tool(1);
    let o = smith(&["daemon", "install"]);
    assert!(
        !o.status.success() && s(&o.stderr).contains("systemctl"),
        "{}",
        s(&o.stderr)
    );

    assert!(!smith(&["daemon", "status"]).status.success());
    e.h.ready();
    assert!(e.session(&[], "true").wait().unwrap().success());
    let o = smith(&["daemon", "status"]);
    assert!(
        s(&o.stdout).contains("running (version "),
        "{}",
        s(&o.stdout)
    );
}

/// The socket's file mode lets every program of this user connect, so the daemon answers only the Locksmith binaries it
/// was started beside, and only in the protocol version it speaks.
#[test]
fn a_program_that_is_not_locksmith_gets_nothing_from_the_daemon() {
    use ls_ipc::{Client, ErrorCode, Request, Response};
    let e = Env::new();
    e.setup();
    assert!(e.session(&[], "true").wait().unwrap().success());
    let mut c = Client::connect(&e.run.join("locksmithd.sock")).unwrap();
    let all = Request::KeyNames {
        project: "default".into(),
        env: "development".into(),
    };
    for ask in [Request::Status, all] {
        match c.call(&ask).unwrap() {
            Response::Error {
                code: ErrorCode::Denied,
                message,
            } => {
                assert!(
                    message.contains("not an attested Locksmith binary"),
                    "{message}"
                )
            }
            r => panic!("answered: {}", serde_json::to_string(&r).unwrap()),
        }
    }
    let ledger = s(&e.out(&["audit", "ls", "--json", "--limit", "20"]).stdout);
    assert!(ledger.contains("attestation"), "{ledger}");

    // {"v": 999} in CBOR, after its length.
    c.stream
        .write_all(&[0, 0, 0, 6, 0xa1, 0x61, b'v', 0x19, 0x03, 0xe7])
        .unwrap();
    match c.recv().unwrap() {
        Response::Error {
            code: ErrorCode::Version,
            message,
        } => assert!(message.contains("got v999")),
        r => panic!("answered: {}", serde_json::to_string(&r).unwrap()),
    }
}

/// A run in a session ends as the shell would say: the command's own code, 127 for no such command, 126 for a file that
/// cannot run. A stop signal to smith reaches the command.
#[test]
fn a_run_in_a_session_ends_like_the_command_it_ran() {
    let e = Env::new();
    e.setup();
    std::fs::write(e.work.join("plain.txt"), "x").unwrap();
    let script = r#"smith run --only K -- sh -c 'exit 7'; echo "own=$?"
smith run --only K -- no-such-command; echo "missing=$?"
smith run --only K -- ./plain.txt; echo "plain=$?"
smith run --only NOPE -- true 2>nope.txt; echo "key=$?"
smith run --only K -- sh -c 'trap "echo stopped; exit 9" TERM; touch up; while :; do sleep 0.1; done' &
while [ ! -e up ]; do sleep 0.1; done
kill -TERM $!; wait $!; echo "signal=$?""#;
    let o = e.session(&[], script).wait_with_output().unwrap();
    let out = s(&o.stdout);
    for want in [
        "own=7",
        "missing=127",
        "plain=126",
        "key=5",
        "stopped",
        "signal=9",
    ] {
        assert!(out.contains(want), "no {want} in {out} {}", s(&o.stderr));
    }
}
