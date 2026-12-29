//! What an agent signed in to a gateway does with `smith`, against a mock gateway: who it is, KMS operations, Git and
//! database access through the gateway, and signing out. The agent's token is a password: it may reach only the
//! program that needs it.
#![cfg(unix)]

mod common;

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use common::{Home, Repo};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "agent-token-CANARY-0123456789";

/// As `smith login --agent` leaves it, with a token that ends at `expires`.
fn signed_in(home: &Home, gateway: &str, expires: u64) {
    let at = home.0.join("agent.json");
    let state = json!({ "access_token": TOKEN, "expires_at_unix": expires,
                        "control_plane_url": "http://127.0.0.1:1", "gateway_url": gateway });
    std::fs::write(&at, state.to_string()).unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
}

const LATER: u64 = 4_102_444_800;

/// Runs `c` with `input` on stdin: exit code, stdout, stderr. No desktop, so no keystore for a user sign-in.
fn run(mut c: Command, input: &str) -> (i32, String, String) {
    c.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    let mut child = c.spawn().unwrap();
    // A command that refuses its flags ends before it reads.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

/// Linux only: `whoami` also reads the user's sign-in, and may renew it. On a Mac that is the one in the Keychain of
/// whoever runs the tests.
#[cfg(target_os = "linux")]
#[test]
fn whoami_speaks_of_the_agent() {
    let home = Home::new();
    let smith = |args: &[&str]| run(home.cmd(args), "");
    let (code, _, _) = smith(&["whoami"]);
    assert_eq!(code, 5, "nobody is signed in");

    signed_in(&home, "https://gw.acme.test", LATER);
    let (code, out, _) = smith(&["whoami"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("agent: signed in at https://gw.acme.test (until 2100-01-01"),
        "{out}"
    );
    let (_, out, _) = smith(&["--json", "whoami"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["agent"]["expired"], false);
    assert!(!out.contains(TOKEN), "{out}");

    signed_in(&home, "https://gw.acme.test", 1_700_000_000);
    let (code, out, _) = smith(&["whoami"]);
    assert_eq!(code, 5, "a sign-in that has ended is none");
    assert!(
        out.contains("agent: expired at https://gw.acme.test (since 2023-11-14"),
        "{out}"
    );
}

/// A copy of the token still works at the gateway, so signing out says until when.
#[test]
fn signing_out_the_agent_says_how_long_its_token_works() {
    let home = Home::new();
    signed_in(&home, "https://gw.acme.test", LATER);
    let (code, out, _) = run(home.cmd(&["logout", "--agent"]), "");
    assert!(code == 0 && out.contains("works until 2100-01-01"), "{out}");
    assert!(!home.0.join("agent.json").exists());
}

/// The agent is signed out all the same, and only `--user` calls that a failure. Linux only: a Mac always has a keystore,
/// the Keychain of whoever runs the tests, and this would sign them out.
#[cfg(target_os = "linux")]
#[test]
fn logout_works_where_there_is_no_keystore() {
    let home = Home::new();
    let smith = |args: &[&str]| run(home.cmd(args), "");
    signed_in(&home, "https://gw.acme.test", LATER);
    let (code, out, err) = smith(&["logout"]);
    assert!(code == 0 && out.contains("signed out the agent"), "{out}");
    assert!(err.contains("no user sign-in was looked for"), "{err}");
    let (code, _, err) = smith(&["logout", "--user"]);
    assert!(code == 1 && err.contains("keystore"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn kms_takes_what_is_secret_from_stdin_only() {
    let (gw, home) = (MockServer::start().await, Home::new());
    signed_in(&home, &gw.uri(), LATER);
    let answers = |op: &str, asked: Value, answer: Value| {
        Mock::given(method("POST"))
            .and(path(format!("/v1/kms/keys/kms_83nure423j33n0/{op}")))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(body_json(asked))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .expect(1)
    };
    // "hello" and "msg" in base64.
    let sealed = json!({ "ciphertext": "c2VhbGVk" });
    answers(
        "encrypt",
        json!({ "plaintext": "aGVsbG8=", "context": "Y3R4" }),
        sealed.clone(),
    )
    .mount(&gw)
    .await;
    answers("decrypt", sealed, json!({ "plaintext": "aGVsbG8=" }))
        .mount(&gw)
        .await;
    let valid = json!({ "valid": true });
    answers(
        "verify",
        json!({ "message": "bXNn", "signature": "c2ln" }),
        valid,
    )
    .mount(&gw)
    .await;
    let kms = async |args: &[&str], input: &'static str| {
        let c = home.cmd(&[&["kms"], args].concat());
        tokio::task::spawn_blocking(move || run(c, input))
            .await
            .unwrap()
    };
    let id = "kms_83nure423j33n0";
    let (code, out, err) = kms(&["encrypt", id, "--context", "Y3R4"], "hello").await;
    assert_eq!(
        (code, out.trim()),
        (0, r#"{"ciphertext":"c2VhbGVk"}"#),
        "{err}"
    );
    let (code, out, _) = kms(&["decrypt", id, "--ciphertext", "c2VhbGVk"], "").await;
    assert_eq!((code, out.trim()), (0, r#"{"plaintext":"aGVsbG8="}"#));
    let (code, out, _) = kms(&["verify", id, "--signature", "c2ln"], "msg").await;
    assert_eq!((code, out.trim()), (0, r#"{"valid":true}"#));
    let (code, _, err) = kms(&["destroy", id], "").await;
    assert!(code == 2 && err.contains("unknown operation"), "{err}");
    let (code, _, err) = kms(&["encrypt", "../orgs"], "hello").await;
    assert!(code == 2 && err.contains("kms_"), "{err}");
    let big = Box::leak("x".repeat(64 * 1024 + 1).into_boxed_str());
    let (code, _, err) = kms(&["encrypt", id], big).await;
    assert!(code == 1 && err.contains("at most 64 KiB"), "{err}");
}

#[test]
fn git_uses_the_gateway_and_asks_smith_for_the_password() {
    let (home, repo) = (Home::new(), Repo::new());
    let before = std::fs::read(repo.0.join(".git/config")).unwrap();
    let smith = |args: &[&str], input: &str| {
        let mut c = home.cmd(args);
        c.current_dir(&repo.0);
        run(c, input)
    };
    let gateway = "https://gw.acme.test";
    let setup = [
        "git",
        "setup",
        "--repo",
        "--gateway",
        gateway,
        "--host",
        "Git.Acme.test",
    ];
    for _ in 0..2 {
        let (code, out, err) = smith(&setup, "");
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("Git for github.com, git.acme.test now goes through"),
            "{out}"
        );
    }
    // Real Git, asked where it would go: the include is there once, and holds no token.
    let git = |args: &[&str]| String::from_utf8(repo.git(args).stdout).unwrap();
    assert_eq!(
        git(&["config", "--get-all", "include.path"])
            .lines()
            .count(),
        1
    );
    repo.git(&["remote", "add", "origin", "https://github.com/acme/app.git"]);
    let to = git(&["remote", "get-url", "origin"]);
    assert_eq!(
        to.trim(),
        "https://gw.acme.test/git/github.com/acme/app.git"
    );
    let include = std::fs::read_to_string(home.0.join("git/gateway.gitconfig")).unwrap();
    assert!(include.contains("!smith git gateway-credential") && !include.contains(TOKEN));

    // Git asks for the password only here, and only `get` is answered.
    let ask = "protocol=https\nhost=gw.acme.test\n\n";
    let (code, out, err) = smith(&["git", "gateway-credential", "get"], ask);
    assert!(code == 1 && out.is_empty(), "not signed in: {err}");
    signed_in(&home, gateway, LATER);
    let (code, out, _) = smith(&["git", "gateway-credential", "get"], ask);
    assert_eq!(code, 0);
    assert_eq!(out, format!("username=locksmith-agent\npassword={TOKEN}\n"));
    // Run by an agent, it says which conversation Git is used in.
    let mut asked = home.cmd(&["git", "gateway-credential", "get"]);
    asked.env("CLAUDE_CODE_SESSION_ID", "c-1");
    let (_, out, _) = run(asked, ask);
    assert_eq!(
        out,
        format!("username=conversation=c-1\npassword={TOKEN}\n")
    );
    let (code, out, _) = smith(&["git", "gateway-credential", "store"], ask);
    assert_eq!((code, out.as_str()), (0, ""));

    repo.git(&["remote", "remove", "origin"]);
    let (code, _, err) = smith(&["git", "teardown", "--repo"], "");
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read(repo.0.join(".git/config")).unwrap(), before);
    assert!(!home.0.join("git/gateway.gitconfig").exists());

    for bad in ["http://gw.acme.test", "not a url"] {
        let (code, _, err) = smith(&["git", "setup", "--repo", "--gateway", bad], "");
        assert!(code == 2 && !err.is_empty(), "{bad}: {err}");
    }
    let odd = [
        "git",
        "setup",
        "--repo",
        "--gateway",
        gateway,
        "--host",
        "a\"]b",
    ];
    let (code, _, err) = smith(&odd, "");
    assert!(code == 2 && err.contains("invalid host"), "{err}");
}

#[test]
fn a_database_client_gets_the_token_in_its_environment_only() {
    let home = Home::new();
    let smith = |args: &[&str]| {
        let mut c = home.cmd(&[&["db", "connect", "orders", "--gateway"], args].concat());
        // Would send libpq elsewhere, or have it read another password.
        c.env("PGHOSTADDR", "203.0.113.9").env("PGPASSFILE", "/x");
        run(c, "")
    };
    let gw = "https://gw.acme.test:6432";
    let (code, _, err) = smith(&[gw]);
    assert!(code != 0 && err.contains("smith login --agent"), "{err}");
    signed_in(&home, "https://gw.acme.test", LATER);

    let (code, out, err) = smith(&[gw]);
    let shown = "PGHOST=gw.acme.test\nPGPORT=6432\nPGDATABASE=orders\nPGSSLMODE=verify-full\n";
    assert_eq!((code, out.as_str()), (0, shown));
    assert!(err.contains("not printed") && !err.contains(TOKEN), "{err}");

    let ca = home.0.join("ca.pem");
    std::fs::write(&ca, "x").unwrap();
    let ca = ca.display().to_string();
    let show = "echo $PGHOST $PGPORT $PGDATABASE $PGSSLROOTCERT $PGPASSWORD [$PGHOSTADDR$PGPASSFILE]; exit 7";
    let (code, out, _) = smith(&["gw.acme.test", "--ca-cert", &ca, "--", "sh", "-c", show]);
    assert_eq!(code, 7, "the client's own exit code");
    assert_eq!(
        out.trim(),
        format!("gw.acme.test 5432 orders {ca} {TOKEN} []")
    );

    let (code, _, err) = smith(&[gw, "--sslmode", "require"]);
    assert!(
        code == 0 && err.contains("does not verify the gateway's certificate"),
        "{err}"
    );
    let (code, _, err) = smith(&[gw, "--ca-cert", "/nonexistent.pem"]);
    assert!(code == 5 && err.contains("--ca-cert"), "{err}");
    let (code, _, err) = smith(&[gw, "--", "/nonexistent/psql"]);
    assert!(code == 5 && err.contains("cannot run"), "{err}");
    let (code, _, err) = smith(&["https://user:pw-CANARY@gw.acme.test"]);
    assert!(code == 2 && !err.contains("CANARY"), "{err}");
}
