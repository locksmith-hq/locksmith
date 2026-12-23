//! The `locksmith` command as an operator runs it: the real binary, with a Postgres of its own (roles belong to the
//! whole server) and settings in the environment. What each command prints, and that a failure says why without a
//! password in it. Needs Docker (`ls-pg-test`).

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use ls_control_plane::db::sql::PgConnection;
use ls_pg_test::{BOOTSTRAP_PASSWORD, BOOTSTRAP_USER, Pg};
use sqlx_core::connection::Connection as _;

fn locksmith(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_locksmith"));
    for (k, _) in std::env::vars() {
        if k.starts_with("LOCKSMITH") || k.starts_with("DATABASE") {
            c.env_remove(k);
        }
    }
    c.args(args).envs(env.iter().copied());
    c
}

/// Exit code, stdout and stderr.
fn run(args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = locksmith(args, env).output().unwrap();
    (
        status.code().unwrap(),
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

fn owner_url(pg: &Pg) -> String {
    format!(
        "postgres://{BOOTSTRAP_USER}:{BOOTSTRAP_PASSWORD}@127.0.0.1:{}/postgres",
        pg.port
    )
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn text(path: &Path) -> String {
    path.display().to_string()
}

#[test]
fn a_mistyped_command_shows_the_usage_and_help_is_no_error() {
    let (code, out, err) = run(&["start"], &[]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.starts_with("unknown command: start") && err.contains("usage: locksmith"));
    let (code, out, _) = run(&["help"], &[]);
    assert!(code == 0 && out.contains("audit-login on|off"), "{out}");
    let (code, out, _) = run(&["version"], &[]);
    assert_eq!(code, 0);
    assert_eq!(
        out.trim(),
        format!("locksmith {}", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn a_command_without_its_setting_names_the_setting() {
    for args in [
        &["migrate"][..],
        &["sign-in-rules", "reset"],
        &["password-reset-link", "ada@acme.test"],
        &["audit-login", "on"],
    ] {
        let (code, _, err) = run(args, &[]);
        assert!(
            code == 1 && err.contains("DATABASE_OWNER_URL is not set"),
            "{args:?}: {err}"
        );
        let wrong = [("DATABASE_OWNER_URL", "not-a-url-CANARY")];
        let (code, _, err) = run(args, &wrong);
        assert!(
            code == 1 && err.contains("has an invalid value"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("CANARY"), "{err}");
        let gone = [("DATABASE_OWNER_URL", "postgres://u:CANARY@127.0.0.1:1/x")];
        let (code, out, err) = run(args, &gone);
        assert!(code == 1 && !err.is_empty(), "{args:?}");
        assert!(!err.contains("CANARY") && !out.contains("CANARY"), "{err}");
    }
    let (code, _, err) = run(&["keys", "export", "/tmp/never-written"], &[]);
    assert!(
        code == 1 && err.contains("LOCKSMITH_DATA_DIR is not set"),
        "{err}"
    );
    let (code, _, err) = run(&["healthcheck", "http://127.0.0.1:1/readyz"], &[]);
    assert!(
        code == 1 && err.starts_with("unhealthy: cannot connect"),
        "{err}"
    );
}

#[test]
fn the_kubernetes_operator_says_what_a_pod_lacks_and_ends() {
    let token = format!("lskc_CANARY{}", "A".repeat(37));
    let env = [
        ("LOCKSMITH_CLUSTER_URL", "https://locksmith.example.test"),
        ("LOCKSMITH_CLUSTER_TOKEN", token.as_str()),
        ("LOCKSMITH_KUBERNETES_SECRET", "app-secrets"),
    ];
    let (code, out, err) = run(&["kubernetes-operator"], &[]);
    let said = out + &err;
    assert!(
        code == 1 && said.contains("LOCKSMITH_CLUSTER_URL is not set"),
        "{said}"
    );
    let (code, out, err) = run(&["kubernetes-operator"], &env);
    let said = out + &err;
    assert!(
        code == 1 && said.contains("runs in a Kubernetes pod"),
        "{said}"
    );
    assert!(!said.contains("CANARY"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_operator_looks_after_the_database_from_the_terminal() {
    let pg = Pg::start().await;
    let url = owner_url(&pg);
    let env = [("DATABASE_OWNER_URL", url.as_str())];
    for _ in 0..2 {
        // Again changes nothing, so a deploy job can always run it.
        assert_eq!(
            run(&["migrate"], &env),
            (0, "migrations applied\n".into(), String::new())
        );
    }

    // The verifier's login: printed once, it works, and `off` closes it.
    let (code, out, _) = run(&["audit-login", "on"], &env);
    assert_eq!(code, 0);
    let login = |out: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix("LOCKSMITH_AUDIT_DATABASE_URL="))
            .unwrap()
            .to_owned()
    };
    let first = login(&out);
    assert!(PgConnection::connect(&first).await.is_ok());
    let (_, out, _) = run(&["audit-login", "on"], &env);
    let second = login(&out);
    assert!(PgConnection::connect(&second).await.is_ok());
    assert!(PgConnection::connect(&first).await.is_err(), "replaced");
    let (code, out, _) = run(&["audit-login", "off"], &env);
    assert!(code == 0 && out.contains("may no longer log in"), "{out}");
    assert!(PgConnection::connect(&second).await.is_err());

    // An install nobody has signed in to: nothing to reset, and no link to make.
    let (code, out, _) = run(&["sign-in-rules", "reset"], &env);
    assert!(code == 0 && out.contains("0 workspace(s)"), "{out}");
    let (code, out, err) = run(&["password-reset-link", "ada@acme.test"], &env);
    assert!(code == 1 && out.is_empty(), "{out}");
    assert!(err.contains("open the setup link"), "{err}");
}

/// `serve all` on an empty machine: keys are made, the API, the console and the gateway answer, a key backup taken
/// from it restores into a new directory, and a stop signal ends it cleanly.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn serve_all_starts_from_nothing_and_its_keys_can_be_moved() {
    let pg = Pg::start().await;
    let dir = tempfile::tempdir().unwrap();
    let (data, console) = (dir.path().join("data"), dir.path().join("console"));
    std::fs::create_dir(&console).unwrap();
    std::fs::write(console.join("index.html"), "<!doctype html><p>console").unwrap();
    let (api, gateway) = (free_port(), free_port());
    let (data_s, console_s, url) = (text(&data), text(&console), owner_url(&pg));
    let (api_bind, gateway_bind) = (format!("127.0.0.1:{api}"), format!("127.0.0.1:{gateway}"));
    let log = dir.path().join("log");
    let out = std::fs::File::create(&log).unwrap();
    let mut server = locksmith(
        &["serve", "all"],
        &[
            ("DATABASE_OWNER_URL", &url),
            ("LOCKSMITH_DATA_DIR", &data_s),
            ("LOCKSMITH_CONSOLE_DIR", &console_s),
            ("LOCKSMITH_BIND", &api_bind),
            ("LOCKSMITH_GATEWAY_BIND", &gateway_bind),
        ],
    )
    .stdin(Stdio::null())
    .stdout(out.try_clone().unwrap())
    .stderr(out)
    .spawn()
    .unwrap();

    // The command's own healthcheck says when each part is ready, as in the compose file.
    let ready = |port: u16| {
        let url = format!("http://127.0.0.1:{port}/readyz");
        run(&["healthcheck", &url], &[]).0 == 0
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !(ready(api) && ready(gateway)) {
        let ended = server.try_wait().unwrap();
        let log = || std::fs::read_to_string(&log).unwrap();
        assert!(ended.is_none(), "ended: {ended:?}\n{}", log());
        assert!(std::time::Instant::now() < deadline, "not ready\n{}", log());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let get = async |path: &str| {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut s = tokio::net::TcpStream::connect(&api_bind).await.unwrap();
        let ask = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n");
        s.write_all(ask.as_bytes()).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        answer
    };
    assert!(get("/").await.contains("<p>console"));
    let settings = get("/config.json").await;
    assert!(
        settings.contains(r#""sealVerifyingKey":""#),
        "the console can seal values"
    );
    assert!(get("/v1/me").await.starts_with("HTTP/1.0 401"));

    // Back the keys up, and restore them on another machine. The file is the operator's alone.
    let (backup, moved) = (
        text(&dir.path().join("b.json")),
        text(&dir.path().join("moved")),
    );
    let here = [("LOCKSMITH_DATA_DIR", data_s.as_str())];
    let there = [("LOCKSMITH_DATA_DIR", moved.as_str())];
    let (code, out, err) = run(&["keys", "export", &backup], &here);
    assert!(code == 0 && out.contains("local-kek"), "{out}{err}");
    let kek = std::fs::read_to_string(data.join("keys/local-kek")).unwrap();
    assert!(!out.contains(kek.trim()), "names only, never a key");
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&backup).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0);
    let (code, out, err) = run(&["keys", "import", &backup], &there);
    assert!(code == 0 && out.starts_with("restored "), "{out}{err}");
    let restored = std::fs::read_to_string(Path::new(&moved).join("keys/local-kek")).unwrap();
    assert!(restored == kek);
    let (code, _, err) = run(&["keys", "import", &backup], &there);
    assert!(
        code == 1 && !err.is_empty(),
        "keys already there are never replaced"
    );

    let pid = server.id().to_string();
    assert!(Command::new("kill").arg(&pid).status().unwrap().success());
    let ended = tokio::task::spawn_blocking(move || server.wait().unwrap());
    let ended = tokio::time::timeout(Duration::from_secs(60), ended).await;
    assert!(ended.expect("stops when told to").unwrap().success());
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(log.contains("made new keys in") && log.contains("never been exported"));
    assert!(!log.contains(kek.trim()) && !log.contains(BOOTSTRAP_PASSWORD));
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_refuses_a_setting_it_cannot_use() {
    let pg = Pg::start().await;
    let url = owner_url(&pg);
    let dir = tempfile::tempdir().unwrap();
    let data = text(dir.path());
    let missing = text(&dir.path().join("no-console-here"));
    for (setting, value) in [
        ("LOCKSMITH_CORE_SEAL_SIGNING_KEY", "CANARY"),
        ("LOCKSMITH_CONSOLE_DIR", missing.as_str()),
    ] {
        let env = [
            ("DATABASE_OWNER_URL", url.as_str()),
            ("LOCKSMITH_DATA_DIR", &data),
            ("LOCKSMITH_BIND", "127.0.0.1:0"),
            (setting, value),
        ];
        let (code, out, err) = run(&["serve"], &env);
        assert!(code == 1 && out.contains("ERROR"), "{setting}: {out}{err}");
        assert!(
            !out.contains("CANARY") && !err.contains("CANARY"),
            "{setting}"
        );
    }
}
