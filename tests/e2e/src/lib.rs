//! End-to-end tests live in `tests/`. They need the dev stack (`just up`).
//! Shared helpers for those tests (dev-only endpoints; overridable by env).

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use reqwest::{Client, StatusCode};
use serde_json::Value;

/// Repository root.
pub fn root() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/../..")
}

/// Control-plane API base URL (`E2E_API_URL`).
pub fn api() -> String {
    env::var("E2E_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into())
}

/// WireMock base URL (`E2E_WIREMOCK_URL`).
pub fn wiremock() -> String {
    env::var("E2E_WIREMOCK_URL").unwrap_or_else(|_| "http://127.0.0.1:8089".into())
}

/// Floci (local AWS stand-in, `floci` in compose) base URL (`FLOCI_URL`).
pub fn floci() -> String {
    env::var("FLOCI_URL").unwrap_or_else(|_| "http://127.0.0.1:4566".into())
}

/// `prefix` plus a nanosecond timestamp, for names that must not collide between runs.
pub fn uniq(prefix: &str) -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{t}")
}

/// A fresh canary value, minted by the leak oracle into the gitignored canary file. Never print it.
pub fn mint_canary() -> String {
    let file = env::var("LOCKSMITH_CANARIES")
        .unwrap_or_else(|_| format!("{}/infra/compose/.canaries", root()));
    let out = Command::new("python3")
        .args([
            "-I",
            &format!("{}/tests/kit/oracle.py", root()),
            "canary-new",
            "--file",
            &file,
        ])
        .output()
        .expect("run oracle");
    assert!(out.status.success(), "oracle canary-new failed");
    std::fs::read_to_string(&file)
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .to_owned()
}

/// A `POST` to the API, which must answer `expected`. `org` is who asks: the dev org header.
pub async fn cp_status(
    c: &Client,
    path: &str,
    org: Option<&str>,
    body: Value,
    expected: StatusCode,
) -> Value {
    let mut req = c.post(format!("{}{path}", api())).json(&body);
    if let Some(o) = org {
        req = req.header("X-Locksmith-Dev-Org", o);
    }
    let r = req
        .send()
        .await
        .expect("reach locksmith-api (is `just api` running?)");
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    assert_eq!(status, expected, "POST {path}");
    v
}

/// [`cp_status`] for a request that creates something.
pub async fn cp(c: &Client, path: &str, org: Option<&str>, body: Value) -> Value {
    cp_status(c, path, org, body, StatusCode::CREATED).await
}

pub fn id_of(v: &Value) -> String {
    v["id"].as_str().unwrap().to_owned()
}

/// A program of this repository: the path in `var`, or the debug build.
pub fn bin(name: &str, var: &str) -> String {
    env::var(var).unwrap_or_else(|_| format!("{}/target/debug/{name}", root()))
}

/// Every file under `dir`, recursively.
pub fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                files(&p, out);
            } else {
                out.push(p);
            }
        }
    }
}

/// A program run as an agent that knows nothing but its home and where Locksmith is.
pub fn agent_cmd(program: &str, home: &Path, gw: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("LOCKSMITH_HOME", home.join(".locksmith"))
        .env("LOCKSMITH_CONTROL_PLANE_URL", api())
        .env("LOCKSMITH_GATEWAY_URL", gw);
    c
}

/// What the gateway and the control plane of the dev stack know each other by.
pub const SERVICE_TOKEN: &str = "dev-only-gateway-service-token-0123456789";

/// A program a test started, which ends with the test.
pub struct Proc(pub Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A gateway on a port of its own.
pub struct Gateway {
    _child: Proc,
    /// Its address, `http://127.0.0.1:<port>`.
    pub base: String,
}

/// A port that nothing listens on.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the built gateway for the dev stack with `bindings` and what `more` sets, and waits for `/readyz`.
pub async fn start_gateway(c: &Client, bindings: &str, more: impl FnOnce(&mut Command)) -> Gateway {
    let dir = env::temp_dir().join(uniq("gateway-e2e"));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("bindings.toml");
    std::fs::write(&path, bindings).unwrap();
    start_gateway_on(c, free_port(), |cmd| {
        cmd.env("LOCKSMITH_GATEWAY_BINDINGS", &path);
        more(cmd);
    })
    .await
}

/// [`start_gateway`] on a given port and without bindings. What `more` sets wins.
pub async fn start_gateway_on(c: &Client, port: u16, more: impl FnOnce(&mut Command)) -> Gateway {
    let mut cmd = Command::new(bin("locksmith-gateway", "LOCKSMITH_GATEWAY_BIN"));
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    cmd.env("LOCKSMITH_GATEWAY_BIND", format!("127.0.0.1:{port}"))
        .env(
            "DATABASE_URL",
            "postgres://locksmith_app:locksmith-app-dev-only@127.0.0.1:5432/locksmith",
        )
        .env("LOCKSMITH_GATEWAY_SERVICE_TOKEN", SERVICE_TOKEN)
        .env("LOCKSMITH_CONTROL_PLANE_URL", api())
        .env("OPENBAO_ADDR", "http://127.0.0.1:8200")
        .env("OPENBAO_GATEWAY_TOKEN", "dev-only-gateway");
    more(&mut cmd);
    let child = cmd
        .spawn()
        .expect("start locksmith-gateway (`cargo build -p ls-gateway --bin locksmith-gateway`)");
    let gw = Gateway {
        _child: Proc(child),
        base: format!("http://127.0.0.1:{port}"),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(r) = c.get(format!("{}/readyz", gw.base)).send().await
            && r.status().is_success()
        {
            return gw;
        }
        assert!(Instant::now() < deadline, "gateway did not become ready");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
