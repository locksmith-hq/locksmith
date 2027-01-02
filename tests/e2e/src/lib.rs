//! End-to-end tests live in `tests/`. They need the dev stack (`just up`).
//! Shared helpers for those tests (dev-only endpoints; overridable by env).

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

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
