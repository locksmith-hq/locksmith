//! `locksmith-core` as a process: it serves with its settings from the environment, signs audit checkpoints with both
//! keys through OpenBao, and refuses to start on a setting it cannot use, naming it and never its value.

use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "core-token-for-tests";

fn core(env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_locksmith-core"));
    for (k, _) in std::env::vars() {
        if k.starts_with("LOCKSMITH") || k.starts_with("OTEL") {
            c.env_remove(k);
        }
    }
    c.envs(env.iter().copied()).stdin(Stdio::null());
    c
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the core with `env` on a free port and wait until it answers. Returns its address.
async fn start(env: &[(&str, &str)]) -> (Running, String) {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let bind = format!("127.0.0.1:{port}");
    let base = [
        ("LOCKSMITH_CORE_BIND", bind.as_str()),
        ("LOCKSMITH_CORE_SERVICE_TOKEN", TOKEN),
    ];
    let child = core(&[&base[..], env].concat())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let running = Running(child);
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(&bind).await.is_ok() {
            return (running, bind);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the core did not listen");
}

/// Status and JSON body of one request.
async fn send(addr: &str, line: &str, token: &str, body: &str) -> (u16, Value) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{line} HTTP/1.0\r\nhost: core\r\nauthorization: Bearer {token}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn seed(n: u8) -> String {
    B64.encode([n; 32])
}

#[tokio::test]
async fn the_process_serves_with_the_keys_it_is_given() {
    let (agent, seal, kek) = (seed(1), seed(2), seed(3));
    let (_running, addr) = start(&[
        ("LOCKSMITH_CORE_AGENT_SIGNING_KEY", &agent),
        ("LOCKSMITH_CORE_SEAL_SIGNING_KEY", &seal),
        ("LOCKSMITH_LOCAL_KEK", &kek),
    ])
    .await;
    let ids = json!({"agent_id": "11111111-1111-4111-8111-111111111111",
                     "org_id": "22222222-2222-4222-8222-222222222222"})
    .to_string();
    let mint = "POST /v1/agent-tokens/mint";
    assert_eq!(send(&addr, mint, "another", &ids).await.0, 401);
    let (status, v) = send(&addr, mint, TOKEN, &ids).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["token_type"], "Bearer");
}

#[tokio::test]
async fn a_checkpoint_is_signed_by_openbao_and_by_the_post_quantum_key() {
    let bao = MockServer::start().await;
    let sign = |len: usize| {
        let signature = format!("vault:v3:{}", B64.encode(vec![7u8; len]));
        ResponseTemplate::new(200).set_body_json(json!({"data": {"signature": signature}}))
    };
    let at = || {
        Mock::given(method("POST"))
            .and(path("/v1/transit/sign/audit-checkpoint"))
            .and(header("x-vault-token", "bao-token"))
    };
    at().respond_with(sign(64))
        .up_to_n_times(1)
        .mount(&bao)
        .await;
    at().respond_with(sign(63)).mount(&bao).await;
    let (uri, ml_dsa) = (bao.uri(), seed(9));
    let (_running, addr) = start(&[
        ("LOCKSMITH_CORE_OPENBAO_ADDR", &uri),
        ("LOCKSMITH_CORE_OPENBAO_TOKEN", "bao-token"),
        ("LOCKSMITH_CORE_CHECKPOINT_ML_DSA_SEED", &ml_dsa),
    ])
    .await;
    let body = json!({"org_id": "11111111-1111-4111-8111-111111111111", "seq": 7,
                      "hash": "ab".repeat(32), "at": "2026-11-17T12:00:00Z"})
    .to_string();
    let ask = "POST /v1/audit/checkpoints";
    let (status, v) = send(&addr, ask, TOKEN, &body).await;
    assert_eq!(status, 200, "{v}");
    let signature = B64.decode(v["signature"].as_str().unwrap()).unwrap();
    assert_eq!(signature.len(), 64 + 3309, "Ed25519, then ML-DSA-65");
    assert_eq!(signature[..64], [7u8; 64]);
    assert!(
        v["key_id"].as_str().unwrap().contains("audit-checkpoint:3"),
        "{v}"
    );
    // A signature that is not one never reaches the ledger.
    assert_eq!(send(&addr, ask, TOKEN, &body).await.0, 503);
}

#[test]
fn a_setting_it_cannot_use_stops_the_start_and_is_never_repeated() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = busy.local_addr().unwrap().to_string();
    let arn = "arn:aws:kms:us-east-1:111122223333:key/k";
    for (env, says) in [
        (vec![], "LOCKSMITH_CORE_SERVICE_TOKEN is required"),
        (
            vec![("LOCKSMITH_CORE_DATABASE_URL", "CANARY")],
            "invalid database url",
        ),
        (
            vec![("LOCKSMITH_CORE_AGENT_SIGNING_KEY", "CANARY")],
            "invalid agent signing key",
        ),
        (
            vec![("LOCKSMITH_CORE_SEAL_SIGNING_KEY", "CANARY")],
            "invalid seal signing key",
        ),
        (
            vec![("LOCKSMITH_LOCAL_KEK", "CANARY")],
            "invalid DEK key management",
        ),
        (
            vec![
                ("LOCKSMITH_CORE_OPENBAO_ADDR", "http://127.0.0.1:8200"),
                ("LOCKSMITH_CORE_OPENBAO_TOKEN", "t"),
                ("LOCKSMITH_CORE_CHECKPOINT_ML_DSA_SEED", "CANARY"),
            ],
            "invalid checkpoint signing",
        ),
        (
            vec![
                ("LOCKSMITH_CORE_OPENBAO_ADDR", "http://127.0.0.1:8200"),
                ("LOCKSMITH_CORE_OPENBAO_DEK_TOKEN", "t"),
                ("LOCKSMITH_CORE_DEK_KEY", "CANARY/../x"),
            ],
            "invalid DEK key management",
        ),
        (
            vec![
                ("LOCKSMITH_CORE_AWS_KMS_KEY_ARN", arn),
                ("AWS_REGION", "us-east-1"),
                ("AWS_ACCESS_KEY_ID", ""),
                ("AWS_SECRET_ACCESS_KEY", ""),
            ],
            "invalid DEK key management",
        ),
        (vec![("LOCKSMITH_CORE_BIND", taken.as_str())], "cannot bind"),
    ] {
        let token = [("LOCKSMITH_CORE_SERVICE_TOKEN", TOKEN)];
        let base = if env.is_empty() { &[][..] } else { &token[..] };
        let out = core(&[base, &env].concat()).output().unwrap();
        let log = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(1), "{says}: {log}");
        assert!(log.contains(says), "{says}: {log}");
        assert!(!log.contains("CANARY") && !log.contains(TOKEN), "{log}");
    }
}

#[test]
fn the_verifying_key_of_a_seed_is_printed_and_a_bad_seed_is_not() {
    let ask = |seed: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_seal-verifying-key"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(seed.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    let good = ask(&seed(5));
    let key = B64.decode(good.stdout.trim_ascii()).unwrap();
    assert_eq!(key.len(), 32 + 1952, "Ed25519, then ML-DSA-65");
    let both = ask(&format!("{},{}", seed(5), seed(6)));
    let both = String::from_utf8(both.stdout).unwrap();
    let (first, second) = both.trim().split_once(',').unwrap();
    assert_eq!(B64.decode(first).unwrap(), key);
    assert_ne!(first, second);
    let bad = ask("CANARY");
    assert!(!bad.status.success() && bad.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("CANARY"));
}
