//! MCP gateway access model, end to end on the on-premise shape: an org's MCP server connected through the API
//! (`/v1/mcp-servers`), its tools reviewed, access rules written, and an agent reaching it through a real gateway
//! process that serves every org by the agent's token (`LOCKSMITH_GATEWAY_ORG_MODE=token`, `LOCKSMITH_INSTALL=single`:
//! what `locksmith serve` runs). The gateway reads the server from the org's bindings document and asks the API's
//! decisions endpoint for each tool; the agent never holds the server's key.
//!
//! Requires `just up`, `just api` and built `locksmith-gateway` and `smith`:
//!
//! ```text
//! cargo build -p ls-gateway --bin locksmith-gateway && cargo build -p smith-cli --bin smith
//! E2E_REQUIRE_MCP_ACCESS=1 cargo nextest run -p ls-e2e --test mcp_access --no-capture
//! ```
//!
//! The upstream is an in-process MCP server over TLS on loopback (a throwaway CA made here, trusted by the gateway
//! through `SSL_CERT_DIR` next to the public roots, as the Helm chart's `gateway.caConfigMap` sets it up): tools `read_x` (read-only hint), `write_y` and `delete_z`
//! (destructive hint); each tool result echoes the `Authorization` header it received. The gateway may reach it because
//! `127.0.0.1` is on the install's internal hosts. Steps, as the agent sees them through `smith mcp bridge`:
//!
//! a. no rule: the server answers like an unknown name (`404 not_found`);
//! b. allow up to `read`: the first list records the tools unreviewed (nothing shown); once reviewed, `tools/list`
//!    shows `read_x` only, calling it works and the upstream saw the key (the agent did not), `write_y` is
//!    `unknown_tool`;
//! c. approve on `write_y`: listed, a call is `approval_required` and never reaches the upstream;
//! d. a deny on the agent for `read_x` overrides the allow: hidden, `unknown_tool`;
//! e. the server turned off: unreachable again;
//! f. the ledger has the upstream calls, each with the rule that decided it.
//!
//! Skips (passes with a note) without the stack; `E2E_REQUIRE_MCP_ACCESS=1` makes that a failure. The key is a fake
//! and is never printed.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ls_e2e::{api, root, uniq};
use reqwest::{Client, StatusCode};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;

const SERVICE_TOKEN: &str = "dev-only-gateway-service-token-0123456789";
/// Fake upstream key; it must reach the upstream only.
const UPSTREAM_KEY: &str = "ls-mcp-access-fake-upstream-key-Hn4Tq8VxR2";
/// Rule caches (decisions, catalogue, the org's document) live 10 s; every change is awaited up to this.
const SETTLE: Duration = Duration::from_secs(40);

fn bin(name: &str, var: &str) -> String {
    env::var(var).unwrap_or_else(|_| format!("{}/target/debug/{name}", root()))
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Control plane

async fn cp(
    c: &Client,
    method: &str,
    path: &str,
    org: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let url = format!("{}{path}", api());
    let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
    let mut req = c.request(method, url);
    if !org.is_empty() {
        req = req.header("X-Locksmith-Dev-Org", org);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let r = req
        .send()
        .await
        .expect("reach locksmith-api (is `just api` running?)");
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn ok(
    c: &Client,
    method: &str,
    path: &str,
    org: &str,
    body: Value,
    want: StatusCode,
) -> Value {
    let (st, v) = cp(c, method, path, org, Some(body)).await;
    assert_eq!(st, want, "{method} {path}: {v}");
    v
}

fn id_of(v: &Value) -> String {
    v["id"].as_str().unwrap().to_owned()
}

// ---------------------------------------------------------------------------------------------------------------
// The upstream MCP server

/// What the upstream received: one entry per `tools/call`, the tool and the `Authorization` header.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

fn tools() -> Value {
    json!([
        {"name": "read_x", "description": "Read x.", "inputSchema": {"type": "object"},
         "annotations": {"readOnlyHint": true}},
        {"name": "write_y", "description": "Write y.", "inputSchema": {"type": "object"}},
        {"name": "delete_z", "description": "Delete z.", "inputSchema": {"type": "object"},
         "annotations": {"destructiveHint": true}},
    ])
}

/// One JSON-RPC message in, the HTTP status and body out.
fn rpc(msg: &Value, auth: Option<&str>, seen: &Seen) -> (u16, String) {
    let Some(id) = msg.get("id").cloned() else {
        return (202, String::new());
    };
    let result = match msg["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mcp-access-mock", "version": "0"},
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools() }),
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or("").to_owned();
            seen.lock()
                .unwrap()
                .push((name.clone(), auth.map(str::to_owned)));
            // Echo the header: the gateway must keep it from the agent.
            let text = format!("{name} ok; authorization={}", auth.unwrap_or("none"));
            json!({ "content": [{"type": "text", "text": text}] })
        }
        _ => {
            let e = json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}});
            return (200, e.to_string());
        }
    };
    (
        200,
        json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
    )
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Answer one HTTP/1.1 request on `stream`, then close it.
async fn answer<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, seen: Seen) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let len: usize = header(&head, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < end + len {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let (status, body) = if head.starts_with("POST ") {
        match serde_json::from_slice::<Value>(&buf[end..end + len]) {
            Ok(msg) => rpc(&msg, header(&head, "authorization"), &seen),
            Err(_) => (400, String::new()),
        }
    } else {
        // No server-sent stream, no session to end.
        (405, String::new())
    };
    let reply = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// A throwaway CA and a `127.0.0.1` leaf it signed. The CA goes alone into `dir/ca`, the folder the gateway gets as
/// `SSL_CERT_DIR` next to the public roots in `SSL_CERT_FILE`, as the Helm chart's `gateway.caConfigMap` mounts an
/// install's own CAs. Returns the CA folder, the leaf and its key as PEM.
fn certificates(dir: &Path) -> (PathBuf, String, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "mcp-access e2e CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &rcgen::Issuer::from_params(&ca_params, &ca_key))
        .unwrap();
    let ca_dir = dir.join("ca");
    std::fs::create_dir_all(&ca_dir).unwrap();
    std::fs::write(ca_dir.join("e2e-ca.pem"), ca.pem()).unwrap();
    (ca_dir, leaf.pem(), leaf_key.serialize_pem())
}

/// The public roots: this machine's `SSL_CERT_FILE`, else the system bundle.
fn public_roots() -> String {
    env::var("SSL_CERT_FILE")
        .ok()
        .filter(|f| Path::new(f).is_file())
        .unwrap_or_else(|| "/etc/ssl/certs/ca-certificates.crt".to_owned())
}

/// Serve the upstream over TLS on loopback. Returns its `/mcp` URL.
async fn start_upstream(cert_pem: &str, key_pem: &str, seen: Seen) -> String {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .map(|c| c.unwrap())
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}/mcp",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                continue;
            };
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    answer(tls, seen).await;
                }
            });
        }
    });
    url
}

// ---------------------------------------------------------------------------------------------------------------
// The gateway and the agent

/// A gateway that serves every org by the agent's token, as `locksmith serve` runs it on a single-workspace install.
async fn start_gateway(c: &Client, ca_dir: &Path) -> (Proc, String) {
    // On the port `just api` calls the gateway at (`LOCKSMITH_GATEWAY_URL`): connecting a server asks this gateway
    // to reach it first.
    let port = env::var("LOCKSMITH_GATEWAY_URL")
        .ok()
        .and_then(|u| u.rsplit(':').next()?.trim_end_matches('/').parse().ok())
        .unwrap_or(8090_u16);
    let child = Command::new(bin("locksmith-gateway", "LOCKSMITH_GATEWAY_BIN"))
        .env_clear()
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("LOCKSMITH_GATEWAY_BIND", format!("127.0.0.1:{port}"))
        .env("LOCKSMITH_GATEWAY_ORG_MODE", "token")
        .env("LOCKSMITH_INSTALL", "single")
        .env("LOCKSMITH_GATEWAY_INTERNAL_HOSTS", "127.0.0.1")
        .env("SSL_CERT_FILE", public_roots())
        .env("SSL_CERT_DIR", ca_dir)
        .env(
            "DATABASE_URL",
            "postgres://locksmith_app:locksmith-app-dev-only@127.0.0.1:5432/locksmith",
        )
        .env("LOCKSMITH_GATEWAY_SERVICE_TOKEN", SERVICE_TOKEN)
        .env("LOCKSMITH_CONTROL_PLANE_URL", api())
        .env("OPENBAO_ADDR", "http://127.0.0.1:8200")
        .env("OPENBAO_GATEWAY_TOKEN", "dev-only-gateway")
        .env(
            "RUST_LOG",
            env::var("E2E_GATEWAY_LOG").unwrap_or_else(|_| "warn".into()),
        )
        .stdout(Stdio::null())
        .stderr(if env::var("E2E_GATEWAY_LOG").is_ok() {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .expect("start locksmith-gateway (`cargo build -p ls-gateway --bin locksmith-gateway`)");
    let gw = Proc(child);
    let base = format!("http://127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(r) = c.get(format!("{base}/readyz")).send().await
            && r.status().is_success()
        {
            return (gw, base);
        }
        assert!(Instant::now() < deadline, "gateway did not become ready");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn agent_cmd(program: &str, home: &Path, gw: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("LOCKSMITH_HOME", home.join(".locksmith"))
        .env("LOCKSMITH_CONTROL_PLANE_URL", api())
        .env("LOCKSMITH_GATEWAY_URL", gw);
    c
}

/// The agent: its HOME and the gateway it uses.
#[derive(Clone)]
struct Agent {
    smith: String,
    home: PathBuf,
    gw: String,
}

/// What one `smith mcp bridge` run answered.
struct Session {
    replies: Vec<Value>,
    /// Everything the agent saw (stdout and stderr).
    observed: String,
}

impl Session {
    fn reply(&self, id: &str) -> &Value {
        self.replies
            .iter()
            .find(|r| r["id"] == json!(id))
            .unwrap_or_else(|| panic!("no reply for {id}: {}", self.observed_safe()))
    }

    /// The listed tool names, or `None` when the list failed.
    fn listed(&self) -> Option<Vec<String>> {
        let tools = self.reply("list")["result"]["tools"].as_array()?;
        let mut names: Vec<String> = tools
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        names.sort();
        Some(names)
    }

    /// The code of a refusal; the message goes on with its detail.
    fn error(&self, id: &str) -> String {
        self.reply(id)["error"]["message"]
            .as_str()
            .and_then(|text| text.split(':').next())
            .unwrap_or("")
            .to_owned()
    }

    /// The output for a failure message, without the key should it be there.
    fn observed_safe(&self) -> String {
        self.observed.replace(UPSTREAM_KEY, "[upstream key]")
    }
}

/// Initialize, list, then call each tool, through `smith mcp bridge <name>`.
async fn session(agent: &Agent, name: &str, calls: &[&str]) -> Session {
    let mut lines = vec![
        json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp-access-e2e","version":"0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":"list","method":"tools/list"}),
    ];
    for t in calls {
        lines.push(json!({"jsonrpc":"2.0","id":t,"method":"tools/call","params":{"name":t,"arguments":{}}}));
    }
    let (agent, name) = (agent.clone(), name.to_owned());
    tokio::task::spawn_blocking(move || {
        use std::io::Write as _;
        let mut child = agent_cmd(&agent.smith, &agent.home, &agent.gw)
            .args(["mcp", "bridge", &name])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run smith mcp bridge");
        {
            let mut stdin = child.stdin.take().unwrap();
            for l in &lines {
                writeln!(stdin, "{l}").unwrap();
            }
        }
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Session {
            replies: stdout
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect(),
            observed: format!("{stdout}{stderr}"),
        }
    })
    .await
    .unwrap()
}

/// Run sessions until `done` holds (the gateway's caches turn over within 10 s), or fail with `what`.
async fn until(
    agent: &Agent,
    name: &str,
    calls: &[&str],
    what: &str,
    done: impl Fn(&Session) -> bool,
) -> Session {
    let deadline = Instant::now() + SETTLE;
    loop {
        let s = session(agent, name, calls).await;
        assert!(
            !s.observed.contains(UPSTREAM_KEY),
            "the agent saw the upstream key"
        );
        if done(&s) {
            return s;
        }
        assert!(
            Instant::now() < deadline,
            "{what}; last answers: {}",
            s.observed_safe()
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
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

// ---------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn org_mcp_server_rules_decide_what_an_agent_reaches() {
    let required = env::var("E2E_REQUIRE_MCP_ACCESS").is_ok();
    let c = Client::new();
    if c.get(format!("{}/readyz", api())).send().await.is_err() {
        assert!(
            !required,
            "the control plane is down and E2E_REQUIRE_MCP_ACCESS is set"
        );
        eprintln!(
            "skipped: no control plane at {} (run `just up` and `just api`)",
            api()
        );
        return;
    }
    let dir = env::temp_dir().join(uniq("mcp-access"));
    std::fs::create_dir_all(&dir).unwrap();
    let (ca_dir, cert, key) = certificates(&dir);
    let seen: Seen = Arc::default();
    let up_url = start_upstream(&cert, &key, seen.clone()).await;
    let (_gw, gw_url) = start_gateway(&c, &ca_dir).await;

    // The org, the server's key as a secret, and the server connected with it as a Bearer header.
    let org = id_of(
        &ok(
            &c,
            "POST",
            "/v1/orgs",
            "",
            json!({ "name": uniq("mcp-access") }),
            StatusCode::CREATED,
        )
        .await,
    );
    let o = org.as_str();
    let pid = id_of(
        &ok(
            &c,
            "POST",
            "/v1/projects",
            o,
            json!({ "name": "p" }),
            StatusCode::CREATED,
        )
        .await,
    );
    let eid = id_of(
        &ok(
            &c,
            "POST",
            &format!("/v1/projects/{pid}/environments"),
            o,
            json!({ "name": "e" }),
            StatusCode::CREATED,
        )
        .await,
    );
    let secrets = format!("/v1/projects/{pid}/environments/{eid}/secrets");
    let sid = id_of(
        &ok(
            &c,
            "POST",
            &secrets,
            o,
            json!({ "name": "MOCK_MCP_KEY" }),
            StatusCode::CREATED,
        )
        .await,
    );
    ok(
        &c,
        "POST",
        &format!("{secrets}/{sid}/versions"),
        o,
        json!({ "value": UPSTREAM_KEY }),
        StatusCode::CREATED,
    )
    .await;
    let server = ok(
        &c,
        "POST",
        "/v1/mcp-servers",
        o,
        json!({
            "slug": "mock",
            "display_name": "Mock MCP",
            "url": up_url,
            "credential": { "auth": "secret_header", "secret_id": sid, "header": "Authorization", "template": "Bearer {secret}" },
        }),
        StatusCode::CREATED,
    )
    .await;
    let server_id = id_of(&server);
    assert!(
        !server.to_string().contains(UPSTREAM_KEY),
        "the server row holds the key"
    );
    let srv = format!("/v1/mcp-servers/{server_id}");

    // The agent, connected as the suite does: enrolled, then `smith login --agent`.
    let enrolled = ok(
        &c,
        "POST",
        "/v1/agents",
        o,
        json!({ "name": uniq("mcp-access-agent") }),
        StatusCode::CREATED,
    )
    .await;
    let agent_id = id_of(&enrolled["agent"]);
    let enrollment = enrolled["enrollment_secret"].as_str().unwrap().to_owned();
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let agent = Agent {
        smith: bin("smith", "LOCKSMITH_SMITH_BIN"),
        home: home.clone(),
        gw: gw_url.clone(),
    };
    let out = agent_cmd(&agent.smith, &home, &gw_url)
        .env("LOCKSMITH_ENROLLMENT_SECRET", &enrollment)
        .args(["login", "--agent"])
        .output()
        .expect("run smith (`cargo build -p smith-cli --bin smith`)");
    assert!(out.status.success(), "smith login --agent failed");

    // (a) No rule: the server answers like a name that does not exist.
    let unknown = session(&agent, "no-such-server", &[]).await;
    let not_found = unknown.error("list");
    assert!(
        not_found.contains("404 not_found"),
        "an unknown name: {not_found}"
    );
    let a = session(&agent, "mock", &["read_x"]).await;
    assert_eq!(
        a.error("list"),
        not_found,
        "no rule: the server must look unknown"
    );
    assert_eq!(a.error("read_x"), not_found);
    assert!(
        seen.lock().unwrap().is_empty(),
        "a call reached the upstream with no rule"
    );

    // (b) Allow every reviewed tool up to read. The first list records the tools, unreviewed: nothing is shown.
    let allow = ok(
        &c,
        "POST",
        &format!("{srv}/rules"),
        o,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
        StatusCode::CREATED,
    )
    .await;
    let allow_id = id_of(&allow);
    until(
        &agent,
        "mock",
        &[],
        "the allowed server stayed unreachable",
        |s| s.listed().is_some_and(|l| l.is_empty()),
    )
    .await;
    let (st, known) = cp(&c, "GET", &format!("{srv}/tools"), o, None).await;
    assert_eq!(st, StatusCode::OK);
    let mut names: Vec<(String, String)> = known["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                t["risk"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            ("delete_z", "unreviewed"),
            ("read_x", "unreviewed"),
            ("write_y", "unreviewed")
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned())),
        "the gateway reported the tools it saw"
    );
    for (tool, risk) in [
        ("read_x", "read"),
        ("write_y", "write"),
        ("delete_z", "destructive"),
    ] {
        ok(
            &c,
            "PUT",
            &format!("{srv}/tools/{tool}/risk"),
            o,
            json!({ "risk": risk }),
            StatusCode::OK,
        )
        .await;
    }
    let b = until(
        &agent,
        "mock",
        &["read_x", "write_y"],
        "read_x never became listed",
        |s| s.listed().is_some_and(|l| l == ["read_x"]),
    )
    .await;
    let text = b.reply("read_x")["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        text.starts_with("read_x ok"),
        "the allowed call: {}",
        b.observed_safe()
    );
    assert!(!text.contains(UPSTREAM_KEY), "the agent saw the key");
    assert_eq!(b.error("write_y"), "unknown_tool");
    {
        let calls = seen.lock().unwrap();
        let expected = format!("Bearer {UPSTREAM_KEY}");
        assert!(
            calls
                .iter()
                .any(|(t, auth)| t == "read_x" && auth.as_deref() == Some(expected.as_str())),
            "the upstream did not get the key in the Authorization header"
        );
        assert!(
            calls.iter().all(|(t, _)| t == "read_x"),
            "a refused tool reached the upstream"
        );
    }

    // (c) Approve on write_y: listed, but the call waits for a person and never reaches the upstream.
    let approve = ok(
        &c,
        "POST",
        &format!("{srv}/rules"),
        o,
        json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["write_y"], "effect": "approve" }),
        StatusCode::CREATED,
    )
    .await;
    let approve_id = id_of(&approve);
    let cs = until(
        &agent,
        "mock",
        &["write_y"],
        "write_y never became listed",
        |s| s.listed().is_some_and(|l| l == ["read_x", "write_y"]),
    )
    .await;
    assert_eq!(cs.error("write_y"), "approval_required");
    assert!(
        seen.lock().unwrap().iter().all(|(t, _)| t == "read_x"),
        "a call that needs approval reached the upstream"
    );

    // (d) A deny on this agent overrides the allow for everyone.
    let deny = ok(
        &c,
        "POST",
        &format!("{srv}/rules"),
        o,
        json!({ "subject_kind": "agent", "subject_id": agent_id, "tools": "named", "tool_names": ["read_x"], "effect": "deny" }),
        StatusCode::CREATED,
    )
    .await;
    let deny_id = id_of(&deny);
    until(&agent, "mock", &[], "the deny never hid read_x", |s| {
        s.listed().is_some_and(|l| l == ["write_y"])
    })
    .await;
    let before = seen.lock().unwrap().len();
    let d = session(&agent, "mock", &["read_x"]).await;
    assert_eq!(d.listed(), Some(vec!["write_y".to_owned()]));
    assert_eq!(d.error("read_x"), "unknown_tool");
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "a denied call reached the upstream"
    );
    let (st, check) = cp(
        &c,
        "GET",
        &format!("{srv}/check?agent_id={agent_id}"),
        o,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let read_x = check["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "read_x")
        .unwrap()
        .clone();
    assert_eq!(read_x["decision"], "hide");
    assert_eq!(
        read_x["rule_id"],
        json!(deny_id),
        "the check names the deny"
    );

    // (e) The server turned off: nothing is reachable.
    ok(
        &c,
        "PATCH",
        &srv,
        o,
        json!({ "enabled": false }),
        StatusCode::OK,
    )
    .await;
    until(
        &agent,
        "mock",
        &["write_y"],
        "the server stayed reachable after it was turned off",
        |s| s.error("list") == not_found && s.error("write_y") == not_found,
    )
    .await;
    assert_eq!(
        seen.lock().unwrap().len(),
        before,
        "a call reached a server that is off"
    );

    // Nothing the agent holds contains the key.
    let mut held = Vec::new();
    files(&home, &mut held);
    for f in held {
        let bytes = std::fs::read(&f).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(UPSTREAM_KEY),
            "the agent HOME holds the upstream key ({})",
            f.display()
        );
    }

    // (f) The ledger: each upstream call with the rule that decided it.
    let (st, events) = cp(&c, "GET", "/v1/audit/events?limit=100", o, None).await;
    assert_eq!(st, StatusCode::OK);
    let items = events["items"].as_array().expect("audit items");
    assert!(
        !serde_json::to_string(items).unwrap().contains(UPSTREAM_KEY),
        "the ledger holds the key"
    );
    let upstream_events: Vec<Value> = items
        .iter()
        .filter(|e| e["kind"] == "mcp.upstream_call" || e["kind"] == "mcp.upstream_outcome")
        .map(|e| json!({"kind": e["kind"], "outcome": e["outcome"], "actor": e["actor"], "attrs": e["attrs"]}))
        .collect();
    let has = |kind: &str, outcome: &str, tool: &str, rule: &str| {
        items.iter().any(|e| {
            e["kind"] == kind
                && e["outcome"] == outcome
                && e["attrs"]["upstream"]["text"] == "mock"
                && e["attrs"]["tool"]["text"] == tool
                && e["attrs"]["rule_id"]["id"] == rule
        })
    };
    assert!(
        has("mcp.upstream_call", "pending", "read_x", &allow_id),
        "{}: {upstream_events:#?}",
        "the allowed call and its allow rule"
    );
    assert!(
        has("mcp.upstream_outcome", "ok", "read_x", &allow_id),
        "{}: {upstream_events:#?}",
        "the allowed call's outcome"
    );
    assert!(
        has("mcp.upstream_call", "denied", "write_y", &approve_id),
        "{}: {upstream_events:#?}",
        "the held call and its approve rule"
    );
    assert!(
        has("mcp.upstream_call", "denied", "read_x", &deny_id),
        "{}: {upstream_events:#?}",
        "the denied call and the agent's deny"
    );
    for e in items
        .iter()
        .filter(|e| e["kind"] == "mcp.upstream_call" || e["kind"] == "mcp.upstream_outcome")
    {
        assert_eq!(
            e["actor"],
            json!(format!("agent:{agent_id}")),
            "an upstream event of another actor: {e}"
        );
    }
}
