//! Short-lived MCP credentials end to end (m1-remote-mcp task 3.3, decision H1-2) on the shared
//! gateway the cloud runs (`LOCKSMITH_GATEWAY_ORG_MODE=token`), with the dev stack's Valkey as the
//! shared credential store. Requires `just up`, `just api` and a built `locksmith-gateway`
//! (`just short-lived-smoke` builds it), and reaches `https://httpbin.org` for the relayed call:
//! the shared gateway refuses private upstreams, and the value relayed is a throwaway canary.
//!
//! Two gateway processes share one store and one store key. An org, a bound and an unbound
//! secret, and agents with relay grants are created through the API; the test then acts as the
//! agents over `/mcp` and `/v1/relay` and checks, in order: the tool off by default; no binding
//! refused with `no_relay_binding`; issue on one gateway and use on the other; what the store
//! holds (only `ls:gw:v1:` keys, none naming the agent or the token, each with a TTL); another
//! host and another secret refused; forged credentials refused; a credential is no agent token;
//! the per-agent limit under parallel issues; a gateway restart; a gateway with another store key
//! (another deployment sharing the store) neither honours nor issues credentials that work here;
//! removing the grant, blocking the agent and revoking its MCP client each stop it; expiry.
//!
//! Skips (passes with a note) without the stack, Valkey or httpbin.org; `E2E_REQUIRE_SHORT_LIVED=1`
//! makes that a failure. Nothing secret is printed.

use std::env;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ls_e2e::{api, root, uniq};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const SERVICE_TOKEN: &str = "dev-only-gateway-service-token-0123456789";
const VALKEY_URL: &str = "redis://127.0.0.1:6379";
const UPSTREAM: &str = "https://httpbin.org";

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn cp(
    c: &Client,
    method: &str,
    path: &str,
    org: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let url = format!("{}{path}", api());
    let mut req = match method {
        "GET" => c.get(url),
        "PUT" => c.put(url),
        "DELETE" => c.delete(url),
        _ => c.post(url),
    };
    if let Some(b) = body {
        req = req.json(&b);
    }
    if let Some(o) = org {
        req = req.header("X-Locksmith-Dev-Org", o);
    }
    let r = req.send().await.expect("reach locksmith-api");
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn created(c: &Client, path: &str, org: Option<&str>, body: Value) -> Value {
    let (st, v) = cp(c, "POST", path, org, Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "POST {path}: {v}");
    v
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap().to_owned()
}

async fn start_gateway(c: &Client, store_key: &str) -> (Proc, String) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let bin = env::var("LOCKSMITH_GATEWAY_BIN")
        .unwrap_or_else(|_| format!("{}/target/debug/locksmith-gateway", root()));
    let child = Command::new(bin)
        .env("LOCKSMITH_GATEWAY_BIND", format!("127.0.0.1:{port}"))
        .env("LOCKSMITH_GATEWAY_ORG_MODE", "token")
        .env(
            "DATABASE_URL",
            "postgres://locksmith_app:locksmith-app-dev-only@127.0.0.1:5432/locksmith",
        )
        .env("LOCKSMITH_GATEWAY_SERVICE_TOKEN", SERVICE_TOKEN)
        .env("LOCKSMITH_CONTROL_PLANE_URL", api())
        .env("OPENBAO_ADDR", "http://127.0.0.1:8200")
        .env("OPENBAO_GATEWAY_TOKEN", "dev-only-gateway")
        .env("LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_URL", VALKEY_URL)
        .env("LOCKSMITH_GATEWAY_SHORT_LIVED_STORE_KEY", store_key)
        .env(
            "LOCKSMITH_GATEWAY_MCP_ALLOWED_HOSTS",
            format!("127.0.0.1:{port}"),
        )
        .env("LOCKSMITH_GATEWAY_MCP_STATELESS", "true")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start locksmith-gateway (run `just short-lived-smoke` to build it)");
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

/// One JSON-RPC call on `/mcp` (stateless; JSON or one SSE event back).
async fn mcp(
    c: &Client,
    gw: &str,
    token: &str,
    method: &str,
    params: Value,
) -> (StatusCode, Value) {
    let r = c
        .post(format!("{gw}/mcp"))
        .bearer_auth(token)
        .header("accept", "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}))
        .send()
        .await
        .unwrap();
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    let body = text
        .lines()
        .find_map(|l| l.strip_prefix("data:"))
        .unwrap_or(&text)
        .trim()
        .to_owned();
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

/// `issue_short_lived_credential`: `Ok(credential)` or `Err(error code)`.
async fn issue(
    c: &Client,
    gw: &str,
    token: &str,
    secret: &str,
    ttl: u32,
) -> Result<Credential, String> {
    let args = json!({"secret_id": secret, "job": "e2e", "ttl_secs": ttl});
    let (_, j) = mcp(
        c,
        gw,
        token,
        "tools/call",
        json!({"name": "issue_short_lived_credential", "arguments": args}),
    )
    .await;
    if let Some(e) = j.get("error") {
        return Err(format!("protocol:{}", e["code"]));
    }
    let result = &j["result"];
    let payload = if result["structuredContent"].is_object() {
        result["structuredContent"].clone()
    } else {
        let text: String = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["text"].as_str())
            .collect();
        serde_json::from_str(text.get(text.find('{').unwrap_or(0)..).unwrap_or(""))
            .unwrap_or(Value::Null)
    };
    if result["isError"] == true {
        return Err(payload["error"]["code"].as_str().unwrap_or("?").to_owned());
    }
    Ok(Credential(
        payload["credential"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    ))
}

async fn tools(c: &Client, gw: &str, token: &str) -> Vec<String> {
    let (_, j) = mcp(c, gw, token, "tools/list", json!({})).await;
    j["result"]["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect()
}

async fn relay(c: &Client, gw: &str, credential: &str, secret_uuid: &str, url: &str) -> StatusCode {
    c.post(format!("{gw}/v1/relay"))
        .bearer_auth(credential)
        .json(&json!({"secret_id": secret_uuid, "version": 1, "method": "GET", "url": url}))
        .send()
        .await
        .unwrap()
        .status()
}

/// Poll `relay` until it answers one of `want` (the gateway refreshes grants and blocks within
/// seconds), at most 20 s.
async fn relay_until(
    c: &Client,
    gw: &str,
    cred: &str,
    sid: &str,
    want: &[StatusCode],
) -> StatusCode {
    let mut last = StatusCode::OK;
    for _ in 0..40 {
        last = relay(c, gw, cred, sid, &format!("{UPSTREAM}/anything/e2e")).await;
        if want.contains(&last) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    last
}

struct Agent {
    id: String,
    token: String,
    grant: String,
}

async fn agent(c: &Client, org: &str, secret: &str) -> Agent {
    let a = created(
        c,
        "/v1/agents",
        Some(org),
        json!({"name": uniq("sl-agent")}),
    )
    .await;
    let grant = created(
        c,
        &format!("/v1/agents/{}/grants", id(&a["agent"])),
        Some(org),
        json!({"secret_id": secret}),
    )
    .await;
    let (st, t) = cp(
        c,
        "POST",
        "/v1/agent-tokens",
        None,
        Some(json!({"enrollment_secret": a["enrollment_secret"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "agent token");
    Agent {
        id: id(&a["agent"]),
        token: t["access_token"].as_str().unwrap().to_owned(),
        grant: id(&grant),
    }
}

/// One command to the stack's Valkey over RESP (plain text on loopback): the bulk strings of an
/// array reply, or an integer reply as text. `None` when Valkey is not there.
async fn valkey(args: &[&str]) -> Option<Vec<String>> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let mut conn = tokio::net::TcpStream::connect("127.0.0.1:6379")
        .await
        .ok()?;
    let mut req = format!("*{}\r\n", args.len());
    for a in args {
        req.push_str(&format!("${}\r\n{a}\r\n", a.len()));
    }
    conn.write_all(req.as_bytes()).await.ok()?;
    let mut r = BufReader::new(conn);
    let mut line = String::new();
    r.read_line(&mut line).await.ok()?;
    let head = line.trim_end().to_owned();
    match head.as_bytes().first()? {
        b':' | b'+' => Some(vec![head[1..].to_owned()]),
        b'*' => {
            let n: i64 = head[1..].parse().ok()?;
            let mut out = Vec::new();
            for _ in 0..n.max(0) {
                line.clear();
                r.read_line(&mut line).await.ok()?;
                let len: usize = line.trim_end()[1..].parse().ok()?;
                let mut buf = vec![0u8; len + 2];
                r.read_exact(&mut buf).await.ok()?;
                out.push(String::from_utf8_lossy(&buf[..len]).into_owned());
            }
            Some(out)
        }
        _ => None,
    }
}

async fn keys() -> Vec<String> {
    valkey(&["KEYS", "ls:gw:v1:*"])
        .await
        .expect("Valkey answers")
}

/// A short-lived credential. Its `Debug` hides it, so no failed assertion prints a live one.
#[derive(Clone, PartialEq)]
struct Credential(String);

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("lsst_<hidden>")
    }
}

impl std::ops::Deref for Credential {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn short_lived_credentials_on_the_shared_gateway() {
    let required = env::var("E2E_REQUIRE_SHORT_LIVED").is_ok();
    // httpbin.org is HTTPS: a client with the workspace's TLS policy.
    let c = ls_http::builder().unwrap().build().unwrap();
    let skip = |why: &str| {
        assert!(!required, "{why} and E2E_REQUIRE_SHORT_LIVED is set");
        eprintln!("skipped: {why}");
    };
    if c.get(format!("{}/readyz", api())).send().await.is_err() {
        return skip("no control plane (run `just up` and `just api`)");
    }
    if valkey(&["PING"]).await.is_none() {
        return skip("no Valkey at 127.0.0.1:6379 (`just up`)");
    }
    if c.get(format!("{UPSTREAM}/status/200"))
        .send()
        .await
        .is_err()
    {
        return skip("httpbin.org is unreachable");
    }

    // An org: a bound secret, an unbound one, the tool's switch.
    let org = id(&created(&c, "/v1/orgs", None, json!({"name": uniq("sl-org")})).await);
    let o = Some(org.as_str());
    let pid = id(&created(&c, "/v1/projects", o, json!({"name": "p"})).await);
    let eid = id(&created(
        &c,
        &format!("/v1/projects/{pid}/environments"),
        o,
        json!({"name": "e"}),
    )
    .await);
    let secrets = format!("/v1/projects/{pid}/environments/{eid}/secrets");
    let canary = uniq("sl-canary");
    let bound = id(&created(&c, &secrets, o, json!({"name": "BOUND_KEY"})).await);
    created(
        &c,
        &format!("{secrets}/{bound}/versions"),
        o,
        json!({"value": canary}),
    )
    .await;
    let unbound = id(&created(&c, &secrets, o, json!({"name": "UNBOUND_KEY"})).await);
    created(
        &c,
        &format!("{secrets}/{unbound}/versions"),
        o,
        json!({"value": uniq("sl-unbound")}),
    )
    .await;
    created(&c, "/v1/gateway-bindings", o, json!({"kind": "http", "name": "sl", "spec": {"secret_id": bound, "origin": UPSTREAM, "header": "X-E2E", "template": "{secret}"}})).await;

    // This run's store key: at least 32 bytes, unique to the run.
    let store_key: String = uniq("sl-store-key-for-this-run")
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (gw_a, a) = start_gateway(&c, &store_key).await;
    let (_gw_b, b) = start_gateway(&c, &store_key).await;

    let ag = agent(&c, &org, &bound).await;
    created(
        &c,
        &format!("/v1/agents/{}/grants", ag.id),
        o,
        json!({"secret_id": unbound}),
    )
    .await;
    mcp(&c, &a, &ag.token, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "sl-e2e", "version": "1"}})).await;
    // The agent's own grants give each secret's uuid, which `/v1/relay` takes.
    let grants: Value = c
        .get(format!("{a}/v1/grants"))
        .bearer_auth(&ag.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let uuid_of = |name: &str| {
        grants["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["secret_name"] == name)
            .unwrap()["secret_id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (bound_uuid, unbound_uuid) = (uuid_of("BOUND_KEY"), uuid_of("UNBOUND_KEY"));

    // Off by default: not listed, not callable.
    assert!(
        !tools(&c, &a, &ag.token)
            .await
            .contains(&"issue_short_lived_credential".to_owned())
    );
    // A tool that is off is not callable: the MCP layer answers unknown tool (-32602).
    assert_eq!(
        issue(&c, &a, &ag.token, &bound, 60).await.err().as_deref(),
        Some("protocol:-32602")
    );
    let (st, _) = cp(
        &c,
        "PUT",
        "/v1/mcp/tools/agent/issue_short_lived_credential",
        o,
        Some(json!({"enabled": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mut listed = false;
    for _ in 0..30 {
        if tools(&c, &a, &ag.token)
            .await
            .contains(&"issue_short_lived_credential".to_owned())
        {
            listed = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(listed, "the tool is listed once on");

    // No binding: a clear refusal, nothing stored (the store may hold other runs' keys).
    let before = keys().await;
    assert_eq!(
        issue(&c, &a, &ag.token, &unbound, 60).await,
        Err("no_relay_binding".to_owned())
    );
    assert_eq!(
        keys().await.len(),
        before.len(),
        "nothing stored for a refused issue"
    );

    // Issue on A, use on B and A.
    let cred = issue(&c, &a, &ag.token, &bound, 600).await.expect("issue");
    assert!(cred.starts_with("lsst_"));
    let held: Vec<String> = keys()
        .await
        .into_iter()
        .filter(|k| !before.contains(k))
        .collect();
    assert_eq!(
        held.len(),
        2,
        "one credential and its agent's set: {held:?}"
    );
    assert!(
        held.iter().any(|k| k.contains(":cred:{")) && held.iter().any(|k| k.contains(":agent:{")),
        "{held:?}"
    );
    assert!(
        held.iter()
            .all(|k| !k.contains(&ag.id) && !k.contains(&cred[5..])),
        "no key names the agent or the token"
    );
    for k in &held {
        let ttl: i64 = valkey(&["PTTL", k]).await.unwrap()[0].parse().unwrap();
        assert!(
            ttl > 0 && ttl <= 600_000,
            "{k} has a TTL within the credential's ({ttl})"
        );
    }
    assert_eq!(
        relay(
            &c,
            &b,
            &cred,
            &bound_uuid,
            &format!("{UPSTREAM}/anything/e2e")
        )
        .await,
        StatusCode::OK,
        "another instance honours it"
    );
    assert_eq!(
        relay(
            &c,
            &a,
            &cred,
            &bound_uuid,
            &format!("{UPSTREAM}/anything/e2e")
        )
        .await,
        StatusCode::OK
    );

    // Refusals.
    assert_eq!(
        relay(&c, &b, &cred, &bound_uuid, "https://example.com/x").await,
        StatusCode::FORBIDDEN,
        "another host"
    );
    assert_eq!(
        relay(
            &c,
            &b,
            &cred,
            &unbound_uuid,
            &format!("{UPSTREAM}/anything/e2e")
        )
        .await,
        StatusCode::FORBIDDEN,
        "another secret"
    );
    assert_eq!(
        relay(
            &c,
            &b,
            &format!("lsst_{}", "A".repeat(43)),
            &bound_uuid,
            UPSTREAM
        )
        .await,
        StatusCode::UNAUTHORIZED,
        "forged"
    );
    let mut altered = cred.to_string();
    let last = if altered.ends_with('B') { 'C' } else { 'B' };
    altered.pop();
    altered.push(last);
    assert_eq!(
        relay(&c, &b, &altered, &bound_uuid, UPSTREAM).await,
        StatusCode::UNAUTHORIZED,
        "altered"
    );
    let (st, _) = mcp(&c, &a, &cred, "tools/list", json!({})).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "a credential is no agent token"
    );

    // The per-agent limit holds under parallel issues: 16 live, the rest refused.
    let lim = agent(&c, &org, &bound).await;
    let calls = (0..24).map(|_| {
        let (c, b, token, bound) = (c.clone(), b.clone(), lim.token.clone(), bound.clone());
        async move { issue(&c, &b, &token, &bound, 60).await }
    });
    let results = futures_join_all(calls).await;
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        16,
        // Outcomes only: a failure message never prints a live credential.
        "{:?}",
        results
            .iter()
            .map(|r| r.as_ref().map(|_| "ok").map_err(String::as_str))
            .collect::<Vec<_>>()
    );
    assert!(
        results
            .iter()
            .filter(|r| r.is_err())
            .all(|r| r.as_ref().unwrap_err() == "too_many_credentials")
    );

    // A restart: credentials live in the store, not the process.
    drop(gw_a);
    let (_gw_c, gc) = start_gateway(&c, &store_key).await;
    assert_eq!(
        relay(
            &c,
            &gc,
            &cred,
            &bound_uuid,
            &format!("{UPSTREAM}/anything/e2e")
        )
        .await,
        StatusCode::OK,
        "after a restart"
    );

    // Another deployment on the same store, with its own key: no crossing either way.
    let (_gw_o, other) = start_gateway(&c, &"f".repeat(64)).await;
    assert_eq!(
        relay(&c, &other, &cred, &bound_uuid, UPSTREAM).await,
        StatusCode::UNAUTHORIZED
    );
    let foreign = issue(&c, &other, &ag.token, &bound, 60)
        .await
        .expect("issue on the other deployment");
    assert_eq!(
        relay(&c, &gc, &foreign, &bound_uuid, UPSTREAM).await,
        StatusCode::UNAUTHORIZED
    );

    // Removing the grant, blocking the agent, revoking its MCP client: each stops a live credential.
    let g = agent(&c, &org, &bound).await;
    let c_g = issue(&c, &gc, &g.token, &bound, 600).await.unwrap();
    let (st, _) = cp(
        &c,
        "DELETE",
        &format!("/v1/agents/{}/grants/{}", g.id, g.grant),
        o,
        None,
    )
    .await;
    assert!(st.is_success());
    assert_eq!(
        relay_until(
            &c,
            &gc,
            &c_g,
            &bound_uuid,
            &[StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED]
        )
        .await,
        StatusCode::FORBIDDEN,
        "grant removed"
    );
    let k = agent(&c, &org, &bound).await;
    let c_k = issue(&c, &gc, &k.token, &bound, 600).await.unwrap();
    let (st, _) = cp(
        &c,
        "PUT",
        &format!("/v1/agents/{}/block", k.id),
        o,
        Some(json!({"duration": "1h"})),
    )
    .await;
    assert!(st.is_success());
    // Refused, not just not-200: an upstream 5xx or 429 must not pass for a block.
    let blocked = relay_until(
        &c,
        &gc,
        &c_k,
        &bound_uuid,
        &[StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED],
    )
    .await;
    assert!(
        [StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED].contains(&blocked),
        "agent blocked: {blocked}"
    );
    let (_, clients) = cp(&c, "GET", "/v1/mcp/clients", o, None).await;
    let row = clients["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_id"] == ag.id)
        .expect("the first agent's MCP client")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Marks left by earlier runs do not count: the revoke must write a new one.
    let marks_before: Vec<String> = keys()
        .await
        .into_iter()
        .filter(|k| k.contains(":revoked:{"))
        .collect();
    let (st, _) = cp(
        &c,
        "POST",
        &format!("/v1/mcp/clients/{row}/revoke"),
        o,
        Some(json!({})),
    )
    .await;
    assert!(st.is_success());
    assert_eq!(
        relay_until(&c, &gc, &cred, &bound_uuid, &[StatusCode::UNAUTHORIZED]).await,
        StatusCode::UNAUTHORIZED,
        "client revoked"
    );
    assert!(
        keys()
            .await
            .iter()
            .any(|k| k.contains(":revoked:{") && !marks_before.contains(k)),
        "a revoke mark in the store"
    );

    // Expiry.
    let e = agent(&c, &org, &bound).await;
    let c_e = issue(&c, &gc, &e.token, &bound, 60).await.unwrap();
    assert_eq!(
        relay(
            &c,
            &gc,
            &c_e,
            &bound_uuid,
            &format!("{UPSTREAM}/anything/e2e")
        )
        .await,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_secs(62)).await;
    assert_eq!(
        relay(&c, &gc, &c_e, &bound_uuid, UPSTREAM).await,
        StatusCode::UNAUTHORIZED,
        "expired"
    );
}

/// `join_all` without another dependency: run them all at once on this runtime.
async fn futures_join_all<
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
>(
    futs: impl Iterator<Item = F>,
) -> Vec<T> {
    let handles: Vec<_> = futs.map(tokio::spawn).collect();
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}
