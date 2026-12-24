//! Task 4.2 of m1-remote-mcp, gateway half: revoking the agent behind an MCP client. A revoked
//! agent gets `401` on its next call and on a fresh `initialize`, no new client row is made for
//! it, a registry that cannot be read refuses every request, and the agent's live short-lived
//! credentials are destroyed when the gateway first sees the revoke. The registry is read with a
//! zero cache TTL here, so "the next call" is exact.

use std::collections::HashSet;
use std::sync::Mutex;

use super::mcp::{INITIALIZE, call_tool, modern, rpc, session, structured};
use super::*;
use crate::decrypt::BoxFuture;
use crate::mcp_clients::{AgentClients, ClientsCache, ClientsError};
use serde_json::{Value, json};

const TOOL: &str = ls_mcp_server::SHORT_LIVED_TOOL;
const OTHER_AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a2);

/// The control plane's agent-layer `mcp_clients` rows, as far as the gateway sees them.
#[derive(Default)]
struct Registry {
    revoked: Mutex<HashSet<Uuid>>,
    unreadable: Mutex<bool>,
    /// `(agent, client name)` for every record call that reached the "control plane".
    recorded: Mutex<Vec<(Uuid, String)>>,
}

impl Registry {
    fn revoke(&self, agent: Uuid) {
        self.revoked.lock().unwrap().insert(agent);
    }

    fn recorded(&self) -> Vec<(Uuid, String)> {
        self.recorded.lock().unwrap().clone()
    }
}

impl AgentClients for Registry {
    fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
        let r = if *self.unreadable.lock().unwrap() {
            Err(ClientsError)
        } else {
            Ok(self.revoked.lock().unwrap().clone())
        };
        Box::pin(async move { r })
    }

    fn record(&self, agent: Uuid, name: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
        // A revoked row stays revoked and is never recreated: the answer says so.
        let revoked = self.revoked.lock().unwrap().contains(&agent);
        if !revoked {
            self.recorded.lock().unwrap().push((agent, name.to_owned()));
        }
        Box::pin(async move { Ok(revoked) })
    }
}

async fn with(registry: &Arc<Registry>) -> Harness {
    let source: Arc<dyn AgentClients> = registry.clone();
    harness(Setup {
        mcp_tools: vec![(TOOL, true)],
        // Zero TTL: every request reads the revoked set.
        clients: Some(Arc::new(ClientsCache::new(
            source,
            std::time::Duration::ZERO,
        ))),
        ..Setup::default()
    })
    .await
}

async fn tools_list(h: &Harness, sid: &str) -> StatusCode {
    rpc(
        h,
        &h.token,
        Some(sid),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
    )
    .await
    .0
}

#[tokio::test]
async fn mcp_initialize_records_the_agent_as_a_client_and_a_revoked_one_is_refused_on_every_request()
 {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let sid = session(&h).await;
    // One row, keyed by the agent, with the client's display name.
    assert_eq!(reg.recorded(), vec![(AGENT, "test".to_owned())]);
    assert_eq!(tools_list(&h, &sid).await, StatusCode::OK);
    let ok = call_tool(&h, &sid, "list_my_keys", json!({})).await;
    assert!(structured(&ok)["items"].is_array(), "{ok}");

    reg.revoke(AGENT);

    // The next call on the live session is a 401 with the same challenge as a bad token.
    let body = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                      "params": {"name": "list_my_keys", "arguments": {}}});
    let (status, _, _) = rpc(&h, &h.token, Some(&sid), &body.to_string()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(tools_list(&h, &sid).await, StatusCode::UNAUTHORIZED);
    // So is a fresh initialize with the same, still valid, agent token ...
    let (status, msg, new_sid) = rpc(&h, &h.token, None, INITIALIZE).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{msg}");
    assert!(new_sid.is_none(), "no session was opened");
    // ... and no new client row was created for the revoked agent.
    assert_eq!(reg.recorded().len(), 1);
    // No key was touched.
    assert_eq!(h.kms_calls().await, 0);
}

/// From MCP 2026-07-28 a client sends no `initialize`: it is recorded from what each request says, once, so the console
/// shows it and its revoke works.
#[tokio::test]
async fn mcp_a_client_that_never_initializes_is_recorded_and_can_be_revoked() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let (status, msg) = modern(&h, "mastra", "tools/list", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(msg["result"]["tools"].is_array(), "{msg}");
    let call = json!({"name": "list_my_keys", "arguments": {}});
    let (_, msg) = modern(&h, "mastra", "tools/call", call.clone()).await;
    assert!(structured(&msg)["items"].is_array(), "{msg}");
    assert_eq!(reg.recorded(), vec![(AGENT, "mastra".to_owned())]);
    // Another client with the same agent's token is news.
    modern(&h, "openai-agents", "tools/list", json!({})).await;
    assert_eq!(reg.recorded().len(), 2);

    reg.revoke(AGENT);
    for (method, params) in [("tools/list", json!({})), ("tools/call", call)] {
        let (status, _) = modern(&h, "mastra", method, params).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
    }
    assert_eq!(reg.recorded().len(), 2);
    assert_eq!(h.kms_calls().await, 0);
}

#[tokio::test]
async fn mcp_revoking_another_agent_changes_nothing_for_this_one() {
    // The revoke is per agent: an unrelated agent id in the set changes nothing for this one.
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    reg.revoke(OTHER_AGENT);
    let sid = session(&h).await;
    assert_eq!(tools_list(&h, &sid).await, StatusCode::OK);
}

#[tokio::test]
async fn mcp_an_unreadable_registry_refuses_every_request_it_never_assumes_nobody_is_revoked() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let sid = session(&h).await;
    *reg.unreadable.lock().unwrap() = true;
    assert_eq!(tools_list(&h, &sid).await, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _, _) = rpc(&h, &h.token, None, INITIALIZE).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Readable again: service resumes.
    *reg.unreadable.lock().unwrap() = false;
    assert_eq!(tools_list(&h, &sid).await, StatusCode::OK);
}

#[tokio::test]
async fn mcp_an_agent_that_cannot_be_recorded_gets_no_session() {
    struct Refusing;
    impl AgentClients for Refusing {
        fn revoked(&self) -> BoxFuture<'_, Result<HashSet<Uuid>, ClientsError>> {
            Box::pin(async { Ok(HashSet::new()) })
        }
        fn record(&self, _a: Uuid, _n: &str) -> BoxFuture<'_, Result<bool, ClientsError>> {
            Box::pin(async { Err(ClientsError) })
        }
    }
    let h = harness(Setup {
        clients: Some(Arc::new(Refusing)),
        ..Setup::default()
    })
    .await;
    let (_, msg, sid) = rpc(&h, &h.token, None, INITIALIZE).await;
    assert!(msg["error"].is_object(), "{msg}");
    assert!(msg["result"].is_null());
    let _ = sid;
    let (_, msg) = modern(&h, "mastra", "tools/list", json!({})).await;
    assert!(msg["error"].is_object(), "{msg}");
    // A refused call is in the audit log like any other.
    let call = json!({"name": "list_my_keys", "arguments": {}});
    let (_, msg) = modern(&h, "mastra", "tools/call", call).await;
    assert!(msg["error"].is_object(), "{msg}");
    let calls = h.audit.mcp_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].tool, "list_my_keys");
    assert_eq!(calls[0].outcome, crate::audit::McpOutcome::Denied);
}

fn credential(msg: &Value) -> String {
    structured(msg)["credential"]
        .as_str()
        .unwrap_or_else(|| panic!("no credential in {msg}"))
        .to_owned()
}

#[tokio::test]
async fn mcp_revoke_drops_the_agents_live_short_lived_credentials() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    Mock::given(method("GET"))
        .and(path("/echo"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&h.upstream)
        .await;
    let sid = session(&h).await;
    let msg = call_tool(
        &h,
        &sid,
        TOOL,
        json!({"secret_id": SECRET, "job": "ci/build-42", "ttl_secs": 600}),
    )
    .await;
    let token = credential(&msg);
    // Another agent's credential, minted straight into the store, for the same secret.
    let t = time::OffsetDateTime::now_utc();
    let theirs = h
        .relay
        .short_lived()
        .mint(OTHER_AGENT, ORG, SECRET, t + time::Duration::minutes(10), t)
        .await
        .unwrap();
    h.relay.short_lived().insert(&theirs, t).await.unwrap();
    assert_eq!(h.relay.short_lived().live(t).await, Ok(2));
    let relay_body = json!({"secret_id": SECRET, "version": 1, "method": "GET",
                            "url": format!("{}/echo", h.origin())});
    let (status, _) = h.call(Some(&token), relay_body.clone()).await;
    assert_eq!(status, StatusCode::OK, "usable before the revoke");

    reg.revoke(AGENT);
    // Nothing has dropped yet: the gateway learns of the revoke on the next /mcp request.
    let (status, _, _) = rpc(
        &h,
        &h.token,
        Some(&sid),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The revoked agent's credential is gone and refused like an unknown one; the live count
    // shows only the other agent's.
    let (status, _) = h.call(Some(&token), relay_body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.relay
            .short_lived()
            .live(time::OffsetDateTime::now_utc())
            .await,
        Ok(1)
    );
}

#[tokio::test]
async fn mcp_the_first_sighting_of_a_revoke_drops_credentials_even_when_another_agent_calls() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let t = time::OffsetDateTime::now_utc();
    let theirs = h
        .relay
        .short_lived()
        .mint(OTHER_AGENT, ORG, SECRET, t + time::Duration::minutes(10), t)
        .await
        .unwrap();
    h.relay.short_lived().insert(&theirs, t).await.unwrap();
    reg.revoke(OTHER_AGENT);
    // The harness agent (not revoked) makes a request; that read sees OTHER_AGENT revoked.
    let sid = session(&h).await;
    assert_eq!(tools_list(&h, &sid).await, StatusCode::OK);
    assert_eq!(
        h.relay
            .short_lived()
            .live(time::OffsetDateTime::now_utc())
            .await,
        Ok(0)
    );
}

/// Mints a short-lived credential for `agent` straight into the store and returns it with the
/// relay body that uses it against the upstream `/echo`.
async fn minted(h: &Harness, agent: Uuid) -> (String, Value) {
    Mock::given(method("GET"))
        .and(path("/echo"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&h.upstream)
        .await;
    let t = time::OffsetDateTime::now_utc();
    let m = h
        .relay
        .short_lived()
        .mint(agent, ORG, SECRET, t + time::Duration::minutes(10), t)
        .await
        .unwrap();
    h.relay.short_lived().insert(&m, t).await.unwrap();
    let body = json!({"secret_id": SECRET, "version": 1, "method": "GET",
                      "url": format!("{}/echo", h.origin())});
    use secrecy::ExposeSecret as _;
    (m.token().expose_secret().to_owned(), body)
}

#[tokio::test]
async fn mcp_revoke_refuses_short_lived_credentials_on_the_relay_without_any_mcp_traffic() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let (token, body) = minted(&h, AGENT).await;
    let (status, _) = h.call(Some(&token), body.clone()).await;
    assert_eq!(status, StatusCode::OK, "usable before the revoke");

    reg.revoke(AGENT);
    // No /mcp request in between: the relay itself reads the revoked set.
    let (status, _) = h.call(Some(&token), body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.relay
            .short_lived()
            .live(time::OffsetDateTime::now_utc())
            .await,
        Ok(0),
        "the revoked agent's credentials were dropped"
    );
    assert_eq!(h.kms_calls().await, 1, "no key was used after the revoke");
}

#[tokio::test]
async fn mcp_an_unreadable_registry_refuses_short_lived_credentials_on_the_relay() {
    let reg = Arc::new(Registry::default());
    let h = with(&reg).await;
    let (token, body) = minted(&h, AGENT).await;
    *reg.unreadable.lock().unwrap() = true;
    let (status, _) = h.call(Some(&token), body.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Readable again (and not revoked): the credential still works.
    *reg.unreadable.lock().unwrap() = false;
    let (status, _) = h.call(Some(&token), body).await;
    assert_eq!(status, StatusCode::OK);
}
