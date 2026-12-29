//! A session is one conversation of an agent, by the agent's own id of it: what the gateway passes on with a call, or
//! what the agent's hook said for the id of the call. Nothing is guessed for a call that says neither.

mod common;

use axum::http::StatusCode;
use common::people::{Reply, World};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

const SERVICE: &str = "test-only-talks-service-token-0123456789ab";
const HEARTBEAT: &str = "/internal/v1/agent-sessions";
const NAME: &str = "/internal/v1/agent-conversations";

struct Desk {
    w: World,
    org: Uuid,
    agent: Uuid,
}

impl Desk {
    async fn new() -> Self {
        let w = World::start_with(|s| {
            s.with_service_token(ServiceToken::new(SecretString::from(SERVICE)))
        })
        .await;
        let org = w.person("alice").await.org;
        let agent = w.pg.make(org).await.agent("coder").await;
        Self { w, org, agent }
    }

    async fn gateway(&self, uri: &str, body: Value) -> Reply {
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {SERVICE}"))
            .header("x-locksmith-org", &self.org.to_string())
            .post(uri, body)
            .await
    }

    /// One call of `agent` with `token`, and what else it says.
    async fn call_of(&self, agent: Uuid, token: Uuid, says: Value) {
        let mut item = json!({ "agent_id": agent, "token_jti": token, "kind": "mcp", "slug": "agent", "calls": 1 });
        for (k, v) in says.as_object().unwrap() {
            item[k] = v.clone();
        }
        self.gateway(HEARTBEAT, json!({ "items": [item] }))
            .await
            .expect(StatusCode::NO_CONTENT);
    }

    async fn call(&self, token: Uuid, says: Value) {
        self.call_of(self.agent, token, says).await;
    }

    async fn hook(&self, token: Uuid, conversation: &str, call: &str) -> StatusCode {
        let body = json!({ "agent_id": self.agent, "token_jti": token, "conversation": conversation, "call_id": call });
        self.gateway(NAME, body).await.status
    }

    /// The sessions as the console lists them, as `(conversation, state, calls)`, oldest first.
    async fn sessions(&self) -> Vec<(Option<String>, String, i64)> {
        let mut items = self.items().await;
        items.sort_by_key(|s| s["started_at"].as_str().unwrap().to_owned());
        items
            .iter()
            .map(|s| {
                (
                    s["conversation"].as_str().map(str::to_owned),
                    s["state"].as_str().unwrap().to_owned(),
                    s["calls"].as_i64().unwrap(),
                )
            })
            .collect()
    }

    async fn items(&self) -> Vec<Value> {
        let r = self.w.as_("alice").get("/v1/agent-sessions").await;
        r.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn revoke(&self, conversation: &str) {
        let items = self.items().await;
        let id = items
            .iter()
            .find(|s| s["conversation"] == conversation && s["state"] == "live")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();
        self.w
            .as_("alice")
            .post(&format!("/v1/agent-sessions/{id}/revoke"), Value::Null)
            .await
            .expect(StatusCode::NO_CONTENT);
    }

    async fn access(&self) -> Value {
        let r = self
            .w
            .anonymous()
            .header("authorization", &format!("Bearer {SERVICE}"))
            .header("x-locksmith-org", &self.org.to_string())
            .get("/internal/v1/agent-access")
            .await;
        r.expect(StatusCode::OK).body
    }

    async fn refused_tokens(&self) -> Vec<Uuid> {
        serde_json::from_value(self.access().await["revoked_jtis"].clone()).unwrap()
    }
}

fn row(conversation: Option<&str>, state: &str, calls: i64) -> (Option<String>, String, i64) {
    (conversation.map(str::to_owned), state.to_owned(), calls)
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort_unstable();
    ids
}

#[tokio::test]
async fn a_conversation_is_one_session_whatever_token_it_comes_with() {
    let d = Desk::new().await;
    let (monday, tuesday) = (Uuid::now_v7(), Uuid::now_v7());
    d.call(monday, json!({ "conversation": "c-1" })).await;
    d.call(tuesday, json!({ "conversation": "c-1" })).await;
    // Two conversations at once over one token are two sessions.
    d.call(tuesday, json!({ "conversation": "c-2" })).await;
    assert_eq!(
        d.sessions().await,
        [row(Some("c-1"), "live", 2), row(Some("c-2"), "live", 1)]
    );

    // Another agent that says the same id has a session of its own.
    let other = d.w.pg.make(d.org).await.agent("other").await;
    d.call_of(other, Uuid::now_v7(), json!({ "conversation": "c-1" }))
        .await;
    assert_eq!(d.sessions().await.len(), 3);
}

#[tokio::test]
async fn a_call_that_comes_with_its_id_only_is_found_by_what_the_hook_said() {
    let d = Desk::new().await;
    let token = Uuid::now_v7();
    assert_eq!(
        d.hook(token, "c-1", "toolu_1").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        d.hook(token, "c-2", "toolu_2").await,
        StatusCode::NO_CONTENT
    );
    d.call(token, json!({ "call_id": "toolu_2" })).await;
    d.call(token, json!({ "call_id": "toolu_1" })).await;
    d.call(token, json!({ "call_id": "toolu_1" })).await;
    assert_eq!(
        d.sessions().await,
        [row(Some("c-1"), "live", 2), row(Some("c-2"), "live", 1)]
    );

    // An id that no hook said is of nobody's conversation, though the token is known.
    d.call(token, json!({ "call_id": "toolu_3" })).await;
    assert_eq!(d.sessions().await[2], row(None, "live", 1));

    // Another agent cannot reach the conversation with the id of the call.
    let other = d.w.pg.make(d.org).await.agent("other").await;
    d.call_of(other, Uuid::now_v7(), json!({ "call_id": "toolu_1" }))
        .await;
    assert_eq!(d.sessions().await[3], row(None, "live", 1));
}

#[tokio::test]
async fn a_call_that_says_nothing_is_never_put_in_a_conversation() {
    let d = Desk::new().await;
    let (token, next) = (Uuid::now_v7(), Uuid::now_v7());
    d.call(token, json!({ "conversation": "c-1" })).await;
    d.call(token, json!({})).await;
    d.call(token, json!({})).await;
    d.call(next, json!({})).await;
    // What is not an id is as if it was not said: the call is still on record.
    d.call(token, json!({ "conversation": "not an id" })).await;
    assert_eq!(
        d.sessions().await,
        [
            row(Some("c-1"), "live", 1),
            row(None, "live", 3),
            row(None, "live", 1)
        ]
    );
}

#[tokio::test]
async fn revoking_a_conversation_refuses_every_token_it_used_and_a_new_token_starts_it_again() {
    let d = Desk::new().await;
    let (first, second, third) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    d.call(first, json!({ "conversation": "c-1" })).await;
    d.call(second, json!({ "conversation": "c-1" })).await;
    d.revoke("c-1").await;
    assert_eq!(d.refused_tokens().await, sorted(vec![first, second]));

    // What was still on its way with a refused token stays with the revoked session.
    d.call(second, json!({ "conversation": "c-1" })).await;
    assert_eq!(d.sessions().await, [row(Some("c-1"), "revoked", 3)]);

    d.call(third, json!({ "conversation": "c-1" })).await;
    assert_eq!(
        d.sessions().await,
        [row(Some("c-1"), "revoked", 3), row(Some("c-1"), "live", 1)]
    );
    assert_eq!(d.refused_tokens().await, sorted(vec![first, second]));
}

#[tokio::test]
async fn a_recording_finds_every_session_of_its_conversation_however_old() {
    let d = Desk::new().await;
    let (first, second, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    d.call(first, json!({ "conversation": "c-1" })).await;
    d.revoke("c-1").await;
    d.call(second, json!({ "conversation": "c-1" })).await;
    d.call(other, json!({ "conversation": "c-2" })).await;
    d.call(Uuid::now_v7(), json!({})).await;
    sql::query(
        "UPDATE agent_sessions SET started_at = started_at - interval '9 days', \
         last_seen_at = last_seen_at - interval '9 days'",
    )
    .execute(&mut d.w.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(d.sessions().await, []);

    let ask = async |who: &str, conversation: &str| {
        let uri = format!("/v1/agent-sessions?conversation={conversation}");
        let r = d.w.as_(who).org(d.org).get(&uri).await;
        let items = r.expect(StatusCode::OK).body["items"].clone();
        let items = items.as_array().unwrap().clone();
        assert!(items.iter().all(|s| s["conversation"] == conversation));
        items.len()
    };
    assert_eq!(ask("alice", "c-1").await, 2);
    assert_eq!(ask("alice", "c-2").await, 1);
    assert_eq!(ask("alice", "c-3").await, 0);
}

#[tokio::test]
async fn a_long_conversation_keeps_every_token_that_may_verify_and_its_newest_calls() {
    let d = Desk::new().await;
    // The first is of twenty minutes ago: it is over.
    let ago = time::OffsetDateTime::now_utc().unix_timestamp() - 20 * 60;
    let over =
        uuid::Builder::from_unix_timestamp_millis(u64::try_from(ago).unwrap() * 1000, &[7; 10])
            .into_uuid();
    d.call(over, json!({ "conversation": "c-1" })).await;
    let tokens: Vec<Uuid> = (0..70).map(|_| Uuid::now_v7()).collect();
    for (i, token) in tokens.iter().enumerate() {
        assert_eq!(
            d.hook(*token, "c-1", &format!("call-{i}")).await,
            StatusCode::NO_CONTENT
        );
    }
    d.call(tokens[69], json!({ "call_id": "call-69" })).await;
    d.call(tokens[69], json!({ "call_id": "call-6" })).await;
    d.call(tokens[69], json!({ "call_id": "call-5" })).await;
    assert_eq!(
        d.sessions().await,
        [row(Some("c-1"), "live", 3), row(None, "live", 1)]
    );
    d.revoke("c-1").await;
    assert_eq!(d.refused_tokens().await, sorted(tokens));
}

/// A token that was made but not used yet is in no session, so the gateway is told the time.
#[tokio::test]
async fn revoking_all_tells_the_gateway_to_refuse_what_was_made_before() {
    let d = Desk::new().await;
    d.call(Uuid::now_v7(), json!({ "conversation": "c-1" }))
        .await;
    d.revoke("c-1").await;
    assert_eq!(d.access().await["revoked_before"], Value::Null);

    let before = time::OffsetDateTime::now_utc();
    d.w.as_("alice")
        .post("/v1/agent-sessions/revoke-all", Value::Null)
        .await
        .expect(StatusCode::OK);
    let at = d.access().await["revoked_before"]
        .as_str()
        .unwrap()
        .to_owned();
    let at = time::OffsetDateTime::parse(&at, &time::format_description::well_known::Rfc3339);
    // The ledger keeps milliseconds or less, so allow for one.
    assert!(at.unwrap() >= before - time::Duration::milliseconds(1));
}

#[tokio::test]
async fn the_hook_is_refused_without_the_gateways_token_and_for_what_is_not_an_id() {
    let d = Desk::new().await;
    let token = Uuid::now_v7();
    for (conversation, call) in [
        ("", "c"),
        ("a b", "c"),
        ("c-1", "a/b"),
        (&"x".repeat(201), "c"),
    ] {
        assert_eq!(
            d.hook(token, conversation, call).await,
            StatusCode::BAD_REQUEST
        );
    }
    let body =
        json!({ "agent_id": d.agent, "token_jti": token, "conversation": "c-1", "call_id": "c" });
    d.w.anonymous()
        .header("x-locksmith-org", &d.org.to_string())
        .post(NAME, body)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    // An agent of another workspace: nothing happens.
    let elsewhere = d.w.person("carol").await.org;
    let theirs = d.w.pg.make(elsewhere).await.agent("theirs").await;
    let body =
        json!({ "agent_id": theirs, "token_jti": token, "conversation": "c-1", "call_id": "c" });
    d.gateway(NAME, body).await.expect(StatusCode::NO_CONTENT);
    assert!(d.sessions().await.is_empty());
    assert_eq!(d.w.count("agent_sessions", elsewhere, "true").await, 0);
}
