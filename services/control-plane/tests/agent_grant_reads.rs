//! How the gateway reads an agent's grants: for the secrets a call uses, or in pages to show them. An answer stays small
//! however many secrets the agent may use. That each way answers by the same rules is checked wherever a test asks what
//! the gateway is told (`World::gateway_told`).

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql::Row as _;
use serde_json::{Value, json};
use uuid::Uuid;

const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

async fn world() -> World {
    World::start_with(|s| {
        s.with_service_token(ServiceToken::new(secrecy::SecretString::from(
            SERVICE_TOKEN,
        )))
    })
    .await
}

fn secrets_of(body: &Value) -> Vec<Uuid> {
    let items = body["items"].as_array().unwrap();
    items
        .iter()
        .map(|g| g["secret_id"].as_str().unwrap().parse().unwrap())
        .collect()
}

#[tokio::test]
async fn a_read_that_names_no_secret_or_page_properly_is_refused() {
    let w = world().await;
    let org = w.person("alice").await.org;
    let agent = w.pg.make(org).await.agent("bot").await;
    let id = Uuid::now_v7();
    let many = vec![id.to_string(); 101].join(",");
    for query in [
        "?secrets=".to_owned(),
        "?secrets=STRIPE_KEY".to_owned(),
        "?secrets=prj_abcdefghijklmn".to_owned(),
        format!("?secrets={many}"),
        format!("?secrets={id}&limit=5"),
        "?limit=0".to_owned(),
        "?limit=1001".to_owned(),
        "?limit=5&after=nope".to_owned(),
        "?after=AAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        "?secret=x".to_owned(),
    ] {
        let r = w.gateway_grants(SERVICE_TOKEN, org, agent, &query).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{query}");
    }
    let named = format!("?secrets={id}");
    let r = w.gateway_grants("wrong", org, agent, &named).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = w.gateway_grants(SERVICE_TOKEN, org, id, &named).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "no such agent");
}

/// Naming a secret never gives it: one the agent holds no grant on, one of another workspace, and one that does not
/// exist are left out, the same way.
#[tokio::test]
async fn a_named_secret_the_agent_may_not_use_is_left_out() {
    let w = world().await;
    let (org, other) = (w.person("alice").await.org, w.person("bob").await.org);
    let mut m = w.pg.make(org).await;
    let env = m.place("shop", "dev").await.env;
    let (mine, not_mine) = (m.secret(env, "MINE").await, m.secret(env, "NOT_MINE").await);
    let agent = m.agent("bot").await;
    m.grant(agent, mine).await;
    let mut o = w.pg.make(other).await;
    let env = o.place("shop", "dev").await.env;
    let foreign = o.secret(env, "FOREIGN").await;
    let foreign_public = w.public_id("secrets", foreign).await;

    let named = format!(
        "?secrets={mine},{not_mine},{foreign},{foreign_public},{}",
        Uuid::now_v7()
    );
    let r = w.gateway_grants(SERVICE_TOKEN, org, agent, &named).await;
    assert_eq!(secrets_of(&r.expect(StatusCode::OK).body), [mine]);
    let r = w
        .gateway_grants(
            SERVICE_TOKEN,
            org,
            agent,
            &format!("?secrets={foreign_public}"),
        )
        .await;
    assert!(secrets_of(&r.expect(StatusCode::OK).body).is_empty());
}

/// A key with a grant of each kind can end a page between the two, and a page shows neither scope nor limits.
#[tokio::test]
async fn pages_neither_skip_nor_repeat_a_key_with_two_grants() {
    let w = world().await;
    let org = w.person("alice").await.org;
    let mut m = w.pg.make(org).await;
    let env = m.place("shop", "dev").await.env;
    let agent = m.agent("bot").await;
    for name in ["A", "B"] {
        let secret = m.secret(env, name).await;
        m.grant(agent, secret).await;
        w.exec(
            "INSERT INTO agent_grants (org_id, agent_id, secret_id, mode, scope) \
             SELECT org_id, $1, id, 'delegate', '{\"actions\":[\"s3:GetObject\"],\"resources\":[\"*\"]}' \
             FROM secrets WHERE id = $2",
            &[agent, secret],
        )
        .await;
    }
    assert_eq!(w.gateway_told(SERVICE_TOKEN, org, agent).await.len(), 4);
    let mut seen = Vec::new();
    let mut query = "?limit=1".to_owned();
    for _ in 0..4 {
        let r = w.gateway_grants(SERVICE_TOKEN, org, agent, &query).await;
        let body = r.expect(StatusCode::OK).body;
        let item = &body["items"][0];
        assert!(item.get("scope").is_none() && item.get("limits").is_none());
        seen.push(format!("{} {}", item["secret_name"], item["mode"]));
        query = format!("?limit=1&after={}", body["next"].as_str().unwrap_or(""));
    }
    assert_eq!(
        seen,
        [
            r#""A" "relay""#,
            r#""A" "delegate""#,
            r#""B" "relay""#,
            r#""B" "delegate""#
        ]
    );
    assert!(query.ends_with('='), "the last page has no next");
}

/// 5,000 secrets, for an agent granted the whole project and for a user's own agent. The whole list is more than the
/// 1 MB a gateway used to read, which refused every call; what a call needs stays a few hundred bytes.
#[tokio::test]
async fn an_answer_stays_small_for_an_agent_with_thousands_of_secrets() {
    let w = world().await;
    let alice = w.person("alice").await;
    let mut m = w.pg.make(alice.org).await;
    let place = m.place("storefront", "production").await;
    w.exec(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) \
         SELECT org_id, project_id, id, 'PAYMENTS_PROVIDER_API_KEY_' || n FROM environments, generate_series(1, 5000) n \
         WHERE id = $1",
        &[place.env],
    )
    .await;
    let bot = m.agent("bot").await;
    w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, includes_restricted) \
         SELECT org_id, $1, id, true FROM projects WHERE id = $2",
        &[bot, place.project],
    )
    .await;
    let laptop = m.user_agent("laptop", alice.id).await;
    let key = w
        .row(
            "SELECT id FROM secrets WHERE name = $1",
            "PAYMENTS_PROVIDER_API_KEY_4999",
        )
        .await;
    let key: Uuid = key.get("id");

    for agent in [bot, laptop] {
        let ask = async |query: String| {
            let r = w
                .gateway_grants(SERVICE_TOKEN, alice.org, agent, &query)
                .await;
            r.expect(StatusCode::OK).body
        };
        let whole = ask(String::new()).await;
        assert_eq!(secrets_of(&whole).len(), 5000);
        assert!(whole.to_string().len() > 1024 * 1024);
        let one = ask(format!("?secrets={key}")).await;
        assert_eq!(secrets_of(&one), [key]);
        assert!(one.to_string().len() < 1024, "{one}");
        let page = ask("?limit=100".to_owned()).await;
        assert_eq!(secrets_of(&page).len(), 100);
        assert_ne!(page["next"], json!(null));
    }
}
