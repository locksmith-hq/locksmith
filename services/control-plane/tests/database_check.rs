//! Testing a saved database's user: who may, what they read, and what is recorded.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::database_check::{
    CheckError, CheckFuture, DatabaseAccount, DatabaseCheck, Outcome,
};
use serde_json::json;
use uuid::Uuid;

const BINDINGS: &str = "/v1/gateway-bindings";

/// Answers what the test says, and remembers what it was asked.
struct Gateway {
    answer: Mutex<Result<Outcome, CheckError>>,
    /// Held by a test that wants the gateway to be slow.
    busy: tokio::sync::Mutex<()>,
    asked: Mutex<Vec<(Uuid, Uuid)>>,
}

impl DatabaseCheck for Gateway {
    fn run(&self, org_id: Uuid, secret_id: Uuid) -> CheckFuture<'_> {
        self.asked.lock().unwrap().push((org_id, secret_id));
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(async move {
            let _free = self.busy.lock().await;
            answer
        })
    }
}

fn reader() -> DatabaseAccount {
    DatabaseAccount {
        superuser: false,
        become_superuser: false,
        create_role: false,
        create_db: false,
        bypass_rls: false,
        replication: false,
        server_files: false,
        readable: 4,
        writable: 0,
    }
}

#[tokio::test]
async fn a_saved_database_is_tested_by_who_may_change_it() {
    let gateway = Arc::new(Gateway {
        answer: Mutex::new(Ok(Outcome::Account(reader()))),
        busy: Default::default(),
        asked: Mutex::default(),
    });
    let w = World::start_with(|s| s.with_database_check(gateway.clone())).await;
    let (owner, bob) = (w.person("alice").await, w.person("bob").await);
    let org = owner.org;
    w.plant(org, bob.id, "member").await;
    let mut m = w.pg.make(org).await;
    let env = m.place("shop", "dev").await.env;
    let (password, key) = (
        m.secret(env, "SHOP_DB").await,
        m.secret(env, "API_KEY").await,
    );
    let me = || w.as_("alice").org(org);
    let save = async |binding| {
        let made = me()
            .post(BINDINGS, binding)
            .await
            .expect(StatusCode::CREATED);
        format!("{BINDINGS}/{}/test", made.body["id"].as_str().unwrap())
    };
    let database = save(json!({ "kind": "pg", "name": "shop", "spec": {
        "secret_id": password, "host": "db.example.com", "user": "agent_read", "database": "shop" } }))
    .await;
    let api = save(json!({ "kind": "http", "name": "api", "spec": {
        "secret_id": key, "origin": "https://api.example.com", "header": "Authorization",
        "template": "Bearer {secret}" } }))
    .await;

    let refused = w.as_("bob").org(org).post(&database, json!({})).await;
    refused.expect(StatusCode::FORBIDDEN);
    me().post(&api, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
    // Another workspace's database is not there.
    let elsewhere = w.as_("bob").org(bob.org).post(&database, json!({})).await;
    elsewhere.expect(StatusCode::NOT_FOUND);
    assert!(gateway.asked.lock().unwrap().is_empty());

    let r = me().post(&database, json!({})).await.expect(StatusCode::OK);
    assert_eq!(r.body, serde_json::to_value(reader()).unwrap());
    assert_eq!(*gateway.asked.lock().unwrap(), [(org, password)]);

    for (answer, status, says) in [
        ("address_refused", 422, "private addresses"),
        ("unreachable", 422, "check the host"),
        ("sign_in_refused", 422, "the user or the password"),
        ("database_missing", 422, "no database with that name"),
        ("password_unavailable", 422, "save it again"),
        ("timeout", 422, "too long"),
        ("not_found", 422, "in a moment"),
        ("failed", 422, "as PostgreSQL does"),
        ("", 503, "did not answer"),
    ] {
        *gateway.answer.lock().unwrap() = match answer {
            "" => Err(CheckError::Unavailable),
            reason => Ok(Outcome::Failed(reason.to_owned())),
        };
        let r = me().post(&database, json!({})).await;
        assert_eq!(r.status, status, "{answer}");
        assert!(r.body.to_string().contains(says), "{}", r.body);
    }

    let tested: Vec<_> = w
        .ledger(org)
        .await
        .into_iter()
        .filter(|e| e.0 == "binding.tested")
        .collect();
    assert_eq!(tested.len(), 10);
    assert!(tested[0].3.contains(&password.to_string()));
    assert!(!tested[0].3.contains("reason") && tested[2].3.contains("unreachable"));
}

#[tokio::test]
async fn a_test_is_recorded_even_when_its_caller_leaves() {
    let gateway = Arc::new(Gateway {
        answer: Mutex::new(Ok(Outcome::Account(reader()))),
        busy: Default::default(),
        asked: Mutex::default(),
    });
    let w = World::start_with(|s| s.with_database_check(gateway.clone())).await;
    let org = w.person("alice").await.org;
    let mut m = w.pg.make(org).await;
    let env = m.place("shop", "dev").await.env;
    let password = m.secret(env, "SHOP_DB").await;
    let me = || w.as_("alice").org(org);
    let binding = json!({ "kind": "pg", "name": "shop", "spec": {
        "secret_id": password, "host": "db.example.com", "user": "agent_read", "database": "shop" } });
    let made = me()
        .post(BINDINGS, binding)
        .await
        .expect(StatusCode::CREATED);
    let test = format!("{BINDINGS}/{}/test", made.body["id"].as_str().unwrap());

    let slow = gateway.busy.lock().await;
    let asked = async {
        while gateway.asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = me().post(&test, json!({})) => panic!("the gateway has not answered"),
        () = asked => {}
    }
    drop(slow);
    let recorded = async {
        while !w.ledger(org).await.iter().any(|e| e.0 == "binding.tested") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), recorded)
        .await
        .expect("the test is in the audit log");
}

#[tokio::test]
async fn without_a_gateway_nothing_is_tested() {
    let w = World::start().await;
    let owner = w.person("alice").await;
    let mut m = w.pg.make(owner.org).await;
    let env = m.place("shop", "dev").await.env;
    let password = m.secret(env, "SHOP_DB").await;
    let me = || w.as_("alice").org(owner.org);
    let binding = json!({ "kind": "pg", "name": "shop", "spec": {
        "secret_id": password, "host": "db.example.com", "user": "agent_read", "database": "shop" } });
    let made = me()
        .post(BINDINGS, binding)
        .await
        .expect(StatusCode::CREATED);
    let test = format!("{BINDINGS}/{}/test", made.body["id"].as_str().unwrap());
    let r = me().post(&test, json!({})).await;
    r.expect(StatusCode::SERVICE_UNAVAILABLE);
}
