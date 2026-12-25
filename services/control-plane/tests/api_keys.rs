//! API keys of users: what they are refused first, then what they do (`src/api_keys.rs`, `src/api/api_keys.rs`).

mod common;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use common::people::{Call, Person, Reply, World};
use ls_control_plane::app;
use ls_control_plane::authz::key_access::{Rule, rule_of};
use ls_control_plane::authz::routes::{Need, need_of};
use ls_control_plane::db::sql;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::{Value, json};
use uuid::Uuid;

const KEYS: &str = "/v1/api-keys";

/// The most a user's key may have.
fn everything() -> Value {
    json!({
        "projects": "change", "secrets": "change", "agent_access": "change",
        "agent_setup": "view", "users": "view", "audit_log": "view",
    })
}

struct Key {
    id: String,
    text: String,
}

impl Key {
    fn of(r: &Reply) -> Self {
        Self {
            id: r.body["api_key"]["id"].as_str().unwrap().to_owned(),
            text: r.body["key"].as_str().unwrap().to_owned(),
        }
    }

    fn on<'w>(&self, w: &'w World) -> Call<'w> {
        w.anonymous()
            .header("authorization", &format!("Bearer {}", self.text))
    }

    async fn works(&self, w: &World) -> StatusCode {
        self.on(w).get("/v1/api-keys/current").await.status
    }
}

async fn make(w: &World, who: &str, org: Uuid, body: Value) -> Reply {
    w.as_(who).org(org).post(KEYS, body).await
}

/// A key of `who` for everything a key may do.
async fn full(w: &World, who: &str, org: Uuid) -> Key {
    let body = json!({ "name": "ci", "access": everything(), "all_projects": true });
    Key::of(&make(w, who, org, body).await.expect(StatusCode::CREATED))
}

/// Alice owns a workspace and Bob is a member of it.
async fn team(w: &World) -> (Person, Person) {
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    (alice, bob)
}

#[tokio::test]
async fn a_key_that_would_do_too_much_or_nothing_is_not_made() {
    let w = World::start().await;
    let (alice, bob) = team(&w).await;
    let place = w.pg.make(alice.org).await.place("shop", "dev").await;
    let project = w.public_id("projects", place.project).await;
    let view = json!({ "projects": "view" });
    for (why, body) in [
        (
            "no access",
            json!({ "name": "k", "access": {}, "all_projects": true }),
        ),
        ("no projects", json!({ "name": "k", "access": view })),
        (
            "both kinds of projects",
            json!({ "name": "k", "access": view, "all_projects": true, "project_ids": [project] }),
        ),
        (
            "changes users",
            json!({ "name": "k", "access": { "users": "change" }, "all_projects": true }),
        ),
        (
            "an area of the workspace",
            json!({ "name": "k", "access": { "audit_log": "view" }, "project_ids": [project] }),
        ),
        (
            "no such area",
            json!({ "name": "k", "access": { "billing": "view" }, "all_projects": true }),
        ),
        (
            "no name",
            json!({ "name": " ", "access": view, "all_projects": true }),
        ),
        (
            "no life",
            json!({ "name": "k", "access": view, "all_projects": true, "expires_in_days": 0 }),
        ),
        (
            "over a year",
            json!({ "name": "k", "access": view, "all_projects": true, "expires_in_days": 366 }),
        ),
        (
            "no address",
            json!({ "name": "k", "access": view, "all_projects": true, "allowed_cidrs": ["here"] }),
        ),
        (
            "host bits",
            json!({ "name": "k", "access": view, "all_projects": true, "allowed_cidrs": ["203.0.113.7/24"] }),
        ),
        (
            "an unknown field",
            json!({ "name": "k", "access": view, "all_projects": true, "key": "mine" }),
        ),
    ] {
        let r = make(&w, "alice", alice.org, body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{why}: {}", r.body);
    }
    // A project of another workspace is not there.
    let other = w.pg.make(bob.org).await.project("theirs").await;
    let body = json!({ "name": "k", "access": view, "project_ids": [other] });
    make(&w, "bob", alice.org, body.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    // The development caller is nobody, and the tokens `smith login` and the desktop app keep are not the console's.
    w.anonymous()
        .dev(alice.org)
        .post(KEYS, body.clone())
        .await
        .expect(StatusCode::UNAUTHORIZED);
    for client in ["smith-cli", "locksmith-desktop"] {
        let r = w
            .as_with("alice", json!({ "azp": client }))
            .org(alice.org)
            .post(KEYS, body.clone())
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{client}: {}", r.text);
        assert!(r.text.contains("console"), "{}", r.text);
    }
    assert_eq!(w.count("api_keys", alice.org, "true").await, 0);
}

#[tokio::test]
async fn where_the_console_has_a_client_of_its_own_no_other_client_makes_a_key() {
    let w = World::start_with(|state| state.with_console_client("acme-console")).await;
    let alice = w.person("alice").await;
    for (client, status) in [
        ("acme-console", StatusCode::CREATED),
        ("acme-cli", StatusCode::FORBIDDEN),
        ("locksmith-web", StatusCode::FORBIDDEN),
    ] {
        let body = json!({ "name": client, "access": { "secrets": "view" }, "all_projects": true });
        let r = w
            .as_with("alice", json!({ "azp": client }))
            .org(alice.org)
            .post(KEYS, body)
            .await;
        assert_eq!(r.status, status, "{client}: {}", r.text);
    }
}

/// Every route of the API, called with an owner's key that has all a key may have.
#[tokio::test]
async fn a_key_is_refused_everywhere_it_is_not_let_in() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let key = full(&w, "alice", alice.org).await;
    let spec = app::openapi();
    let (mut refused, mut open) = (0, Vec::new());
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (verb, op) in item.as_object().unwrap() {
            let Some(id) = op["operationId"].as_str() else {
                continue;
            };
            let closed = matches!(rule_of(id), None | Some(Rule::Agents | Rule::SendOut));
            // It reads its body before it looks who asks, and then refuses a key as every sign-in route does.
            if id == "accept_invite"
                || !closed
                || matches!(need_of(id), Some(Need::Public | Need::Service))
            {
                continue;
            }
            let uri: String = path
                .split('/')
                .map(|s| {
                    if s.starts_with('{') {
                        Uuid::nil().to_string()
                    } else {
                        s.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let verb: Method = verb.to_ascii_uppercase().parse().unwrap();
            let body = (verb != Method::GET && verb != Method::DELETE).then(|| json!({}));
            let r = key.on(&w).send(verb, &uri, body).await;
            match r.status {
                StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => refused += 1,
                other => open.push(format!("{id}: {other} {}", r.text)),
            }
        }
    }
    assert!(open.is_empty(), "not refused:\n{}", open.join("\n"));
    assert!(refused > 100, "{refused}");
    // Neither do the MCP endpoint and the gateway's own routes take one.
    for uri in ["/mcp", "/internal/v1/bindings"] {
        let r = key.on(&w).post(uri, json!({})).await;
        assert!(!r.status.is_success(), "{uri}: {}", r.status);
    }
}

#[tokio::test]
async fn a_key_does_what_its_user_may_do_and_the_log_names_it() {
    let w = World::start().await;
    let (alice, _) = team(&w).await;
    let key = full(&w, "alice", alice.org).await;
    assert!(key.text.starts_with("lsuk_"));

    let project = key
        .on(&w)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let project = project.body["id"].as_str().unwrap().to_owned();
    let envs = format!("/v1/projects/{project}/environments");
    let env = key
        .on(&w)
        .post(&envs, json!({ "name": "ci" }))
        .await
        .expect(StatusCode::CREATED);
    let env = format!("{envs}/{}", env.body["id"].as_str().unwrap());
    let secrets = format!("{env}/secrets");
    let secret = key
        .on(&w)
        .post(&secrets, json!({ "name": "PAY_KEY" }))
        .await
        .expect(StatusCode::CREATED);
    let secret = format!("{secrets}/{}", secret.body["id"].as_str().unwrap());
    for patch in [
        json!({ "name": "PAY_TOKEN" }),
        json!({ "description": "for payments" }),
    ] {
        key.on(&w)
            .patch(&secret, patch)
            .await
            .expect(StatusCode::OK);
    }
    key.on(&w)
        .patch(&env, json!({ "description": "for the pipeline" }))
        .await
        .expect(StatusCode::OK);
    // What guards production and agents stays the user's.
    for patch in [
        json!({ "production": true }),
        json!({ "require_approval": false }),
        json!({ "agent_limits": { "limits": null, "agent_identities": false } }),
    ] {
        let r = key.on(&w).patch(&env, patch).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    // Where the value is sent stays the user's too: naming a service binds the secret to its host.
    let write = |service: Option<&str>| json!({ "version": 1, "key_ref": "", "ciphertext": "", "wrapped_dek": "", "service": service });
    let sealed = format!("{secret}/sealed-versions");
    let r = key.on(&w).post(&sealed, write(Some("github"))).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = key.on(&w).post(&sealed, write(None)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    key.on(&w)
        .get(&format!("{secret}/writes/2026-12"))
        .await
        .expect(StatusCode::NOT_FOUND);
    for uri in ["/v1/orgs/current", "/v1/orgs/current/members", "/v1/agents"] {
        key.on(&w).get(uri).await.expect(StatusCode::OK);
    }

    let ledger = w.ledger(alice.org).await;
    let id = w.internal_id(&key.id).await.to_string();
    let made = ledger.iter().find(|e| e.0 == "api_key.created").unwrap();
    assert!(made.3.contains(&id) && !made.3.contains("via_key_id"));
    let done = ledger.iter().find(|e| e.0 == "secret.created").unwrap();
    assert_eq!(done.1, format!("user:{}", alice.id));
    assert!(done.3.contains("via_key_id") && done.3.contains(&id));
    let renames: Vec<_> = ledger.iter().filter(|e| e.0 == "secret.renamed").collect();
    assert_eq!(renames.len(), 1, "a description is not a rename");
    assert!(renames[0].3.contains(&id) && !renames[0].3.contains("PAY"));

    let mine = w.as_("alice").org(alice.org).get(KEYS).await;
    let shown = &mine.expect(StatusCode::OK).body["items"][0];
    assert_eq!(shown["state"], "active");
    assert_eq!(shown["access"], everything());
    assert_eq!(shown["last4"], key.text[key.text.len() - 4..]);
    assert!(shown["last_used_at"].is_string());
    assert!(!shown.to_string().contains(&key.text));
}

#[tokio::test]
async fn a_key_never_does_more_than_its_user_may_do_now() {
    let w = World::start().await;
    let (alice, bob) = team(&w).await;
    // The log is for owners and admins, whatever the key was given.
    let log = "/v1/audit/ledger";
    let key = full(&w, "bob", alice.org).await;
    key.on(&w).get(log).await.expect(StatusCode::FORBIDDEN);

    w.plant(alice.org, bob.id, "admin").await;
    key.on(&w).get(log).await.expect(StatusCode::OK);
    // An admin may see everyone's keys; an admin's key may not, nor make one.
    key.on(&w)
        .get("/v1/api-keys?all=true")
        .await
        .expect(StatusCode::FORBIDDEN);

    w.as_("alice")
        .org(alice.org)
        .delete(&format!(
            "/v1/orgs/current/members/{}",
            w.user_public(bob.id).await
        ))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(key.works(&w).await, StatusCode::UNAUTHORIZED);
    // Coming back does not bring the old key back.
    w.plant(alice.org, bob.id, "member").await;
    assert_eq!(key.works(&w).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_key_for_chosen_projects_sees_no_other() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let mut m = w.pg.make(alice.org).await;
    let (shop, bank) = (m.place("shop", "dev").await, m.place("bank", "dev").await);
    m.secret(shop.env, "PAY_KEY").await;
    m.secret(bank.env, "BANK_KEY").await;
    let (shop, bank) = (shop.project, bank.project);
    let body = json!({
        "name": "shop only", "access": { "projects": "change", "secrets": "view" }, "project_ids": [shop],
    });
    let made = make(&w, "alice", alice.org, body)
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(made.body["api_key"]["project_ids"], json!([shop]));
    assert_eq!(made.headers["cache-control"], "no-store");
    let key = Key::of(&made);

    let seen = key.on(&w).get("/v1/projects").await.expect(StatusCode::OK);
    assert_eq!(seen.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(seen.body["items"][0]["id"], json!(shop));
    let secrets = key.on(&w).get("/v1/secrets").await.expect(StatusCode::OK);
    assert!(secrets.text.contains("PAY_KEY") && !secrets.text.contains("BANK_KEY"));
    for uri in [
        format!("/v1/projects/{bank}"),
        format!("/v1/projects/{bank}/environments"),
    ] {
        key.on(&w).get(&uri).await.expect(StatusCode::NOT_FOUND);
    }
    key.on(&w)
        .patch(
            &format!("/v1/projects/{shop}"),
            json!({ "description": "x" }),
        )
        .await
        .expect(StatusCode::OK);
    // A new project would be outside its list, and the workspace's users are.
    let r = key
        .on(&w)
        .post("/v1/projects", json!({ "name": "new" }))
        .await;
    assert!(
        r.expect(StatusCode::FORBIDDEN)
            .text
            .contains("every project")
    );
    let r = key.on(&w).get("/v1/orgs/current/members").await;
    assert!(
        r.expect(StatusCode::FORBIDDEN)
            .text
            .contains("`users: view`")
    );
}

#[tokio::test]
async fn a_key_works_only_where_and_while_it_is_allowed() {
    let w = World::start().await;
    let (alice, _) = team(&w).await;
    let body = json!({
        "name": "office", "access": { "projects": "view" }, "all_projects": true,
        "allowed_cidrs": ["203.0.113.0/24"],
    });
    let office = Key::of(&make(&w, "alice", alice.org, body).await);
    let from = |ip: &'static str| office.on(&w).header("x-forwarded-for", ip);
    from("203.0.113.9")
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK);
    from("198.51.100.7")
        .get("/v1/projects")
        .await
        .expect(StatusCode::FORBIDDEN);
    office
        .on(&w)
        .get("/v1/projects")
        .await
        .expect(StatusCode::FORBIDDEN);

    // It names its workspace; the header may only say the same.
    let key = full(&w, "alice", alice.org).await;
    key.on(&w)
        .org(alice.org)
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK);
    let other = w.person("carol").await.org;
    key.on(&w)
        .org(other)
        .get("/v1/projects")
        .await
        .expect(StatusCode::NOT_FOUND);

    let settings = "/v1/api-keys/settings";
    let bob = || w.as_("bob").org(alice.org);
    bob()
        .put(settings, json!({ "enabled": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    let owner = || w.as_("alice").org(alice.org);
    owner()
        .put(settings, json!({ "max_days": 45 }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    owner()
        .put(settings, json!({ "enabled": false, "max_days": 30 }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(bob().get(settings).await.body["max_days"], 30);
    assert_eq!(key.works(&w).await, StatusCode::FORBIDDEN);
    let short = json!({ "name": "k", "access": { "projects": "view" }, "all_projects": true });
    make(&w, "alice", alice.org, short.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    owner()
        .put(settings, json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(key.works(&w).await, StatusCode::OK);
    let made = make(&w, "alice", alice.org, short).await;
    let id = w.internal_id(&Key::of(&made).id).await;
    assert_eq!(
        w.count(
            "api_keys",
            alice.org,
            "expires_at = created_at + interval '30 days'"
        )
        .await,
        1
    );

    w.exec(
        "UPDATE api_keys SET created_at = now() - interval '40 days', expires_at = now() WHERE id = $1",
        &[id],
    )
    .await;
    assert_eq!(Key::of(&made).works(&w).await, StatusCode::UNAUTHORIZED);
    w.exec(
        "UPDATE orgs SET deleted_at = now() WHERE id = $1",
        &[alice.org],
    )
    .await;
    assert_eq!(key.works(&w).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn keys_are_revoked_by_their_user_and_by_admins_and_ten_is_the_most() {
    let w = World::start().await;
    let (alice, _) = team(&w).await;
    let (hers, his) = (
        full(&w, "alice", alice.org).await,
        full(&w, "bob", alice.org).await,
    );
    let bob = || w.as_("bob").org(alice.org);
    bob()
        .delete(&format!("{KEYS}/{}", hers.id))
        .await
        .expect(StatusCode::NOT_FOUND);
    bob()
        .get("/v1/api-keys?all=true")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        bob().get(KEYS).await.body["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    bob()
        .get("/v1/api-keys/current")
        .await
        .expect(StatusCode::NOT_FOUND);

    let owner = || w.as_("alice").org(alice.org);
    let all = owner().get("/v1/api-keys?all=true").await;
    assert_eq!(all.body["items"].as_array().unwrap().len(), 2);
    for _ in 0..2 {
        owner()
            .delete(&format!("{KEYS}/{}", his.id))
            .await
            .expect(StatusCode::NO_CONTENT);
    }
    assert_eq!(his.works(&w).await, StatusCode::UNAUTHORIZED);
    assert_eq!(hers.works(&w).await, StatusCode::OK);
    assert_eq!(bob().get(KEYS).await.body["items"][0]["state"], "revoked");
    let ledger = w.ledger(alice.org).await;
    assert_eq!(
        ledger.iter().filter(|e| e.0 == "api_key.revoked").count(),
        1
    );

    for _ in 0..10 {
        full(&w, "bob", alice.org).await;
    }
    let body = json!({ "name": "k", "access": { "projects": "view" }, "all_projects": true });
    make(&w, "bob", alice.org, body)
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_replaced_key_ends_now_or_a_little_later() {
    let w = World::start().await;
    let (alice, _) = team(&w).await;
    let old = full(&w, "alice", alice.org).await;
    let replace = async |who: &str, key: &Key, hours: i64| {
        w.as_(who)
            .org(alice.org)
            .post(
                &format!("{KEYS}/{}/replace", key.id),
                json!({ "overlap_hours": hours }),
            )
            .await
    };
    replace("bob", &old, 0).await.expect(StatusCode::NOT_FOUND);
    replace("alice", &old, 5)
        .await
        .expect(StatusCode::BAD_REQUEST);

    let r = replace("alice", &old, 24).await.expect(StatusCode::CREATED);
    let next = Key::of(&r);
    assert_eq!(r.body["api_key"]["access"], everything());
    assert_eq!(old.works(&w).await, StatusCode::OK);
    assert_eq!(next.works(&w).await, StatusCode::OK);
    replace("alice", &old, 0).await.expect(StatusCode::CONFLICT);
    let id = w.internal_id(&old.id).await;
    let soon = "replaced_by IS NOT NULL AND expires_at <= now() + interval '24 hours'";
    assert_eq!(w.count("api_keys", alice.org, soon).await, 1);

    let last = replace("alice", &next, 0).await.expect(StatusCode::CREATED);
    assert_eq!(next.works(&w).await, StatusCode::UNAUTHORIZED);
    assert_eq!(Key::of(&last).works(&w).await, StatusCode::OK);
    let same = "expires_at = created_at + interval '90 days'";
    assert_eq!(w.count("api_keys", alice.org, same).await, 1);
    let ledger = w.ledger(alice.org).await;
    let event = ledger.iter().find(|e| e.0 == "api_key.replaced").unwrap();
    assert!(event.3.contains(&id.to_string()) && event.3.contains("new_api_key_id"));

    // The new key may have an expiration of its own.
    let last = Key::of(&last);
    let ending = async |days: i64| {
        w.as_("alice")
            .org(alice.org)
            .post(
                &format!("{KEYS}/{}/replace", last.id),
                json!({ "expires_in_days": days }),
            )
            .await
    };
    for refused in [0, 366] {
        ending(refused).await.expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(last.works(&w).await, StatusCode::OK);
    ending(12).await.expect(StatusCode::CREATED);
    let own = "expires_at = created_at + interval '12 days'";
    assert_eq!(w.count("api_keys", alice.org, own).await, 1);
}

#[tokio::test]
async fn a_shorter_limit_reaches_old_keys_only_when_asked_and_never_at_once() {
    let w = World::start().await;
    let (alice, _) = team(&w).await;
    let settings = "/v1/api-keys/settings";
    let owner = || w.as_("alice").org(alice.org);
    // Bob's first key is 60 days old, his second is new, and the third ends within the week anyway.
    let (old, new, ending) = (
        full(&w, "bob", alice.org).await,
        full(&w, "bob", alice.org).await,
        full(&w, "bob", alice.org).await,
    );
    let (old_id, ending_id) = (
        w.internal_id(&old.id).await,
        w.internal_id(&ending.id).await,
    );
    for (id, set) in [
        (
            old_id,
            "created_at = now() - interval '60 days', expires_at = now() + interval '30 days'",
        ),
        (
            ending_id,
            "created_at = now() - interval '87 days', expires_at = now() + interval '3 days'",
        ),
    ] {
        let mut c = w.pg.admin().await;
        sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "UPDATE api_keys SET {set} WHERE id = '{id}'"
        )))
        .execute(&mut c)
        .await
        .unwrap();
    }

    let seen = owner().get(settings).await;
    let over = |days: i64| {
        let all = seen.body["outlasting"].as_array().unwrap();
        all.iter().find(|o| o["max_days"] == days).unwrap()["keys"].clone()
    };
    assert_eq!((over(30), over(90)), (json!(2), json!(0)));
    // A member may read the rules, not how many keys others have.
    let theirs = w.as_("bob").org(alice.org).get(settings).await;
    assert_eq!(theirs.body["outlasting"], json!([]));

    let left = "expires_at > now() + interval '29 days'";
    owner()
        .put(settings, json!({ "max_days": 30 }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(w.count("api_keys", alice.org, left).await, 2);

    let shorter = json!({ "max_days": 30, "shorten_existing": true });
    let r = owner().put(settings, shorter).await.expect(StatusCode::OK);
    assert_eq!(
        r.body["outlasting"][0],
        json!({ "max_days": 30, "keys": 0 })
    );
    let week = format!(
        "id = '{old_id}' AND expires_at BETWEEN now() + interval '6 days' AND now() + interval '7 days'"
    );
    assert_eq!(w.count("api_keys", alice.org, &week).await, 1);
    assert_eq!(
        w.count(
            "api_keys",
            alice.org,
            "expires_at = created_at + interval '30 days'"
        )
        .await,
        1
    );
    let untouched = format!("id = '{ending_id}' AND expires_at > now() + interval '2 days'");
    assert_eq!(w.count("api_keys", alice.org, &untouched).await, 1);
    for key in [&old, &new, &ending] {
        assert_eq!(key.works(&w).await, StatusCode::OK);
    }

    // Its user hears of it, once for each key; the owner who did it does not. A longer limit gives nothing back.
    owner()
        .put(
            settings,
            json!({ "max_days": 365, "shorten_existing": true }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(w.count("api_keys", alice.org, &week).await, 1);
    let told = |body: &Value| -> Vec<Value> {
        let all = body["items"].as_array().unwrap();
        all.iter()
            .filter(|i| i["kind"] == "api_key.shortened")
            .cloned()
            .collect()
    };
    let bobs = told(
        &w.as_("bob")
            .org(alice.org)
            .get("/v1/notifications")
            .await
            .body,
    );
    assert_eq!(bobs.len(), 2, "{bobs:?}");
    assert!(
        bobs.iter().any(|n| n.to_string().contains("in 7 days")),
        "{bobs:?}"
    );
    assert!(told(&owner().get("/v1/notifications").await.body).is_empty());

    // An owner who shortens a key of their own hears of that one.
    full(&w, "alice", alice.org).await;
    owner()
        .put(
            settings,
            json!({ "max_days": 30, "shorten_existing": true }),
        )
        .await
        .expect(StatusCode::OK);
    let own = told(&owner().get("/v1/notifications").await.body);
    assert_eq!(own.len(), 1, "{own:?}");

    // That mail stands for the reminder of the days left: only the key nobody shortened gets one, until the last day.
    assert_eq!(reminders(&w, "bob", alice.org).await.len(), 1);
    let mut c = w.pg.admin().await;
    sql::query("UPDATE api_keys SET expires_at = now() + interval '12 hours' WHERE id = $1")
        .bind(old_id)
        .execute(&mut c)
        .await
        .unwrap();
    let all = reminders(&w, "bob", alice.org).await;
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(
        all.iter().any(|n| n.contains("ends within a day")),
        "{all:?}"
    );
}

#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

impl Outbox {
    fn last(&self) -> OutboundMail {
        self.0.lock().unwrap().pop().expect("an email was sent")
    }
}

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

#[tokio::test]
async fn making_a_key_takes_a_code_and_a_found_one_can_be_ended_by_anyone() {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| s.with_mailer(mailer)).await;
    let alice = w.person("alice").await;
    let signed_in = || w.as_with("alice", json!({ "sid": "one" })).org(alice.org);
    let body = json!({ "name": "deploy", "access": everything(), "all_projects": true });
    let r = signed_in()
        .post(KEYS, body.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("step-up-required"), "{}", r.text);
    signed_in()
        .post("/v1/me/sign-in-code/step-up", Value::Null)
        .await
        .expect(StatusCode::OK);
    let mail = outbox.last().text;
    let at = mail.find("Enter ").unwrap() + "Enter ".len();
    signed_in()
        .post(
            "/v1/me/sign-in-code/verify",
            json!({ "code": &mail[at..at + 6] }),
        )
        .await
        .expect(StatusCode::OK);
    let key = Key::of(
        &signed_in()
            .post(KEYS, body)
            .await
            .expect(StatusCode::CREATED),
    );
    let mail = outbox.last();
    assert_eq!(mail.to, "alice@acme.test");
    assert!(mail.text.contains("API key: deploy"), "{}", mail.text);
    assert!(!mail.text.contains(&key.text) && !mail.html.contains(&key.text));

    let report = async |text: &str| {
        w.anonymous()
            .post("/v1/api-keys/revoke", json!({ "key": text }))
            .await
            .expect(StatusCode::NO_CONTENT)
    };
    report("lsuk_nothing").await;
    assert_eq!(key.works(&w).await, StatusCode::OK);
    report(&key.text).await;
    assert_eq!(key.works(&w).await, StatusCode::UNAUTHORIZED);
    assert!(outbox.last().subject.contains("found and revoked"));
    let ledger = w.ledger(alice.org).await;
    assert!(ledger.iter().any(|e| e.0 == "api_key.reported"));
    // Again: the same answer, and nobody is told twice.
    report(&key.text).await;
    assert!(outbox.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_hold_on_changes_stops_a_key_from_changing_but_not_from_reading() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let key = full(&w, "alice", alice.org).await;
    sql::query(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'billing.suspension', ARRAY['changes'], 'under review', 'service:control_plane')",
    )
    .bind(alice.org)
    .execute(&mut w.pg.admin().await)
    .await
    .unwrap();
    // The API keeps a workspace's holds for a few seconds.
    tokio::time::sleep(std::time::Duration::from_millis(5_200)).await;
    let refused = key
        .on(&w)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await;
    assert_eq!(refused.status, StatusCode::LOCKED, "{:?}", refused.body);
    key.on(&w).get("/v1/projects").await.expect(StatusCode::OK);
}

#[tokio::test]
async fn a_key_makes_a_block_longer_and_never_shorter() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let agent =
        w.pg.make(alice.org)
            .await
            .user_agent("laptop", alice.id)
            .await;
    let block = format!("/v1/agents/{}/block", w.public_id("agents", agent).await);
    let key = full(&w, "alice", alice.org).await;
    let put = async |call: Call<'_>, body: Value| {
        let r = call.put(&block, body).await;
        r.expect(StatusCode::OK).body["until"].clone()
    };

    let day = put(key.on(&w), json!({ "duration": "24h" })).await;
    assert_eq!(put(key.on(&w), json!({ "duration": "1h" })).await, day);
    let ever = put(key.on(&w), json!({ "duration": "indefinite" })).await;
    assert_eq!(ever, Value::Null);

    // Her own block, which she may shorten in the console and her key may not.
    let me = || w.as_("alice").org(alice.org);
    assert_eq!(put(me(), json!({ "duration": "indefinite" })).await, ever);
    assert_eq!(put(key.on(&w), json!({ "duration": "1h" })).await, ever);
    assert!(put(me(), json!({ "duration": "1h" })).await.is_string());
}

/// The `api_key.ending` notifications `who` has, as text.
async fn reminders(w: &World, who: &str, org: Uuid) -> Vec<String> {
    let r = w.as_(who).org(org).get("/v1/notifications").await;
    let all = r.body["items"].as_array().unwrap();
    all.iter()
        .filter(|i| i["kind"] == "api_key.ending")
        .map(Value::to_string)
        .collect()
}

#[tokio::test]
async fn a_user_hears_30_7_and_1_days_before_their_key_ends() {
    let w = World::start().await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    let org = alice.org;
    let key = full(&w, "bob", org).await;
    let id = w.internal_id(&key.id).await;
    let set = async |values: &str| {
        let mut c = w.pg.admin().await;
        sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "UPDATE api_keys SET {values} WHERE id = '{id}'"
        )))
        .execute(&mut c)
        .await
        .unwrap();
    };
    let told = async || reminders(&w, "bob", org).await;
    assert!(told().await.is_empty(), "90 days are left");

    // Not one that was made to last this long, one that is replaced or revoked, or while keys are turned off.
    let ends = "expires_at = now() + interval '20 days'";
    set(&format!("{ends}, created_at = now()")).await;
    assert!(told().await.is_empty(), "made for 20 days");
    let old = "created_at = now() - interval '60 days'";
    set(&format!("{old}, replaced_by = id")).await;
    assert!(told().await.is_empty(), "replaced");
    set("replaced_by = NULL, revoked_at = now()").await;
    assert!(told().await.is_empty(), "revoked");
    set("revoked_at = NULL").await;
    let switch = async |on: bool| {
        w.as_("alice")
            .org(org)
            .put(
                "/v1/api-keys/settings",
                json!({ "enabled": on, "max_days": 365 }),
            )
            .await
            .expect(StatusCode::OK);
    };
    switch(false).await;
    assert!(told().await.is_empty(), "turned off");
    switch(true).await;

    // Each reminder once, however often the inbox is read.
    for (left, count, words) in [
        ("20 days", 1, "ends in 20 days"),
        ("6 days", 2, "ends in 6 days"),
        ("5 hours", 3, "ends within a day"),
    ] {
        set(&format!("expires_at = now() + interval '{left}'")).await;
        told().await;
        let all = told().await;
        assert_eq!(all.len(), count, "{all:?}");
        assert!(all.iter().any(|n| n.contains(words)), "{all:?}");
    }
    // It is the user's own key: the owner is not told.
    assert!(reminders(&w, "alice", org).await.is_empty());
}
