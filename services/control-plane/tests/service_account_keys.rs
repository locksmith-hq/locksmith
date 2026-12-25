//! API keys of service accounts and what an account may do: refusals first (`src/api/service_account_keys.rs`).

mod common;

use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode};
use common::people::{Call, Reply, World};
use ls_control_plane::app;
use ls_control_plane::authz::key_access::{Rule, rule_of};
use ls_control_plane::authz::routes::{Need, need_of};
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::{Value, json};
use uuid::Uuid;

const ACCOUNTS: &str = "/v1/service-accounts";

/// The most an account may have.
fn everything() -> Value {
    json!({
        "projects": "change", "secrets": "change", "agent_access": "change",
        "agent_setup": "view", "users": "view", "audit_log": "view",
    })
}

/// Alice's workspace, where Bob is a member and Dana an admin, with a service account.
struct Shop {
    w: World,
    org: Uuid,
    account: String,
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

    fn on<'w>(&self, s: &'w Shop) -> Call<'w> {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {}", self.text))
    }

    async fn works(&self, s: &Shop) -> StatusCode {
        self.on(s).get("/v1/api-keys/current").await.status
    }
}

impl Shop {
    async fn on(w: World) -> Self {
        let org = w.person("alice").await.org;
        for (who, role) in [("bob", "member"), ("dana", "admin")] {
            let id = w.person(who).await.id;
            w.plant(org, id, role).await;
        }
        let made = w
            .as_("alice")
            .org(org)
            .post(ACCOUNTS, json!({ "name": "deploy" }))
            .await
            .expect(StatusCode::CREATED);
        let account = made.body["id"].as_str().unwrap().to_owned();
        Self { w, org, account }
    }

    async fn open() -> Self {
        Self::on(World::start().await).await
    }

    fn as_(&self, who: &str) -> Call<'_> {
        self.w.as_with(who, json!({ "sid": who })).org(self.org)
    }

    fn at(&self, rest: &str) -> String {
        format!("{ACCOUNTS}/{}{rest}", self.account)
    }

    async fn give(&self, access: Value) -> Reply {
        self.as_("alice").put(&self.at("/access"), access).await
    }

    async fn key(&self) -> Key {
        let r = self
            .as_("alice")
            .post(&self.at("/api-keys"), json!({ "name": "ci" }))
            .await;
        Key::of(&r.expect(StatusCode::CREATED))
    }

    /// A key of the account, which may do everything an account may, but not in production.
    async fn full(&self) -> Key {
        self.give(json!({ "access": everything(), "all_projects": true }))
            .await
            .expect(StatusCode::OK);
        self.key().await
    }
}

#[tokio::test]
async fn only_owners_and_admins_in_the_console_give_an_account_access_and_keys() {
    let s = Shop::open().await;
    let access = json!({ "access": { "secrets": "view" }, "all_projects": true });
    let key = json!({ "name": "ci" });
    let calls = [
        (Method::GET, s.at("/access"), None),
        (Method::PUT, s.at("/access"), Some(access.clone())),
        (Method::GET, s.at("/api-keys"), None),
        (Method::POST, s.at("/api-keys"), Some(key.clone())),
    ];
    let outsider = s.w.person("carol").await.org;
    let own = s.full().await;
    for (verb, uri, body) in &calls {
        let send = async |call: Call<'_>| call.send(verb.clone(), uri, body.clone()).await;
        send(s.as_("bob")).await.expect(StatusCode::FORBIDDEN);
        send(s.w.as_("carol").org(outsider))
            .await
            .expect(StatusCode::NOT_FOUND);
        // An account cannot give itself more, or make itself another key.
        send(own.on(&s)).await.expect(StatusCode::FORBIDDEN);
        if *verb != Method::GET {
            // The token `smith login` keeps is not the console's.
            let cli = s.w.as_with("alice", json!({ "azp": "smith-cli" }));
            send(cli.org(s.org)).await.expect(StatusCode::FORBIDDEN);
        }
        assert!(send(s.as_("dana")).await.status.is_success());
    }
}

#[tokio::test]
async fn access_an_account_may_not_have_and_bad_keys_are_refused() {
    let s = Shop::open().await;
    let place = s.w.pg.make(s.org).await.place("shop", "dev").await;
    let project = s.w.public_id("projects", place.project).await;
    let view = json!({ "projects": "view" });
    for (why, body) in [
        ("no projects", json!({ "access": view })),
        (
            "both kinds of projects",
            json!({ "access": view, "all_projects": true, "project_ids": [project] }),
        ),
        (
            "changes users",
            json!({ "access": { "users": "change" }, "all_projects": true }),
        ),
        (
            "an area of the workspace",
            json!({ "access": { "audit_log": "view" }, "project_ids": [project] }),
        ),
        (
            "no such area",
            json!({ "access": { "billing": "view" }, "all_projects": true }),
        ),
        (
            "an unknown field",
            json!({ "access": view, "all_projects": true, "admin": true }),
        ),
    ] {
        let r = s.give(body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{why}: {}", r.body);
    }
    s.give(json!({ "access": view, "project_ids": [Uuid::now_v7()] }))
        .await
        .expect(StatusCode::NOT_FOUND);
    for (why, body) in [
        ("no name", json!({ "name": " " })),
        ("no life", json!({ "name": "k", "expires_in_days": 0 })),
        (
            "over a year",
            json!({ "name": "k", "expires_in_days": 366 }),
        ),
        (
            "no address",
            json!({ "name": "k", "allowed_cidrs": ["here"] }),
        ),
        // Its access is the account's, never the key's.
        ("access of its own", json!({ "name": "k", "access": view })),
    ] {
        let r = s.as_("alice").post(&s.at("/api-keys"), body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{why}: {}", r.body);
    }
    let r = s.as_("alice").get(&s.at("/access")).await;
    assert_eq!(
        r.expect(StatusCode::OK).body,
        json!({ "access": {}, "all_projects": false, "project_ids": [], "production": false, "manage_agents": false }),
        "a new account may do nothing"
    );
}

/// Every route of the API, called with the key of an account that has all an account may have.
#[tokio::test]
async fn an_accounts_key_is_refused_where_no_key_is_let_in_and_no_route_breaks_on_it() {
    let s = Shop::open().await;
    s.give(json!({ "access": everything(), "all_projects": true, "production": true, "manage_agents": true }))
        .await
        .expect(StatusCode::OK);
    let key = s.key().await;
    let spec = app::openapi();
    let (mut refused, mut let_in, mut wrong) = (0, 0, Vec::new());
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (verb, op) in item.as_object().unwrap() {
            let Some(id) = op["operationId"].as_str() else {
                continue;
            };
            if id == "accept_invite" || matches!(need_of(id), Some(Need::Public | Need::Service)) {
                continue;
            }
            let uri: String = path
                .split('/')
                .map(|p| {
                    if p.starts_with('{') {
                        Uuid::nil().to_string()
                    } else {
                        p.to_owned()
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            let verb: Method = verb.to_ascii_uppercase().parse().unwrap();
            let body = (verb != Method::GET && verb != Method::DELETE).then(|| json!({}));
            let r = key.on(&s).send(verb, &uri, body).await;
            if matches!(rule_of(id), None | Some(Rule::SendOut)) {
                match r.status {
                    StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => refused += 1,
                    other => wrong.push(format!("{id} is open: {other} {}", r.text)),
                }
            } else {
                let_in += 1;
                if r.status.is_server_error() || r.status == StatusCode::UNAUTHORIZED {
                    wrong.push(format!("{id} breaks: {} {}", r.status, r.text));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(refused > 100 && let_in > 20, "{refused} {let_in}");
}

#[tokio::test]
async fn an_account_works_by_itself_and_the_log_names_it() {
    let s = Shop::open().await;
    let key = s.full().await;
    assert!(key.text.starts_with("lssk_"));
    let project = key
        .on(&s)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let envs = format!(
        "/v1/projects/{}/environments",
        project.body["id"].as_str().unwrap()
    );
    let env = key
        .on(&s)
        .post(&envs, json!({ "name": "ci" }))
        .await
        .expect(StatusCode::CREATED);
    let secrets = format!("{envs}/{}/secrets", env.body["id"].as_str().unwrap());
    key.on(&s)
        .post(&secrets, json!({ "name": "PAY_KEY" }))
        .await
        .expect(StatusCode::CREATED);
    for uri in ["/v1/orgs/current/members", "/v1/agents", "/v1/audit/ledger"] {
        key.on(&s).get(uri).await.expect(StatusCode::OK);
    }
    let me = key.on(&s).get("/v1/api-keys/current").await;
    assert_eq!(
        me.body["service_account_id"],
        json!(s.account),
        "{}",
        me.body
    );
    assert!(me.body.get("user_id").is_none());

    let account = s.w.internal_id(&s.account).await;
    let id = s.w.internal_id(&key.id).await.to_string();
    let ledger = s.w.ledger(s.org).await;
    let done = ledger.iter().find(|e| e.0 == "secret.created").unwrap();
    assert!(done.1.contains(&account.to_string()), "{}", done.1);
    assert!(done.3.contains("via_key_id") && done.3.contains(&id));
    assert!(
        ledger
            .iter()
            .any(|e| e.0 == "service_account.access_changed")
    );
    // The one who made the key is not in what it does: it goes on working when they leave.
    let alice = s.w.person("alice").await.id.to_string();
    assert!(!done.1.contains(&alice));

    // Alice finds it among the workspace's keys, where the email sends her, and not among her own.
    let all = s.as_("alice").get("/v1/api-keys?all=true").await;
    let listed = &all.expect(StatusCode::OK).body["items"][0];
    assert_eq!(listed["id"], key.id);
    assert_eq!(listed["service_account_id"], s.account);
    assert!(listed["user_id"].is_null());
    let own = s.as_("alice").get("/v1/api-keys").await;
    assert_eq!(own.expect(StatusCode::OK).body["items"], json!([]));
    let its = s.as_("alice").get(&s.at("/api-keys")).await;
    let shown = &its.expect(StatusCode::OK).body["items"][0];
    assert_eq!(shown["prefix"], "lssk_");
    assert_eq!(shown["access"], everything());
    assert!(shown["last_used_at"].is_string());
    assert!(!shown.to_string().contains(&key.text));

    // Less access counts from the next request, for the keys it has.
    s.give(json!({ "access": {} })).await.expect(StatusCode::OK);
    key.on(&s)
        .get("/v1/projects")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(key.works(&s).await, StatusCode::OK);
}

#[tokio::test]
async fn production_and_restricted_places_stay_closed_until_an_admin_opens_them() {
    let s = Shop::open().await;
    let mut m = s.w.pg.make(s.org).await;
    let shop = m.place("shop", "dev").await;
    let prod = m.production(shop.project, "prod").await;
    let secret = m.secret(prod, "PAY_KEY").await;
    let (project, prod, secret) = (
        s.w.public_id("projects", shop.project).await,
        s.w.public_id("environments", prod).await,
        s.w.public_id("secrets", secret).await,
    );
    let key = s.full().await;
    let secrets = format!("/v1/projects/{project}/environments/{prod}/secrets");
    let one = format!("{secrets}/{secret}");
    let new = json!({ "name": "OTHER_KEY" });
    let calls = async || {
        [
            key.on(&s).post(&secrets, new.clone()).await.status,
            key.on(&s)
                .patch(&one, json!({ "name": "PAY_TOKEN" }))
                .await
                .status,
            key.on(&s).delete(&one).await.status,
        ]
    };
    assert_eq!(calls().await, [StatusCode::FORBIDDEN; 3]);
    s.give(json!({ "access": everything(), "all_projects": true, "production": true }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        calls().await,
        [StatusCode::CREATED, StatusCode::OK, StatusCode::NO_CONTENT]
    );
}

#[tokio::test]
async fn an_account_manages_agent_identities_only_once_an_admin_lets_it() {
    let s = Shop::open().await;
    let mut m = s.w.pg.make(s.org).await;
    let shop = m.place("shop", "dev").await;
    let prod = m.production(shop.project, "prod").await;
    let (secret, guarded) = (
        m.secret(shop.env, "PAY_KEY").await,
        m.secret(prod, "PAY_KEY").await,
    );
    let bob = s.w.person("bob").await.id;
    let bobs = m.user_agent("laptop", bob).await;
    let new = json!({ "name": "deployer" });
    let restricted = format!(
        "/v1/projects/{}/environments/{}/secrets/{secret}/restricted",
        shop.project, shop.env
    );

    let key = s.full().await;
    for r in [
        key.on(&s).post("/v1/agents", new.clone()).await,
        key.on(&s)
            .put(&restricted, json!({ "restricted": true }))
            .await,
        key.on(&s).post("/v1/workload-identities", json!({})).await,
    ] {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert!(r.text.contains("needs `manage_agents`"), "{}", r.text);
    }
    // Agents belong to the whole workspace.
    for access in [
        json!({ "access": { "agent_access": "view" }, "all_projects": true, "manage_agents": true }),
        json!({ "access": { "secrets": "view" }, "project_ids": [shop.project], "manage_agents": true }),
    ] {
        s.give(access).await.expect(StatusCode::BAD_REQUEST);
    }
    let with = |production: bool| {
        json!({
            "access": everything(), "all_projects": true, "manage_agents": true, "production": production,
        })
    };
    let set = s.give(with(false)).await.expect(StatusCode::OK);
    assert_eq!(set.body["manage_agents"], true);

    let made = key
        .on(&s)
        .post("/v1/agents", new)
        .await
        .expect(StatusCode::CREATED);
    let agent = made.body["agent"]["id"].as_str().unwrap().to_owned();
    let grants = format!("/v1/agents/{agent}/grants");
    let grant = |secret: Uuid| json!({ "secret_id": secret, "mode": "relay" });
    let given = key
        .on(&s)
        .post(&grants, grant(secret))
        .await
        .expect(StatusCode::CREATED);
    // Production and what is restricted stay closed without the right for them, and a user's agent always.
    for (uri, secret) in [
        (grants.clone(), guarded),
        (format!("/v1/agents/{bobs}/grants"), secret),
    ] {
        key.on(&s)
            .post(&uri, grant(secret))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    key.on(&s)
        .put(&restricted, json!({ "restricted": true }))
        .await
        .expect(StatusCode::FORBIDDEN);
    key.on(&s)
        .delete(&format!("/v1/agents/{bobs}"))
        .await
        .expect(StatusCode::FORBIDDEN);

    let trust = json!({
        "name": "ci", "issuer_kind": "github", "audience": "locksmith", "agent_id": agent,
        "conditions": [{ "claim": "repository", "pattern": "acme/shop" }],
    });
    let trust = key
        .on(&s)
        .post("/v1/workload-identities", trust)
        .await
        .expect(StatusCode::CREATED);
    let trust = format!(
        "/v1/workload-identities/{}",
        trust.body["id"].as_str().unwrap()
    );
    key.on(&s).get(&trust).await.expect(StatusCode::OK);
    key.on(&s)
        .delete(&trust)
        .await
        .expect(StatusCode::NO_CONTENT);

    s.give(with(true)).await.expect(StatusCode::OK);
    key.on(&s)
        .post(&grants, grant(guarded))
        .await
        .expect(StatusCode::CREATED);
    let r = key
        .on(&s)
        .put(&restricted, json!({ "restricted": true }))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    key.on(&s)
        .delete(&format!("{grants}/{}", given.body["id"].as_str().unwrap()))
        .await
        .expect(StatusCode::NO_CONTENT);
    key.on(&s)
        .delete(&format!("/v1/agents/{agent}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let account = s.w.internal_id(&s.account).await.to_string();
    let ledger = s.w.ledger(s.org).await;
    let made = ledger.iter().find(|e| e.0 == "agent.created").unwrap();
    assert!(made.1.contains(&account), "{}", made.1);
}

/// What an account gave outside production ends when the environment becomes production, unless the account may change
/// production now, as a user's grant does.
#[tokio::test]
async fn what_an_account_gave_ends_when_the_environment_becomes_production() {
    let s = Shop::open().await;
    let mut m = s.w.pg.make(s.org).await;
    let shop = m.place("shop", "one").await;
    let mut envs = vec![shop.env];
    for name in ["two", "three", "four"] {
        envs.push(m.environment(shop.project, name).await);
    }
    let mut keys = Vec::new();
    for env in &envs {
        keys.push(m.secret(*env, "PAY_KEY").await);
    }
    let agent = m.agent("ci").await;
    let with = |production: bool, manage: bool| {
        json!({
            "access": everything(), "all_projects": true, "production": production, "manage_agents": manage,
        })
    };
    let whole = |env: Uuid| json!({ "agents": [agent], "targets": [{ "project_id": shop.project, "environment_id": env }] });
    let one = |env: Uuid, secret: Uuid| json!({ "agents": [agent], "targets": [{ "project_id": shop.project, "environment_id": env, "secret_id": secret }] });
    let s = &s;
    let tag = |env: Uuid, on: bool| async move {
        s.as_("alice")
            .patch(
                &format!("/v1/projects/{}/environments/{env}", shop.project),
                json!({ "production": on }),
            )
            .await
            .expect(StatusCode::OK);
    };
    let left = |env: Uuid| async move {
        let these = format!("environment_id = '{env}'");
        s.w.count("agent_grants", s.org, &these).await
    };
    s.give(with(false, true)).await.expect(StatusCode::OK);
    let key = s.key().await;
    let give = |body: Value| async {
        key.on(s)
            .post("/v1/grants", body)
            .await
            .expect(StatusCode::CREATED);
    };

    // Each way an account gives: one key, a key among many, a whole environment.
    key.on(s)
        .post(
            &format!("/v1/agents/{agent}/grants"),
            json!({ "secret_id": keys[0], "mode": "relay" }),
        )
        .await
        .expect(StatusCode::CREATED);
    give(one(envs[1], keys[1])).await;
    // The account gives again what Alice gave, so it is the account's.
    s.as_("alice")
        .post("/v1/grants", whole(envs[2]))
        .await
        .expect(StatusCode::CREATED);
    give(whole(envs[2])).await;
    for env in &envs[..3] {
        assert_eq!(left(*env).await, 1);
        tag(*env, true).await;
        assert_eq!(left(*env).await, 0);
    }

    // With the right for production it stays, until the account may no longer manage agents.
    s.give(with(true, true)).await.expect(StatusCode::OK);
    give(whole(envs[3])).await;
    tag(envs[3], true).await;
    assert_eq!(left(envs[3]).await, 1);
    tag(envs[3], false).await;
    s.give(with(true, false)).await.expect(StatusCode::OK);
    tag(envs[3], true).await;
    assert_eq!(left(envs[3]).await, 0);
}

#[tokio::test]
async fn an_account_for_chosen_projects_sees_no_other() {
    let s = Shop::open().await;
    let mut m = s.w.pg.make(s.org).await;
    let (shop, bank) = (m.place("shop", "dev").await, m.place("bank", "dev").await);
    m.secret(shop.env, "PAY_KEY").await;
    m.secret(bank.env, "BANK_KEY").await;
    let (shop, bank) = (shop.project, bank.project);
    let access = json!({
        "access": { "projects": "change", "secrets": "view" }, "project_ids": [shop],
    });
    let set = s.give(access).await.expect(StatusCode::OK);
    assert_eq!(set.body["project_ids"], json!([shop]));
    let key = s.key().await;
    let seen = key.on(&s).get("/v1/projects").await.expect(StatusCode::OK);
    assert_eq!(seen.body["items"].as_array().unwrap().len(), 1);
    let secrets = key.on(&s).get("/v1/secrets").await.expect(StatusCode::OK);
    assert!(secrets.text.contains("PAY_KEY") && !secrets.text.contains("BANK_KEY"));
    key.on(&s)
        .get(&format!("/v1/projects/{bank}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    key.on(&s)
        .post("/v1/projects", json!({ "name": "new" }))
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_paused_or_deleted_accounts_keys_stop_and_the_users_switch_does_not_reach_them() {
    let s = Shop::open().await;
    let key = s.full().await;
    s.as_("alice")
        .put(
            "/v1/api-keys/settings",
            json!({ "enabled": false, "max_days": 30 }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(key.works(&s).await, StatusCode::OK);
    let year = "expires_at = created_at + interval '365 days'";
    assert_eq!(s.w.count("api_keys", s.org, year).await, 1);

    s.as_("alice")
        .put(&s.at("/pause"), Value::Null)
        .await
        .expect(StatusCode::OK);
    let r = key.on(&s).get("/v1/projects").await;
    assert!(r.expect(StatusCode::FORBIDDEN).text.contains("paused"));
    s.as_("alice")
        .delete(&s.at("/pause"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(key.works(&s).await, StatusCode::OK);
    s.as_("alice")
        .delete(&s.at(""))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(key.works(&s).await, StatusCode::UNAUTHORIZED);
}

#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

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
async fn admins_replace_and_revoke_an_accounts_key_and_hear_of_a_found_one() {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let s = Shop::on(World::start_with(move |s| s.with_mailer(mailer)).await).await;
    let new = json!({ "name": "ci" });
    let all = json!({ "access": everything(), "all_projects": true });
    for r in [
        s.give(all).await,
        s.as_("alice").post(&s.at("/api-keys"), new).await,
    ] {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert!(r.text.contains("step-up-required"), "{}", r.text);
    }
    for who in ["alice", "bob", "dana"] {
        s.as_(who)
            .post("/v1/me/sign-in-code/step-up", Value::Null)
            .await
            .expect(StatusCode::OK);
        let mail = outbox.0.lock().unwrap().pop().unwrap().text;
        let at = mail.find("Enter ").unwrap() + "Enter ".len();
        s.as_(who)
            .post(
                "/v1/me/sign-in-code/verify",
                json!({ "code": &mail[at..at + 6] }),
            )
            .await
            .expect(StatusCode::OK);
    }
    let key = s.full().await;
    let replace = format!("/v1/api-keys/{}/replace", key.id);
    let now = json!({ "overlap_hours": 0 });
    s.as_("bob")
        .post(&replace, now.clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    s.as_("bob")
        .delete(&format!("/v1/api-keys/{}", key.id))
        .await
        .expect(StatusCode::NOT_FOUND);
    let next = Key::of(
        &s.as_("dana")
            .post(&replace, now)
            .await
            .expect(StatusCode::CREATED),
    );
    assert!(next.text.starts_with("lssk_"));
    assert_eq!(key.works(&s).await, StatusCode::UNAUTHORIZED);
    assert_eq!(next.works(&s).await, StatusCode::OK);

    outbox.0.lock().unwrap().clear();
    s.w.anonymous()
        .post("/v1/api-keys/revoke", json!({ "key": next.text }))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(next.works(&s).await, StatusCode::UNAUTHORIZED);
    let mut told: Vec<String> = outbox
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.to.clone())
        .collect();
    told.sort();
    assert_eq!(told, ["alice@acme.test", "dana@acme.test"]);

    let last = s.key().await;
    s.as_("dana")
        .delete(&format!("/v1/api-keys/{}", last.id))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(last.works(&s).await, StatusCode::UNAUTHORIZED);

    for _ in 0..10 {
        s.key().await;
    }
    let r = s
        .as_("alice")
        .post(&s.at("/api-keys"), json!({ "name": "one more" }))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.text.contains("This service account has 10"), "{}", r.text);
}

#[tokio::test]
async fn owners_and_admins_hear_before_an_accounts_key_ends() {
    let s = Shop::open().await;
    let key = s.full().await;
    let id = s.w.internal_id(&key.id).await;
    let mut c = s.w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE api_keys SET expires_at = now() + interval '7 days' - interval '1 hour', \
                created_at = now() - interval '300 days' WHERE id = $1",
    )
    .bind(id)
    .execute(&mut c)
    .await
    .unwrap();
    let told = async |who: &str| {
        let r = s.as_(who).get("/v1/notifications").await;
        let all = r.body["items"].as_array().unwrap().clone();
        all.iter()
            .filter(|i| i["kind"] == "api_key.ending")
            .map(Value::to_string)
            .collect::<Vec<_>>()
    };
    for who in ["alice", "dana"] {
        let all = told(who).await;
        assert_eq!(all.len(), 1, "{who}: {all:?}");
        assert!(all[0].contains("deploy / ci ends in 7 days"), "{all:?}");
        assert!(all[0].contains(r#""link":"/api-keys""#), "{all:?}");
    }
    assert!(told("bob").await.is_empty());
}
