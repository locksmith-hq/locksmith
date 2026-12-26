//! Email sign-in codes and workspace sign-in rules (locksmith-roadmap
//! `docs/design/email-codes-and-sign-in-rules.md`), against a real Postgres as the app role.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::console_sessions::RedisSessions;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use secrecy::SecretString;
use serde_json::{Value, json};
use testcontainers::core::{IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use uuid::Uuid;

/// A mailer that keeps what it was given.
#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

impl Outbox {
    fn sent(&self) -> Vec<OutboundMail> {
        self.0.lock().unwrap().clone()
    }

    /// The code in the last email, read from its text (the subject leaves it out, so it does not show on a lock
    /// screen).
    fn last_code(&self) -> String {
        let mail = self.sent().pop().expect("an email was sent");
        assert!(
            !mail.subject.bytes().any(|b| b.is_ascii_digit()),
            "no code in the subject"
        );
        let at = mail.text.find("Enter ").expect("the code sentence") + "Enter ".len();
        mail.text[at..at + 6].to_owned()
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

async fn world() -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| s.with_mailer(mailer)).await;
    (w, outbox)
}

/// A valkey:8 for the shared store (testcontainers, needs Docker).
struct Valkey {
    _container: ContainerAsync<GenericImage>,
    url: String,
    mode: ls_redis::Mode,
}

impl Valkey {
    /// `Mode::Cluster`: a one-node cluster, as ElastiCache Serverless looks to a client.
    async fn start(mode: ls_redis::Mode) -> Self {
        let cluster = if mode == ls_redis::Mode::Cluster {
            "yes"
        } else {
            "no"
        };
        let container = GenericImage::new("valkey/valkey", "8-alpine")
            .with_exposed_port(6379.tcp())
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
            .with_cmd(["valkey-server", "--cluster-enabled", cluster])
            .with_startup_timeout(StdDuration::from_secs(120))
            .start()
            .await
            .expect("start valkey:8 (is Docker running?)");
        let port = container.get_host_port_ipv4(6379.tcp()).await.unwrap();
        let url = format!("redis://127.0.0.1:{port}");
        if mode == ls_redis::Mode::Cluster {
            let plain =
                ls_redis::Store::new("test", &url, None, ls_redis::Mode::Plain, None).unwrap();
            ls_redis::form_test_cluster(&plain, "localhost", port)
                .await
                .expect("form a one-node cluster");
        }
        Self {
            _container: container,
            url,
            mode,
        }
    }

    async fn flush(&self) {
        let store = ls_redis::Store::new("test", &self.url, None, self.mode, None).unwrap();
        let (_, mut c) = store.connection().await.unwrap();
        let _: () = ls_redis::redis::cmd("FLUSHALL")
            .query_async(&mut c)
            .await
            .unwrap();
    }
}

/// [`world`] with codes kept in the shared store (cookie sign-in's) instead of Postgres.
async fn shared_world() -> (World, Arc<Outbox>, Valkey) {
    shared_world_in(ls_redis::Mode::Plain).await
}

async fn shared_world_in(mode: ls_redis::Mode) -> (World, Arc<Outbox>, Valkey) {
    let valkey = Valkey::start(mode).await;
    let store = Arc::new(
        RedisSessions::new(
            &valkey.url,
            None,
            mode,
            None,
            &SecretString::from("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        )
        .unwrap(),
    );
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| s.with_mailer(mailer).with_code_store(store)).await;
    (w, outbox, valkey)
}

fn sid(n: u32) -> Value {
    json!({ "sid": format!("session-{n}") })
}

/// Alice owns a team workspace (returned by public id and uuid); Bob is a member.
async fn team(w: &World) -> (String, Uuid) {
    w.person("alice").await;
    let bob = w.person("bob").await;
    let r = w
        .as_("alice")
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let public = r.body["id"].as_str().unwrap().to_owned();
    let org = w.internal_id(&public).await;
    w.plant(org, bob.id, "member").await;
    (public, org)
}

/// What `GET /v1/orgs` answers a sign-in while it is bound to `org`: how many workspaces it lists, or the refusal.
async fn listed(
    w: &World,
    subject: &str,
    claims: serde_json::Value,
    org: Uuid,
) -> Result<usize, String> {
    let r = w.as_with(subject, claims).org(org).get("/v1/orgs").await;
    if r.status == StatusCode::OK {
        return Ok(r.body["items"].as_array().unwrap().len());
    }
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    Err(r.body["type"].as_str().unwrap().to_owned())
}

/// Pass the code step for `subject` in sign-in `n`.
async fn prove(w: &World, outbox: &Outbox, subject: &str, n: u32) {
    w.as_with(subject, sid(n))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    let r = w
        .as_with(subject, sid(n))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    // One code every 30 seconds per sign-in, 5 an hour per user: keep the next step under both.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE email_codes SET sent_at = sent_at - interval '1 minute', expires_at = expires_at - interval '1 minute'",
    )
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_code_is_emailed_and_proves_one_sign_in() {
    let (w, outbox) = world().await;
    emailed_and_proves_one_sign_in(&w, &outbox, false).await;
}

#[tokio::test]
async fn a_code_is_emailed_and_proves_one_sign_in_from_the_shared_store() {
    let (w, outbox, _valkey) = shared_world().await;
    emailed_and_proves_one_sign_in(&w, &outbox, true).await;
}

async fn emailed_and_proves_one_sign_in(w: &World, outbox: &Outbox, shared: bool) {
    let alice = w.person("alice").await;

    let r = w
        .as_with("alice", sid(1))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(false));
    assert_eq!(r.body["can_send"], json!(true));
    assert_eq!(r.body["email_hint"], json!("a•••@acme.test"));

    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    assert!(r.body["code_expires_at"].is_string());
    let mail = outbox.sent().pop().unwrap();
    assert_eq!(mail.to, "alice@acme.test");
    let code = outbox.last_code();
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    assert!(mail.html.contains(&code));
    assert!(
        !r.body.to_string().contains(&code),
        "the code is never in a response"
    );

    // Too soon for another.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
    assert!(r.body["detail"].as_str().unwrap().contains("Wait"));
    // The wait is per sign-in: a new one (signed out and back in at once) gets its code now.
    let before = outbox.sent().len();
    w.as_with("alice", sid(3))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(outbox.sent().len(), before + 1);

    // A wrong code counts a try; the right one proves this sign-in only.
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": wrong }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert!(r.body["detail"].as_str().unwrap().contains("4 tries left"));
    w.as_with("alice", sid(2))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let spaced = format!("{} {}", &code[..3], &code[3..]);
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": spaced }))
        .await
        .expect(StatusCode::OK);
    // A code proves once.
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::BAD_REQUEST);

    let r = w
        .as_with("alice", sid(2))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        r.body["proven"],
        json!(false),
        "another sign-in is not proven"
    );

    // Stored as a hash (in the shared store: sealed, and nothing in Postgres), recorded without the code.
    // In the user's own account (migration 0122): the codes name no workspace.
    let mut c = w.pg.admin().await;
    let stored: i64 = ls_control_plane::db::sql::query_scalar(
        "SELECT count(*) FROM email_codes WHERE user_id = $1 AND org_id IS NULL \
           AND code_hash LIKE '$argon2id$%'",
    )
    .bind(alice.id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(stored, if shared { 0 } else { 2 });
    let kinds: Vec<String> = ls_control_plane::db::sql::query_scalar(
        "SELECT kind FROM account_events WHERE user_id = $1 AND kind LIKE 'auth.email_code.%' ORDER BY seq",
    )
    .bind(alice.id)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        kinds,
        [
            "auth.email_code.sent",
            "auth.email_code.sent",
            "auth.email_code.passed"
        ]
    );
}

#[tokio::test]
async fn a_deleted_account_row_is_kept_under_its_user() {
    // Data rule: rows of a user's own account name no workspace, and a delete still keeps them in `deleted_rows`.
    let (w, outbox) = world().await;
    let ada = w.person("ada").await;
    prove(&w, &outbox, "ada", 1).await;
    let mut c = w.pg.admin().await;
    for (table, delete) in [
        (
            "email_codes",
            "DELETE FROM email_codes WHERE user_id = $1 AND org_id IS NULL",
        ),
        (
            "proven_sign_ins",
            "DELETE FROM proven_sign_ins WHERE user_id = $1 AND org_id IS NULL",
        ),
    ] {
        let gone = ls_control_plane::db::sql::query(delete)
            .bind(ada.id)
            .execute(&mut c)
            .await
            .unwrap()
            .rows_affected();
        assert!(gone > 0, "{table} had ada's rows");
        let kept: (i64, i64) = ls_control_plane::db::sql::query_as(
            "SELECT count(*), count(*) FILTER (WHERE org_id IS NULL AND user_id = $2) \
               FROM deleted_rows WHERE table_name = $1",
        )
        .bind(table)
        .bind(ada.id)
        .fetch_one(&mut c)
        .await
        .unwrap();
        assert_eq!((kept.0, kept.1), (gone as i64, gone as i64), "{table}");
    }
}

#[tokio::test]
async fn five_wrong_tries_use_a_code_up() {
    let (w, outbox) = world().await;
    wrong_tries_use_a_code_up(&w, &outbox).await;
}

#[tokio::test]
async fn a_cluster_store_emails_and_spends_codes_too() {
    let (w, outbox, _valkey) = shared_world_in(ls_redis::Mode::Cluster).await;
    emailed_and_proves_one_sign_in(&w, &outbox, true).await;
    let (w, outbox, _valkey) = shared_world_in(ls_redis::Mode::Cluster).await;
    wrong_tries_use_a_code_up(&w, &outbox).await;
}

#[tokio::test]
async fn five_wrong_tries_use_a_code_up_in_the_shared_store() {
    let (w, outbox, _valkey) = shared_world().await;
    wrong_tries_use_a_code_up(&w, &outbox).await;
}

async fn wrong_tries_use_a_code_up(w: &World, outbox: &Outbox) {
    w.person("alice").await;
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for _ in 0..5 {
        w.as_with("alice", sid(1))
            .post("/v1/me/sign-in-code/verify", json!({ "code": wrong }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let alice = w.person("alice").await;
    let failed = w
        .account_log(alice.id)
        .await
        .into_iter()
        .filter(|(k, ..)| k == "auth.email_code.failed")
        .count();
    assert_eq!(failed, 1);
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("no longer works")
    );
}

#[tokio::test]
async fn a_workspace_that_requires_a_code_refuses_until_it_is_entered() {
    let (w, outbox) = world().await;
    let (team, org) = team(&w).await;
    let bob_own = w.person("bob").await.org;

    // Requiring it needs the admin's own sign-in proven first.
    let rules = json!({
        "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true
    });
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );
    prove(&w, &outbox, "alice", 1).await;
    // A member cannot change them.
    w.as_with("bob", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(true));
    assert!(
        w.count("audit_events", org, "kind = 'org.sign_in_rules_changed'")
            .await
            == 1
    );

    // Bob is refused in the team until he enters a code; his own workspace is not affected.
    let r = w
        .as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );
    // Bound to the team, the list of his workspaces still shows him the way to his own.
    assert_eq!(listed(&w, "bob", sid(7), org).await, Ok(2));
    w.as_with("bob", sid(7))
        .org(bob_own)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    prove(&w, &outbox, "bob", 7).await;
    w.as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let r = w
        .as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current/sign-in-rules")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(true));

    // Signing out ends the proven sign-in.
    w.as_with("bob", sid(7))
        .post("/v1/auth/sign-out", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    w.as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let _ = team;
}

#[tokio::test]
async fn a_workspace_refuses_sign_in_methods_it_does_not_allow() {
    let (w, _outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob_own = w.person("bob").await.org;
    let google = json!({ "identity_provider": "google" });
    let only_google = json!({
        "allow_password": false, "allow_google": true, "allow_github": false, "require_email_code": false
    });

    // Alice signed in with a password, so she cannot turn passwords off.
    let r = w
        .as_("alice")
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", only_google.clone())
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("signed in this way")
    );
    // Nor every method.
    w.as_with("alice", google.clone())
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": false, "allow_google": false, "allow_github": false, "require_email_code": false }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    w.as_with("alice", google.clone())
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", only_google)
        .await
        .expect(StatusCode::OK);

    let r = w
        .as_("bob")
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );
    assert!(r.body["detail"].as_str().unwrap().contains("Google only"));
    // The list of his workspaces still answers, and nothing else of the team does.
    assert_eq!(listed(&w, "bob", json!({}), org).await, Ok(2));
    for path in ["/v1/projects", "/v1/orgs/current/members"] {
        let r = w.as_("bob").org(org).get(path).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    w.as_with("bob", google)
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // Bob's own workspace keeps its own rules (decision WA-2): the team's do not reach it.
    w.as_("bob")
        .org(bob_own)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_user_can_ask_for_a_code_at_every_sign_in() {
    let (w, outbox) = world().await;
    let own = w.person("alice").await.org;
    let on = json!({ "ask_every_sign_in": true });
    w.as_with("alice", sid(1))
        .put("/v1/me/sign-in-code/setting", on.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    prove(&w, &outbox, "alice", 1).await;
    let r = w
        .as_with("alice", sid(1))
        .put("/v1/me/sign-in-code/setting", on)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    let me = w
        .as_with("alice", sid(1))
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["ask_every_sign_in"], json!(true));

    // A new sign-in needs a code, even in her own workspace; the code routes stay open.
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Her own setting covers the list of her workspaces too.
    assert_eq!(
        listed(&w, "alice", sid(2), own).await,
        Err("urn:locksmith:problem:second-step-required".to_owned())
    );
    // And a password alone cannot turn it off.
    w.as_with("alice", sid(2))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": false }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    prove(&w, &outbox, "alice", 2).await;
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn without_email_no_code_can_be_sent_or_required() {
    let w = World::start().await;
    let (_, org) = team(&w).await;
    let r = w
        .as_("alice")
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["can_send"], json!(false));
    w.as_("alice")
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let r = w
        .as_("alice")
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("cannot send email")
    );
}

/// Alice requires a code in the team (after proving her own sign-in `n`).
async fn require_code(w: &World, outbox: &Outbox, org: Uuid, n: u32) {
    prove(w, outbox, "alice", n).await;
    w.as_with("alice", sid(n))
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({
                "allow_password": true, "allow_google": true, "allow_github": false, "require_email_code": true
            }),
        )
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn an_owner_can_let_a_member_in_without_a_code_for_a_day() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    require_code(&w, &outbox, org, 1).await;
    let bob_public = w.user_public(bob.id).await;
    let alice_public = w.user_public(alice.id).await;
    let path = |p: &str| format!("/v1/orgs/current/members/{p}/sign-in-pass");

    w.as_with("bob", sid(3))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Bob cannot give one, to himself or anyone; Alice cannot give herself one.
    prove(&w, &outbox, "bob", 3).await;
    w.as_with("bob", sid(3))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .post(&path(&alice_public), json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("another owner or admin")
    );
    // Not in a workspace bob is not a member of.
    w.as_with("alice", sid(1))
        .org(alice.org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);

    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::CREATED);
    let ends = time::OffsetDateTime::parse(
        r.body["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let left = ends - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::hours(24));
    assert_eq!(
        w.count("audit_events", org, "kind = 'auth.sign_in_pass.given'")
            .await,
        1
    );
    assert_eq!(
        w.count(
            "notification_rules",
            org,
            "kind = 'auth.sign_in_pass.given' AND enabled AND channel IN ('inbox', 'email')"
        )
        .await,
        2,
        "the owners hear of it by default"
    );

    // A new sign-in of Bob's gets into the team with no code; the method rule still holds.
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    w.as_with(
        "bob",
        json!({ "sid": "session-5", "identity_provider": "github" }),
    )
    .org(org)
    .get("/v1/orgs/current")
    .await
    .expect(StatusCode::FORBIDDEN);

    // After a day it is over.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE sign_in_passes SET given_at = given_at - interval '2 days', expires_at = expires_at - interval '1 day'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    w.as_with("bob", sid(6))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_server_reset_turns_every_rule_and_setting_off() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await;
    require_code(&w, &outbox, org, 1).await;
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query("UPDATE users SET email_code_on = true WHERE id = $1")
        .bind(bob.id)
        .execute(&mut c)
        .await
        .unwrap();
    w.as_with("bob", sid(2))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);

    let reset = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!(reset.workspaces, 1);
    assert_eq!(reset.users, 1);
    let r = w
        .as_with("bob", sid(2))
        .org(org)
        .get("/v1/orgs/current/sign-in-rules")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(false));
    assert_eq!(r.body["allow_github"], json!(true));
    w.as_with("bob", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        w.count(
            "audit_events",
            org,
            "kind = 'org.sign_in_rules_reset' AND actor = 'service:server_command'"
        )
        .await,
        1
    );
    let switched: Vec<_> = w
        .account_log(bob.id)
        .await
        .into_iter()
        .filter(|(k, actor, ..)| {
            k == "auth.email_code.switched" && actor == "service:server_command"
        })
        .collect();
    assert_eq!(switched.len(), 1);
    // Read through the API, the event names bob by his public id: no internal id leaves.
    let mine = w
        .as_with("bob", sid(2))
        .get("/v1/me/activity")
        .await
        .expect(StatusCode::OK);
    let me = w
        .as_with("bob", sid(2))
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    let event = mine.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "auth.email_code.switched" && e["actor"] == "service:server_command")
        .expect("the reset is in bob's account log")
        .clone();
    assert!(!event.to_string().contains(&bob.id.to_string()), "{event}");
    for v in event["attrs"].as_object().unwrap().values() {
        if let Some(id) = v.get("id") {
            assert_eq!(id, &me.body["user_id"], "{event}");
        }
    }
    // Nothing left to reset.
    let again = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!((again.workspaces, again.users), (0, 0));
}

#[tokio::test]
async fn a_pass_never_lowers_an_owner_or_a_users_own_code() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    let alice_public = w.user_public(alice.id).await;
    let bob_public = w.user_public(bob.id).await;
    let path = |p: &str| format!("/v1/orgs/current/members/{p}/sign-in-pass");

    // An admin cannot let an owner in without a code.
    prove(&w, &outbox, "carol", 2).await;
    w.as_with("carol", sid(2))
        .org(org)
        .post(&path(&alice_public), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);

    // Bob turns codes on for himself; a pass from an admin does not stand in for them.
    prove(&w, &outbox, "bob", 3).await;
    w.as_with("bob", sid(3))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": true }),
        )
        .await
        .expect(StatusCode::OK);
    let before = outbox.sent().len();
    w.as_with("carol", sid(2))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::CREATED);
    let sent = outbox.sent();
    assert_eq!(sent.len(), before + 1, "the member is emailed");
    assert_eq!(sent.last().unwrap().to, "bob@acme.test");
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_pass_ends_when_its_giver_could_no_longer_give_it() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    let bob_public = w.user_public(bob.id).await;
    let role = |who: Uuid, role: &'static str| {
        let w = &w;
        async move {
            let mut c = w.pg.admin().await;
            ls_control_plane::db::sql::query(
                "UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2",
            )
            .bind(org)
            .bind(who)
            .bind(role)
            .execute(&mut c)
            .await
            .unwrap();
        }
    };

    prove(&w, &outbox, "carol", 2).await;
    w.as_with("carol", sid(2))
        .org(org)
        .post(
            &format!("/v1/orgs/current/members/{bob_public}/sign-in-pass"),
            json!({}),
        )
        .await
        .expect(StatusCode::CREATED);
    w.as_with("bob", sid(3))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    // Carol is no longer an admin: the pass she gave stops counting.
    role(carol.id, "member").await;
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    role(carol.id, "admin").await;
    w.as_with("bob", sid(5))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    // Bob is made an owner: an admin's pass never stands in for an owner's code.
    role(bob.id, "owner").await;
    w.as_with("bob", sid(6))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admins_tighten_the_sign_in_rules_and_only_owners_loosen_them() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    prove(&w, &outbox, "carol", 2).await;
    let put = |rules: Value| {
        let w = &w;
        async move {
            w.as_with("carol", sid(2))
                .org(org)
                .put("/v1/orgs/current/sign-in-rules", rules)
                .await
        }
    };

    // Dropping the code, or letting GitHub back in, is an owner's call.
    for rules in [
        json!({ "allow_password": true, "allow_google": true, "allow_github": false, "require_email_code": false }),
        json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true }),
    ] {
        let r = put(rules).await.expect(StatusCode::FORBIDDEN);
        assert!(
            r.body["detail"].as_str().unwrap().contains("owner"),
            "{}",
            r.body
        );
    }
    // Turning Google off tightens them: an admin may.
    put(json!({ "allow_password": true, "allow_google": false, "allow_github": false, "require_email_code": true }))
        .await
        .expect(StatusCode::OK);
    // The owner loosens them.
    w.as_with("alice", sid(1))
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": false }),
        )
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn the_shared_store_caps_codes_at_five_an_hour_across_sign_ins() {
    let (w, outbox, _valkey) = shared_world().await;
    w.person("alice").await;
    // The resend wait is per sign-in, the hourly cap per user.
    for n in 1..=5 {
        w.as_with("alice", sid(n))
            .post("/v1/me/sign-in-code", json!({}))
            .await
            .expect(StatusCode::OK);
    }
    assert_eq!(outbox.sent().len(), 5);
    let r = w
        .as_with("alice", sid(6))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
    assert!(r.body["detail"].as_str().unwrap().contains("Wait"));
    let r = w
        .as_with("alice", sid(6))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    // The next send is an hour after the oldest of the five.
    let after = time::OffsetDateTime::parse(
        r.body["send_after"].as_str().expect("a wait"),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let wait = after - time::OffsetDateTime::now_utc();
    assert!(
        wait > time::Duration::minutes(59) && wait <= time::Duration::hours(1),
        "{wait}"
    );
    assert_eq!(outbox.sent().len(), 5);
}

#[tokio::test]
async fn parallel_guesses_share_the_five_tries_in_the_shared_store() {
    let (w, outbox, _valkey) = shared_world().await;
    w.person("alice").await;
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    let guesses = (0..12).map(|_| {
        w.as_with("alice", sid(1))
            .post("/v1/me/sign-in-code/verify", json!({ "code": wrong }))
    });
    for r in futures_util::future::join_all(guesses).await {
        r.expect(StatusCode::BAD_REQUEST);
    }
    // Twelve guesses at once took the five tries and no more: the right code no longer works.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("no longer works")
    );
}

#[tokio::test]
async fn a_flushed_shared_store_never_proves_a_sign_in() {
    let (w, outbox, valkey) = shared_world().await;
    w.person("alice").await;
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    // Evicted or flushed: the code is gone, and the person asks for a new one.
    valkey.flush().await;
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let r = w
        .as_with("alice", sid(1))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(false));
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::OK);
}

/// A change behind a step-up (the paid restore route, say), for the test: `204` once this sign-in entered a code in
/// the last 10 minutes.
async fn guarded(
    axum::extract::State(state): axum::extract::State<ls_control_plane::app::AppState>,
    s: ls_control_plane::auth::HumanSession,
) -> Result<StatusCode, ls_control_plane::problem::ApiError> {
    ls_control_plane::second_step::require_step_up(&state, &s).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A world with a mailer, the shared store when given one, and the guarded change at `/v1/test/guarded`.
async fn guarded_world(codes: Option<Arc<RedisSessions>>) -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let kept = Arc::new(Mutex::new(None));
    let keep = kept.clone();
    let mut w = World::start_with(move |s| {
        let s = s.with_mailer(mailer);
        let s = match codes {
            Some(codes) => s.with_code_store(codes),
            None => s,
        };
        *keep.lock().unwrap() = Some(s.clone());
        s
    })
    .await;
    let state = kept.lock().unwrap().take().unwrap();
    w.app = w.app.clone().merge(
        axum::Router::new()
            .route("/v1/test/guarded", axum::routing::post(guarded))
            .with_state(state),
    );
    (w, outbox)
}

#[tokio::test]
async fn a_step_up_asks_for_a_new_code_even_on_a_proven_sign_in() {
    let (w, outbox) = guarded_world(None).await;
    step_up(&w, &outbox, None).await;
}

#[tokio::test]
async fn a_step_up_asks_for_a_new_code_from_the_shared_store() {
    for mode in [ls_redis::Mode::Plain, ls_redis::Mode::Cluster] {
        let valkey = Valkey::start(mode).await;
        let store = Arc::new(
            RedisSessions::new(
                &valkey.url,
                None,
                mode,
                None,
                &SecretString::from("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
            )
            .unwrap(),
        );
        let (w, outbox) = guarded_world(Some(store)).await;
        step_up(&w, &outbox, Some(&valkey)).await;
    }
}

/// Asked when never proven or proven too long ago, let through after a new code, for this sign-in only.
/// With the shared store (`valkey`), its resend wait is cleared after the first code, as `prove` does in Postgres.
async fn step_up(w: &World, outbox: &Outbox, valkey: Option<&Valkey>) {
    w.person("alice").await;

    // Never proven: asked.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:step-up-required")
    );

    // Proven just now: let through.
    prove(w, outbox, "alice", 1).await;
    if let Some(v) = valkey {
        v.flush().await;
    }
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);

    // Proven longer ago than 10 minutes: asked again, though the sign-in stays proven.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE proven_sign_ins SET proven_at = proven_at - interval '11 minutes'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    // The plain route sends nothing to a proven sign-in; the step-up route does, and says it is not proven yet.
    let before = outbox.sent().len();
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    assert_eq!(outbox.sent().len(), before);
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/step-up", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(false));
    assert_eq!(outbox.sent().len(), before + 1);
    let code = outbox.last_code();
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::OK);
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    // Another sign-in of the same user is not stepped up by it.
    w.as_with("alice", sid(2))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_account_without_an_email_address_is_told_a_step_up_cannot_reach_it() {
    let (w, outbox) = guarded_world(None).await;
    let r = w
        .as_with(
            "nomail",
            json!({ "sid": "s-1", "email": null, "email_verified": true }),
        )
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:forbidden"));
    assert!(
        r.body["detail"].as_str().unwrap().contains("no"),
        "{}",
        r.body
    );
    assert!(outbox.sent().is_empty());
}

#[tokio::test]
async fn without_email_a_step_up_is_not_asked() {
    let kept = Arc::new(Mutex::new(None));
    let keep = kept.clone();
    let mut w = World::start_with(move |s| {
        *keep.lock().unwrap() = Some(s.clone());
        s
    })
    .await;
    let state = kept.lock().unwrap().take().unwrap();
    w.app = w.app.clone().merge(
        axum::Router::new()
            .route("/v1/test/guarded", axum::routing::post(guarded))
            .with_state(state),
    );
    w.person("alice").await;
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
}

/// Making someone an admin or owner, by a role change or an invite, takes a code from the last 10 minutes; anything
/// that gives no more does not, and who may not do it is told that, not asked for a code.
#[tokio::test]
async fn giving_the_admin_or_owner_role_takes_a_fresh_code() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await.id;
    let bob_path = format!("/v1/orgs/current/members/{}", w.user_public(bob).await);
    let invites = "/v1/orgs/current/invites";
    let alice = |n: u32| w.as_with("alice", sid(n)).org(org);
    let asked = |r: common::people::Reply| {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert_eq!(
            r.body["type"],
            json!("urn:locksmith:problem:step-up-required"),
            "{}",
            r.body
        );
    };
    for role in ["admin", "owner"] {
        asked(alice(1).patch(&bob_path, json!({ "role": role })).await);
        asked(
            alice(1)
                .post(invites, json!({ "email": "z@example.com", "role": role }))
                .await,
        );
    }
    assert_eq!(w.role_of(org, bob).await.as_deref(), Some("member"));
    // Bob may not at all, so he is not asked.
    let r = w
        .as_with("bob", sid(9))
        .org(org)
        .patch(&bob_path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:forbidden"));
    // Nothing more is given: no code.
    alice(1)
        .patch(&bob_path, json!({ "role": "member" }))
        .await
        .expect(StatusCode::OK);
    alice(1)
        .post(
            invites,
            json!({ "email": "m@example.com", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);

    prove(&w, &outbox, "alice", 1).await;
    // Another sign-in of hers has not entered it.
    asked(alice(2).patch(&bob_path, json!({ "role": "admin" })).await);
    alice(1)
        .post(
            invites,
            json!({ "email": "z@example.com", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    alice(1)
        .patch(&bob_path, json!({ "role": "owner" }))
        .await
        .expect(StatusCode::OK);
    // Taking a role down asks nothing, however long ago the code was.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE proven_sign_ins SET proven_at = proven_at - interval '11 minutes'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    alice(1)
        .patch(&bob_path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::OK);
    asked(alice(1).patch(&bob_path, json!({ "role": "owner" })).await);
}

#[tokio::test]
async fn a_service_account_gets_a_secret_and_a_way_in_only_with_a_fresh_code() {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| {
        let own = ls_control_plane::app::AgentOAuth::new("https://console.example.test", None);
        s.with_mailer(mailer).with_agent_oauth(own)
    })
    .await;
    let (_, org) = team(&w).await;
    let place = w.pg.make(org).await.place("shop", "dev").await;
    let alice = || w.as_with("alice", sid(1)).org(org);
    let made = alice()
        .post("/v1/service-accounts", json!({ "name": "deploy" }))
        .await
        .expect(StatusCode::CREATED);
    let account = format!("/v1/service-accounts/{}", made.body["id"].as_str().unwrap());
    let asks = [
        (
            format!("{account}/grants"),
            json!({ "project_id": place.project, "environment_id": place.env }),
        ),
        (
            format!("{account}/trusts"),
            json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42", "branch": "main" }),
        ),
    ];
    for (url, body) in &asks {
        let kind = |r: common::people::Reply| r.expect(StatusCode::FORBIDDEN).body["type"].clone();
        assert_eq!(
            kind(alice().post(url, body.clone()).await),
            "urn:locksmith:problem:step-up-required"
        );
        // Bob may not at all, so he is not asked.
        let bob = w.as_with("bob", sid(9)).org(org);
        assert_ne!(
            kind(bob.post(url, body.clone()).await),
            "urn:locksmith:problem:step-up-required"
        );
    }
    for table in ["service_account_grants", "service_account_trusts"] {
        assert_eq!(w.count(table, org, "true").await, 0, "{table}");
    }
    prove(&w, &outbox, "alice", 1).await;
    for (url, body) in &asks {
        alice()
            .post(url, body.clone())
            .await
            .expect(StatusCode::CREATED);
    }
}

/// A mailer the provider always refuses.
struct Refusing;

impl Mailer for Refusing {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, _mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            Err(ls_control_plane::notify::mailer::MailError {
                code: ls_control_plane::notify::mailer::MailErrorCode::Rejected,
                permanent: true,
            })
        })
    }
}

#[tokio::test]
async fn the_code_guessing_email_goes_once_to_a_verified_address_only() {
    use ls_control_plane::notify::account::{SendError, send_sign_in_alert};
    let (w, outbox) = world().await;
    let ada = w.person("ada").await;
    let db = w.pg.app_db(Default::default());
    let at = time::OffsetDateTime::now_utc();
    let mut c = w.pg.admin().await;
    let verified = |on: bool| {
        ls_control_plane::db::sql::query("UPDATE users SET email_verified = $2 WHERE id = $1")
            .bind(ada.id)
            .bind(on)
    };

    // No verified address: nothing is sent.
    verified(false).execute(&mut c).await.unwrap();
    let sent = send_sign_in_alert(&db, outbox.as_ref(), None, ada.id, 3, at, "k-1").await;
    assert_eq!(sent, Ok(false));
    assert!(outbox.sent().is_empty());

    // Verified: one email, to that address, with the caller's key. The read runs with only Ada's account bound.
    verified(true).execute(&mut c).await.unwrap();
    let sent = send_sign_in_alert(&db, outbox.as_ref(), None, ada.id, 3, at, "k-2").await;
    assert_eq!(sent, Ok(true));
    let mails = outbox.sent();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to, "ada@acme.test");
    assert_eq!(mails[0].idempotency_key, "k-2");
    assert!(mails[0].subject.contains("Repeated failed sign-ins"));

    // The provider refuses: the caller hears it by name.
    let sent = send_sign_in_alert(&db, &Refusing, None, ada.id, 3, at, "k-3").await;
    assert_eq!(sent, Err(SendError::Mail));
}

/// [`world`] with the agent signing key, which authenticator apps need; `mail` false leaves out the mailer.
async fn app_world(mail: bool) -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| {
        let signer =
            ls_agent_token::AgentTokenSigner::from_seed(zeroize::Zeroizing::new([7u8; 32]))
                .unwrap();
        let s = s.with_agent_signer(signer);
        if mail { s.with_mailer(mailer) } else { s }
    })
    .await;
    (w, outbox)
}

/// What an authenticator app shows for `key`, `steps` of 30 seconds from now.
fn app_code(key: &str, steps: i64) -> String {
    let secret = data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap();
    let step = time::OffsetDateTime::now_utc().unix_timestamp() / 30 + steps;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let at = usize::from(tag[19] & 0x0f);
    let word = u32::from_be_bytes(tag[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", word % 1_000_000)
}

/// Set up `subject`'s authenticator in sign-in `n`: its setup key and recovery codes.
async fn add_app(w: &World, subject: &str, n: u32) -> (String, Vec<String>) {
    let r = w
        .as_with(subject, sid(n))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::CREATED);
    let key = r.body["setup_key"].as_str().unwrap().to_owned();
    assert!(
        r.body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Locksmith:")
    );
    let r = w
        .as_with(subject, sid(n))
        .post(
            "/v1/me/authenticator/confirm",
            json!({ "code": app_code(&key, 0) }),
        )
        .await
        .expect(StatusCode::OK);
    let codes: Vec<String> = serde_json::from_value(r.body["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    (key, codes)
}

async fn enter(w: &World, subject: &str, n: u32, code: &str) -> common::people::Reply {
    w.as_with(subject, sid(n))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
}

#[tokio::test]
async fn an_authenticator_app_takes_over_from_email_codes() {
    let (w, outbox) = app_world(true).await;
    let alice = w.person("alice").await;
    // A signed-in console alone is not enough to add one: a code by email first.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:step-up-required");
    prove(&w, &outbox, "alice", 1).await;
    let (key, recovery) = add_app(&w, "alice", 1).await;
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "An authenticator app was added to your Locksmith account"
    );
    let stored: Vec<u8> = ls_control_plane::db::sql::query_scalar(
        "SELECT sealed_secret FROM authenticators WHERE user_id = $1",
    )
    .bind(alice.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    let plain = data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap();
    assert!(!stored.windows(plain.len()).any(|x| x == plain));

    // A new sign-in is asked for a code, and none is sent by email.
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let mails = outbox.sent().len();
    for path in ["/v1/me/sign-in-code", "/v1/me/sign-in-code/step-up"] {
        w.as_with("alice", sid(2))
            .post(path, json!({}))
            .await
            .expect(StatusCode::CONFLICT);
    }
    assert_eq!(outbox.sent().len(), mails);
    let r = w
        .as_with("alice", sid(2))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["authenticator"], json!(true));
    assert_eq!(r.body["can_add_authenticator"], json!(false));
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    assert_eq!(r.body["recovery_codes_left"], json!(10));

    // The code that turned it on does not work twice; the next one does, once.
    enter(&w, "alice", 2, &app_code(&key, 0))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let next = app_code(&key, 1);
    let r = enter(&w, "alice", 2, &next).await.expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    enter(&w, "alice", 3, &next)
        .await
        .expect(StatusCode::BAD_REQUEST);

    // A recovery code works once, however it is typed, and the user hears of it.
    let typed = recovery[0].to_lowercase().replace('-', " ");
    let r = enter(&w, "alice", 3, &typed).await.expect(StatusCode::OK);
    assert_eq!(r.body["recovery_codes_left"], json!(9));
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "Someone signed in to your Locksmith account with a recovery code"
    );
    enter(&w, "alice", 4, &recovery[0])
        .await
        .expect(StatusCode::BAD_REQUEST);

    // Another cannot be added over it; removing it needs a recent code and brings email back.
    w.as_with("alice", sid(3))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    w.as_with("alice", sid(4))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(3))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["authenticator"], json!(false));
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    let emptied: bool = ls_control_plane::db::sql::query_scalar(
        "SELECT bool_and(sealed_secret IS NULL AND recovery_hashes = '{}') FROM authenticators",
    )
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert!(emptied);
    enter(&w, "alice", 4, &recovery[1])
        .await
        .expect(StatusCode::BAD_REQUEST);
    prove(&w, &outbox, "alice", 4).await;

    let log = w.account_log(alice.id).await;
    let kinds: Vec<&str> = log
        .iter()
        .map(|(k, ..)| k.as_str())
        .filter(|k| k.starts_with("auth.authenticator") || k.starts_with("auth.recovery"))
        .collect();
    assert_eq!(
        kinds,
        [
            "auth.authenticator.added",
            "auth.authenticator.passed",
            "auth.recovery_code.used",
            "auth.authenticator.removed"
        ]
    );
}

#[tokio::test]
async fn wrong_authenticator_codes_lock_it_for_a_while() {
    let (w, outbox) = app_world(true).await;
    let alice = w.person("alice").await;
    prove(&w, &outbox, "alice", 1).await;
    let (key, recovery) = add_app(&w, "alice", 1).await;
    // A code that is neither now's nor a neighbour's.
    let wrong = (0..)
        .map(|n| format!("{n:06}"))
        .find(|c| (-3..=3).all(|s| app_code(&key, s) != *c))
        .unwrap();
    for left in (1..5).rev() {
        let r = enter(&w, "alice", 2, &wrong)
            .await
            .expect(StatusCode::BAD_REQUEST);
        let detail = r.body["detail"].as_str().unwrap();
        assert!(detail.contains(&format!("{left} tr")), "{detail}");
    }
    enter(&w, "alice", 2, &wrong)
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "Someone entered 5 wrong codes for your Locksmith account"
    );
    let outcome: String = ls_control_plane::db::sql::query_scalar(
        "SELECT outcome FROM account_events WHERE user_id = $1 AND kind = 'auth.authenticator.failed'",
    )
    .bind(alice.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(outcome, "denied");
    // Right codes are refused too until the lock ends, from any sign-in.
    for code in [app_code(&key, 1), recovery[0].clone()] {
        enter(&w, "alice", 3, &code)
            .await
            .expect(StatusCode::TOO_MANY_REQUESTS);
    }
    ls_control_plane::db::sql::query(
        "UPDATE authenticators SET tries_since = tries_since - interval '15 minutes'",
    )
    .execute(&mut w.pg.admin().await)
    .await
    .unwrap();
    enter(&w, "alice", 3, &app_code(&key, 1))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_waiting_setup_takes_no_guesses_from_another_sign_in_and_closes_after_five() {
    let (w, _) = app_world(false).await;
    let alice = w.person("alice").await;
    let start = async || {
        let r = w
            .as_with("alice", sid(1))
            .post("/v1/me/authenticator", json!({}))
            .await
            .expect(StatusCode::CREATED);
        r.body["setup_key"].as_str().unwrap().to_owned()
    };
    let confirm = async |n: u32, code: &str| {
        w.as_with("alice", sid(n))
            .post("/v1/me/authenticator/confirm", json!({ "code": code }))
            .await
    };
    let key = start().await;
    // Another sign-in of the same user cannot finish it, not even with the right code.
    confirm(2, &app_code(&key, 0))
        .await
        .expect(StatusCode::CONFLICT);
    // Five wrong codes close it, so the right one is refused too.
    let wrong = app_code(&key, 100);
    for _ in 0..5 {
        confirm(1, &wrong).await.expect(StatusCode::BAD_REQUEST);
    }
    confirm(1, &app_code(&key, 0))
        .await
        .expect(StatusCode::CONFLICT);
    let log = w.account_log(alice.id).await;
    assert!(log.iter().all(|(k, ..)| k != "auth.authenticator.added"));

    let key = start().await;
    confirm(1, &wrong).await.expect(StatusCode::BAD_REQUEST);
    confirm(1, &app_code(&key, 0)).await.expect(StatusCode::OK);
    // The wrong code of the setup does not count against the app.
    let left = enter(&w, "alice", 2, "000000").await;
    assert_eq!(left.status, StatusCode::BAD_REQUEST);
    assert!(
        left.body.to_string().contains("4 tries left"),
        "{}",
        left.body
    );
}

#[tokio::test]
async fn an_authenticator_works_without_email_and_the_server_reset_removes_it() {
    let (w, _) = app_world(false).await;
    let alice = w.person("alice").await;
    let (_, recovery) = add_app(&w, "alice", 1).await;
    // Changes that need a recent code ask for one now, though this server sends no email.
    w.as_with("alice", sid(2))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::FORBIDDEN);
    enter(&w, "alice", 2, &recovery[0])
        .await
        .expect(StatusCode::OK);
    // With no way left to get a code, removing it stops asking.
    let r = w
        .as_with("alice", sid(2))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["ask_every_sign_in"], json!(false));
    // Nor can it be turned on again, though this sign-in is still proven: the next one could get no code.
    w.as_with("alice", sid(2))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    w.as_with("alice", sid(3))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    add_app(&w, "alice", 3).await;
    w.as_with("alice", sid(4))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let reset = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!((reset.users, reset.authenticators), (1, 1));
    w.as_with("alice", sid(4))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let removed = w
        .account_log(alice.id)
        .await
        .into_iter()
        .filter(|(k, actor, ..)| {
            k == "auth.authenticator.removed" && actor == "service:server_command"
        })
        .count();
    assert_eq!(removed, 1);
}

#[tokio::test]
async fn after_the_signing_key_is_replaced_recovery_codes_work_where_no_email_can() {
    for mail in [false, true] {
        let (w, outbox) = app_world(mail).await;
        w.person("alice").await;
        if mail {
            prove(&w, &outbox, "alice", 1).await;
        }
        let (key, recovery) = add_app(&w, "alice", 1).await;
        // What a new key does to a stored secret: it no longer opens.
        ls_control_plane::db::sql::query("UPDATE authenticators SET sealed_secret = '\\x00'")
            .execute(&mut w.pg.admin().await)
            .await
            .unwrap();
        if mail {
            // Codes come by email again, as if no app was set up.
            prove(&w, &outbox, "alice", 2).await;
            continue;
        }
        enter(&w, "alice", 2, &app_code(&key, 1))
            .await
            .expect(StatusCode::BAD_REQUEST);
        enter(&w, "alice", 2, &recovery[0])
            .await
            .expect(StatusCode::OK);
        w.as_with("alice", sid(2))
            .delete("/v1/me/authenticator")
            .await
            .expect(StatusCode::OK);
        add_app(&w, "alice", 2).await;
    }
}

/// The agent signing key also protects authenticator secrets: replacing it moves every one to the new key, so the old
/// key can be dropped and nobody sets up their app again.
#[tokio::test]
async fn replacing_the_agent_signing_key_keeps_every_authenticator() {
    let (w, outbox) = app_world(true).await;
    let mut apps = Vec::new();
    for (n, who) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        w.person(who).await;
        prove(&w, &outbox, who, n).await;
        apps.push((who, add_app(&w, who, n).await.0));
    }
    // One that was removed is left alone.
    w.as_with("carol", sid(3))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    apps.pop();
    let secrets = || async {
        let rows: Vec<Vec<u8>> = ls_control_plane::db::sql::query_scalar(
            "SELECT sealed_secret FROM authenticators WHERE removed_at IS NULL ORDER BY user_id",
        )
        .fetch_all(&mut w.pg.admin().await)
        .await
        .unwrap();
        rows
    };
    let b64 = |b: u8| data_encoding::BASE64.encode(&[b; 32]);
    let (old, new) = (b64(7), b64(8));
    let pg = &w.pg;
    let reseal = |keys: String| async move {
        let signer = ls_agent_token::AgentTokenSigner::from_base64_seed(&keys).unwrap();
        ls_control_plane::authenticator::reseal_all(
            &pg.app_db(Default::default()),
            Arc::new(signer),
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"))
    };
    let before = secrets().await;
    assert_eq!(before.len(), 2);

    // The new key is trusted but does not sign yet: nothing moves.
    assert_eq!(reseal(format!("{old},{new}")).await, 2);
    assert_eq!(secrets().await, before);
    // One that cannot move does not stop the others, and the answer says the old key must stay.
    let mut admin = pg.admin().await;
    let first: Uuid = ls_control_plane::db::sql::query_scalar(
        "SELECT user_id FROM authenticators WHERE removed_at IS NULL ORDER BY user_id LIMIT 1",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    for statement in [
        "CREATE FUNCTION stuck() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'stuck'; END $$".to_owned(),
        format!(
            "CREATE TRIGGER stuck BEFORE UPDATE ON authenticators FOR EACH ROW \
             WHEN (OLD.user_id = '{first}') EXECUTE FUNCTION stuck()"
        ),
    ] {
        ls_control_plane::db::sql::query(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&mut admin)
            .await
            .unwrap();
    }
    let signer = ls_agent_token::AgentTokenSigner::from_base64_seed(&format!("{new},{old}"));
    let stopped = ls_control_plane::authenticator::reseal_all(
        &pg.app_db(Default::default()),
        Arc::new(signer.unwrap()),
    )
    .await;
    assert!(stopped.is_err());
    let partly = secrets().await;
    assert_eq!(partly[0], before[0]);
    assert_ne!(partly[1], before[1]);
    ls_control_plane::db::sql::query("DROP TRIGGER stuck ON authenticators")
        .execute(&mut admin)
        .await
        .unwrap();
    // It takes over: every secret moves, once.
    assert_eq!(reseal(format!("{new},{old}")).await, 2);
    let moved = secrets().await;
    assert!(moved.iter().all(|s| !before.contains(s)));
    assert_eq!(reseal(new.clone()).await, 2);
    assert_eq!(secrets().await, moved);

    // Back to the key this server has: the new key alone opened them, and each app still shows the right codes.
    reseal(format!("{old},{new}")).await;
    for (n, (who, key)) in (4..).zip(&apps) {
        enter(&w, who, n, &app_code(key, 1))
            .await
            .expect(StatusCode::OK);
    }
}

#[tokio::test]
async fn without_the_agent_signing_key_there_is_no_authenticator() {
    let (w, outbox) = world().await;
    w.person("alice").await;
    prove(&w, &outbox, "alice", 1).await;
    w.as_with("alice", sid(1))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let r = w
        .as_with("alice", sid(1))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["can_add_authenticator"], json!(false));
}
