//! Email sign-in codes and workspace sign-in rules (locksmith-roadmap
//! `docs/design/email-codes-and-sign-in-rules.md`), against a real Postgres as the app role.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::{Value, json};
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

    // Stored as a hash, recorded without the code.
    assert_eq!(
        w.count("email_codes", alice.org, "code_hash LIKE '$argon2id$%'")
            .await,
        2
    );
    let mut c = w.pg.admin().await;
    let kinds: Vec<String> = ls_control_plane::db::sql::query_scalar(
        "SELECT kind FROM audit_events WHERE org_id = $1 AND kind LIKE 'auth.email_code.%' ORDER BY seq",
    )
    .bind(alice.org)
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
async fn five_wrong_tries_use_a_code_up() {
    let (w, outbox) = world().await;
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
    assert_eq!(
        w.count("audit_events", alice.org, "kind = 'auth.email_code.failed'")
            .await,
        1
    );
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

    // Bob is refused in the team until he enters a code; his personal workspace is not affected.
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
    w.as_with("bob", sid(7))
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
    assert_eq!(r.body["personal"], json!(false));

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
    w.as_with("bob", google)
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // A personal workspace has no rules of its own.
    w.as_("bob")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    w.as_("bob")
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_user_can_ask_for_a_code_at_every_sign_in() {
    let (w, outbox) = world().await;
    w.person("alice").await;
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

    // A new sign-in needs a code, even in her personal workspace; the code routes stay open.
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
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
    // Not in a personal workspace.
    w.as_with("alice", sid(1))
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::CONFLICT);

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
    assert_eq!(
        w.count(
            "audit_events",
            bob.org,
            "kind = 'auth.email_code.switched' AND actor = 'service:server_command'"
        )
        .await,
        1
    );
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

/// Use up the code of sign-in `n` with five wrong tries, then move the code's clock back so another may be sent.
async fn use_up(w: &World, outbox: &Outbox, subject: &str, n: u32) {
    w.as_with(subject, sid(n))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    let code = outbox.last_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for _ in 0..5 {
        w.as_with(subject, sid(n))
            .post("/v1/me/sign-in-code/verify", json!({ "code": wrong }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE email_codes SET sent_at = sent_at - interval '1 minute', expires_at = expires_at - interval '1 minute'",
    )
    .execute(&mut c)
    .await
    .unwrap();
}

/// The person's notifications of kind `security.alert`.
async fn security_alerts(w: &World, subject: &str) -> Vec<Value> {
    let page = w
        .as_(subject)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "security.alert")
        .cloned()
        .collect()
}

#[tokio::test]
async fn guessing_a_persons_codes_tells_that_person() {
    let (w, outbox) = world().await;
    w.person("alice").await;
    // The first read starts the watch at the head of the ledger.
    assert!(security_alerts(&w, "alice").await.is_empty());

    use_up(&w, &outbox, "alice", 1).await;
    assert!(
        security_alerts(&w, "alice").await.is_empty(),
        "one used-up code is not an alert"
    );
    use_up(&w, &outbox, "alice", 2).await;
    let alerts = security_alerts(&w, "alice").await;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(
        alerts[0]["title"],
        "Repeated failed sign-ins for alice@acme.test"
    );
    assert!(
        alerts[0]["body"]
            .as_str()
            .unwrap()
            .starts_with("2 sign-in codes for this account were used up"),
        "{}",
        alerts[0]["body"]
    );
    // The same burst raises it once.
    use_up(&w, &outbox, "alice", 3).await;
    assert_eq!(security_alerts(&w, "alice").await.len(), 1);
}
