//! One person, many ways to sign in (`apps/docs/content/sign-in/account-linking.md`), through the API with signed tokens, as
//! the app role against a real Postgres. Each identity is a different `sub` at the issuer, as Cognito makes one user
//! per provider; Keycloak's own linking gives one `sub` and needs nothing here.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::json;

/// A mailer that keeps what it was given.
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

async fn world() -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| s.with_mailer(mailer)).await;
    (w, outbox)
}

fn google() -> serde_json::Value {
    json!({ "email": "ada@acme.test", "identity_provider": "google" })
}

fn github() -> serde_json::Value {
    json!({ "email": "Ada@Acme.test", "identity_provider": "github" })
}

#[tokio::test]
async fn a_second_provider_with_the_same_verified_email_is_the_same_person() {
    let (w, outbox) = world().await;
    let first = w
        .as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert!(
        outbox.0.lock().unwrap().is_empty(),
        "a first sign-in is no link"
    );

    let second = w
        .as_with("ada-github", github())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(second.body["user_id"], first.body["user_id"]);
    assert_eq!(second.body["login"]["kind"], json!("github"));

    // One user and one personal workspace; two identities, each with how it signed in.
    let mut c = w.pg.admin().await;
    let users: i64 = ls_control_plane::db::sql::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut c)
        .await
        .unwrap();
    let orgs: i64 = ls_control_plane::db::sql::query_scalar("SELECT count(*) FROM orgs")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!((users, orgs), (1, 1));
    let identities: Vec<(String, Option<String>)> = ls_control_plane::db::sql::query_as(
        "SELECT subject, provider FROM user_identities ORDER BY created_at, subject",
    )
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        identities,
        [
            ("ada-google".to_owned(), Some("google".to_owned())),
            ("ada-github".to_owned(), Some("github".to_owned()))
        ]
    );

    // The link is in the person's ledger and they were told by email.
    let user = w
        .row(
            "SELECT id, personal_org_id FROM users WHERE subject = $1",
            "ada-google",
        )
        .await;
    use ls_control_plane::db::sql::Row as _;
    let org: uuid::Uuid = user.get("personal_org_id");
    let kinds: Vec<String> = w.ledger(org).await.into_iter().map(|(k, ..)| k).collect();
    assert!(
        kinds.contains(&"auth.identity_linked".to_owned()),
        "{kinds:?}"
    );
    let sent = outbox.0.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].to, "Ada@Acme.test");
    assert!(sent[0].subject.contains("GitHub"), "{}", sent[0].subject);

    // Signing in again with either is the same person, and links nothing more.
    for (sub, claims) in [("ada-google", google()), ("ada-github", github())] {
        let again = w
            .as_with(sub, claims)
            .get("/v1/me")
            .await
            .expect(StatusCode::OK);
        assert_eq!(again.body["user_id"], first.body["user_id"]);
    }
    assert_eq!(outbox.0.lock().unwrap().len(), 1);

    // The settings list shows both ways in, the current one marked.
    let methods = second.body["sign_in_methods"].as_array().unwrap().clone();
    let shown: Vec<(&str, bool)> = methods
        .iter()
        .map(|m| (m["kind"].as_str().unwrap(), m["current"].as_bool().unwrap()))
        .collect();
    assert_eq!(shown, [("google", false), ("github", true)]);
}

#[tokio::test]
async fn a_linked_identity_reaches_the_persons_workspaces_and_settings() {
    let (w, _) = world().await;
    w.as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    let acme = w
        .as_with("ada-google", google())
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let public = acme.body["id"].clone();
    let acme = w.internal_id(public.as_str().unwrap()).await;

    // Through GitHub Ada is the owner of Acme too, and a change of her profile is her own row's.
    w.as_with("ada-github", github())
        .org(acme)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let orgs = w
        .as_with("ada-github", github())
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);
    let item = orgs.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"] == public)
        .cloned()
        .expect("Acme is listed");
    assert_eq!(item["role"], json!("owner"));
    w.as_with("ada-github", github())
        .patch("/v1/me", json!({ "display_name": "Ada L." }))
        .await
        .expect(StatusCode::OK);
    let me = w
        .as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["display_name"], json!("Ada L."));
}

#[tokio::test]
async fn a_workspace_judges_the_way_used_for_this_sign_in_not_the_persons_other_ways() {
    let (w, _) = world().await;
    let acme = w
        .as_with("ada-google", google())
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let acme = w.internal_id(acme.body["id"].as_str().unwrap()).await;
    w.as_with("ada-github", github())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    // Acme accepts GitHub only.
    w.exec(
        "UPDATE orgs SET allow_password = false, allow_google = false WHERE id = $1",
        &[acme],
    )
    .await;

    w.as_with("ada-github", github())
        .org(acme)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let r = w
        .as_with("ada-google", google())
        .org(acme)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );
}

#[tokio::test]
async fn only_the_first_identity_changes_the_persons_email() {
    let (w, _) = world().await;
    w.as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    w.as_with("ada-github", github())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);

    // GitHub now reports another verified address: kept on its identity, the person's email stays.
    let moved = json!({ "email": "ada@elsewhere.test", "identity_provider": "github" });
    let me = w
        .as_with("ada-github", moved)
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["email"], json!("ada@acme.test"));
    let row = w
        .row(
            "SELECT email FROM user_identities WHERE subject = $1",
            "ada-github",
        )
        .await;
    use ls_control_plane::db::sql::Row as _;
    assert_eq!(
        row.get::<Option<String>, _>("email").as_deref(),
        Some("ada@elsewhere.test")
    );

    // The first identity's new address is the person's.
    let moved = json!({ "email": "ada@new.test", "identity_provider": "google" });
    let me = w
        .as_with("ada-google", moved)
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["email"], json!("ada@new.test"));
}

#[tokio::test]
async fn an_unverified_address_links_nothing() {
    let (w, outbox) = world().await;
    let first = w
        .as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    let unverified =
        json!({ "email": "ada@acme.test", "email_verified": false, "identity_provider": "github" });
    w.as_with("x-ada-github", unverified)
        .get("/v1/me")
        .await
        .expect(StatusCode::FORBIDDEN);
    let me = w
        .as_with("ada-google", google())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["user_id"], first.body["user_id"]);
    assert_eq!(me.body["sign_in_methods"].as_array().unwrap().len(), 1);
    assert!(outbox.0.lock().unwrap().is_empty());
}
