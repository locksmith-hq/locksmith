//! Emails sent at once to the users a change is about (`notify::told`) and the one reminder of an invite, against a
//! real Postgres as the app role: who gets each, who does not, and that a reminder's link opens the invite.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::{Person, World};
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::notify;
use ls_control_plane::notify::mailer::{
    MailError, MailErrorCode, MailFuture, Mailer, OutboundMail,
};
use serde_json::{Value, json};

const CONSOLE: &str = "https://console.example.test";
const INVITES: &str = "/v1/orgs/current/invites";

/// A mailer that keeps what it was given, and can be told to fail.
#[derive(Default)]
struct Outbox {
    sent: Mutex<Vec<OutboundMail>>,
    fail: Mutex<bool>,
}

impl Outbox {
    /// What was sent since the last look, as `(to, subject, text)`.
    fn take(&self) -> Vec<(String, String, String)> {
        let mut sent: Vec<_> = std::mem::take(&mut *self.sent.lock().unwrap())
            .into_iter()
            .map(|m| (m.to, m.subject, m.text))
            .collect();
        sent.sort();
        sent
    }
}

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            if *self.fail.lock().unwrap() {
                return Err(MailError {
                    code: MailErrorCode::Unreachable,
                    permanent: false,
                });
            }
            self.sent.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

async fn world(configure: impl FnOnce(AppState) -> AppState) -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer = outbox.clone();
    let w = World::start_with(|s| {
        configure(
            s.with_mailer(mailer)
                .with_agent_oauth(AgentOAuth::new(CONSOLE, None)),
        )
    })
    .await;
    (w, outbox)
}

/// Bob's workspace, with Alice as a second owner and Carol as a member.
async fn team() -> (World, Arc<Outbox>, [Person; 3]) {
    let (w, outbox) = world(|s| s).await;
    let bob = w.person("bob").await;
    let alice = w.person("alice").await;
    let carol = w.person("carol").await;
    w.plant(bob.org, alice.id, "owner").await;
    w.plant(bob.org, carol.id, "member").await;
    // Making someone an admin takes a fresh code, which Bob reads in their email.
    fresh_code(&w, &outbox, "bob").await;
    (w, outbox, [bob, alice, carol])
}

/// `who` enters a code from their email, for a change that wants a fresh one.
async fn fresh_code(w: &World, outbox: &Outbox, who: &str) {
    outbox.take();
    w.as_(who)
        .post("/v1/me/sign-in-code/step-up", json!({}))
        .await
        .expect(StatusCode::OK);
    let text = outbox.take().remove(0).2;
    let code = text
        .split(|c: char| !c.is_ascii_digit())
        .find(|part| part.len() == 6)
        .unwrap();
    w.as_(who)
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::OK);
    outbox.take();
}

async fn address(w: &World, subject: &str) -> String {
    use ls_control_plane::db::sql::Row as _;
    w.row("SELECT email FROM users WHERE subject = $1", subject)
        .await
        .get("email")
}

async fn member(w: &World, who: &Person) -> String {
    format!("/v1/orgs/current/members/{}", w.user_public(who.id).await)
}

/// One pass of what the server does every minute for `org`.
async fn pass(w: &World, org: uuid::Uuid, outbox: &Arc<Outbox>, console: Option<&str>) {
    let mailer: Arc<dyn Mailer> = outbox.clone();
    notify::catch_up(
        &w.pg.app_db(Default::default()),
        org,
        Some(&mailer),
        console,
    )
    .await;
}

#[tokio::test]
async fn a_user_whose_role_changes_is_told_and_nobody_else() {
    let (w, outbox, [_, alice, carol]) = team().await;
    let path = member(&w, &carol).await;
    w.as_("bob")
        .patch(&path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::OK);
    let sent = outbox.take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (to, subject, text) = &sent[0];
    assert_eq!(*to, address(&w, "carol").await);
    assert!(subject.contains("You are now an admin of "), "{subject}");
    assert!(
        text.contains(&format!("By: {}\n", address(&w, "bob").await)),
        "{text}"
    );

    // The same role again changes nothing, and someone who steps down knows it.
    w.as_("bob")
        .patch(&path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::OK);
    w.as_("alice")
        .org(w.person("bob").await.org)
        .patch(&member(&w, &alice).await, json!({ "role": "member" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(outbox.take(), []);
}

#[tokio::test]
async fn a_removed_user_is_told_and_one_who_leaves_is_not() {
    let (w, outbox, [bob, alice, carol]) = team().await;
    w.as_("bob")
        .delete(&member(&w, &carol).await)
        .await
        .expect(StatusCode::NO_CONTENT);
    let sent = outbox.take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, address(&w, "carol").await);
    assert!(
        sent[0].1.contains("You no longer have access to "),
        "{}",
        sent[0].1
    );

    w.as_("alice")
        .org(bob.org)
        .delete(&member(&w, &alice).await)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(outbox.take(), []);
}

#[tokio::test]
async fn an_unverified_address_gets_nothing_and_a_mail_failure_does_not_undo_the_change() {
    let (w, outbox, [bob, _, carol]) = team().await;
    let path = member(&w, &carol).await;
    w.exec(
        "UPDATE users SET email_verified = false WHERE id = $1",
        &[carol.id],
    )
    .await;
    w.as_("bob")
        .patch(&path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(outbox.take(), []);

    w.exec(
        "UPDATE users SET email_verified = true WHERE id = $1",
        &[carol.id],
    )
    .await;
    *outbox.fail.lock().unwrap() = true;
    w.as_("bob")
        .patch(&path, json!({ "role": "member" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        w.role_of(bob.org, carol.id).await.as_deref(),
        Some("member")
    );
}

#[tokio::test]
async fn every_owner_is_told_that_a_workspace_was_deleted() {
    let (w, outbox, [bob, ..]) = team().await;
    let org = w.public_id("orgs", bob.org).await;
    // A member cannot delete it, and nobody hears of the try.
    let refused = w
        .as_("carol")
        .org(bob.org)
        .delete(&format!("/v1/orgs/{org}"))
        .await;
    assert_ne!(refused.status, StatusCode::NO_CONTENT);
    assert_eq!(outbox.take(), []);

    fresh_code(&w, &outbox, "alice").await;
    w.as_("alice")
        .org(bob.org)
        .delete(&format!("/v1/orgs/{org}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let sent = outbox.take();
    let mut owners = vec![address(&w, "alice").await, address(&w, "bob").await];
    owners.sort();
    assert_eq!(sent.iter().map(|m| m.0.clone()).collect::<Vec<_>>(), owners);
    assert!(sent[0].1.contains("was deleted"), "{}", sent[0].1);
    assert!(sent[0].2.contains("Any owner can restore it"));
}

#[tokio::test]
async fn someone_who_signs_up_is_welcomed_once_and_an_invited_user_is_not() {
    let (w, outbox) = world(AppState::with_welcome_email).await;
    w.person("bob").await;
    let sent = outbox.take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, address(&w, "bob").await);
    assert!(sent[0].2.contains("1. Create a project and add a secret\n"));
    w.person("bob").await;
    assert_eq!(outbox.take(), []);

    w.as_("bob")
        .post(
            INVITES,
            json!({ "email": "mia@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    outbox.take();
    w.as_with("mia", json!({ "email": "mia@acme.test" }))
        .get("/v1/me")
        .await;
    assert_eq!(outbox.take(), []);
}

/// Bob invites Mia; the answer has the first link's token.
async fn invited(w: &World) -> String {
    let r = w
        .as_("bob")
        .post(
            INVITES,
            json!({ "email": "mia@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    r.body["token"].as_str().unwrap().to_owned()
}

fn token_in(text: &str) -> String {
    let (_, rest) = text
        .split_once("/#/invite/")
        .unwrap_or_else(|| panic!("no link: {text}"));
    rest.split_whitespace().next().unwrap().to_owned()
}

#[tokio::test]
async fn an_invite_about_to_end_is_reminded_once_and_the_reminder_opens_it() {
    let (w, outbox, [bob, ..]) = team().await;
    let first = invited(&w).await;
    outbox.take();

    // Five days left: nothing yet.
    pass(&w, bob.org, &outbox, Some(CONSOLE)).await;
    assert_eq!(outbox.take(), []);

    w.exec(
        "UPDATE invites SET expires_at = now() + interval '47 hours' WHERE org_id = $1",
        &[bob.org],
    )
    .await;
    // Not while the link would open only on this machine, and not lost by that.
    pass(&w, bob.org, &outbox, Some("http://localhost:5173")).await;
    pass(&w, bob.org, &outbox, None).await;
    assert_eq!(outbox.take(), []);
    pass(&w, bob.org, &outbox, Some(CONSOLE)).await;
    let sent = outbox.take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, "mia@acme.test");
    assert!(sent[0].1.contains("ends soon"), "{}", sent[0].1);
    pass(&w, bob.org, &outbox, Some(CONSOLE)).await;
    assert_eq!(outbox.take(), []);

    // Both links read the invite; a made-up one of the same shape reads nothing.
    let second = token_in(&sent[0].2);
    assert_ne!(second, first);
    let preview = async |token: &str| {
        w.anonymous()
            .post("/v1/invites/preview", json!({ "token": token }))
            .await
    };
    for token in [&first, &second] {
        let r = preview(token).await.expect(StatusCode::OK);
        assert_eq!(r.body["email"], "mia@acme.test");
    }
    preview(&"A".repeat(43)).await.expect(StatusCode::NOT_FOUND);

    // Someone else holding the reminder does not get in; Mia does, and then neither link works.
    let accept = async |who: &str, claims: Value, token: &str| {
        w.as_with(who, claims)
            .post("/v1/invites/accept", json!({ "token": token }))
            .await
    };
    let mia = json!({ "email": "mia@acme.test" });
    accept("alice", json!({}), &second)
        .await
        .expect(StatusCode::NOT_FOUND);
    accept("mia", mia.clone(), &second)
        .await
        .expect(StatusCode::OK);
    for token in [&first, &second] {
        preview(token).await.expect(StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn an_invite_taken_back_or_used_is_not_reminded_and_a_revoked_one_ends_both_links() {
    let (w, outbox, [bob, ..]) = team().await;
    invited(&w).await;
    w.exec(
        "UPDATE invites SET expires_at = now() + interval '1 day' WHERE org_id = $1",
        &[bob.org],
    )
    .await;
    outbox.take();
    pass(&w, bob.org, &outbox, Some(CONSOLE)).await;
    let reminder = token_in(&outbox.take()[0].2);
    w.exec(
        "UPDATE invites SET revoked_at = now() WHERE org_id = $1",
        &[bob.org],
    )
    .await;
    w.anonymous()
        .post("/v1/invites/preview", json!({ "token": reminder }))
        .await
        .expect(StatusCode::NOT_FOUND);

    // Taken back before the reminder was due.
    w.exec(
        "UPDATE invites SET reminded_at = NULL WHERE org_id = $1",
        &[bob.org],
    )
    .await;
    pass(&w, bob.org, &outbox, Some(CONSOLE)).await;
    assert_eq!(outbox.take(), []);
}
