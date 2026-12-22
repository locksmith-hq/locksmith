//! Password reset links on a self-hosted install (migration 0063, `api/password_reset.rs`): made by an owner or admin,
//! or emailed on request, spent once to set a new password at the sign-in service (a wiremock admin API here). Needs
//! a Docker daemon (throwaway `postgres:18`).

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::db::sql::Row as _;
use ls_control_plane::install::SingleWorkspace;
use ls_control_plane::issuer_admin::{IssuerAdmin, IssuerAdminConfig};
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// The issuer the test people sign in with (`common::people`).
const ISSUER: &str = "https://id.example.test/realms/acme";
const SETUP: &str = "/v1/setup";
const RESET: &str = "/v1/password-reset";
const REQUEST: &str = "/v1/password-reset/request";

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

impl Outbox {
    fn sent(&self) -> Vec<OutboundMail> {
        self.0.lock().unwrap().clone()
    }
}

/// The sign-in service's admin API: hands out a token, takes new passwords (refusing any with "weak" in it) and keeps
/// them, and ends sessions.
#[derive(Clone, Default)]
struct Passwords(Arc<Mutex<Vec<(String, String)>>>);

impl Respond for Passwords {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let value = body["value"].as_str().unwrap().to_owned();
        assert_eq!(body["temporary"], json!(false));
        if value.contains("weak") {
            return ResponseTemplate::new(400)
                .set_body_json(json!({ "error": "invalidPasswordMessage" }));
        }
        let sub = req.url.path().split('/').nth(5).unwrap().to_owned();
        self.0.lock().unwrap().push((sub, value));
        ResponseTemplate::new(204)
    }
}

struct Install {
    w: World,
    workspace: Uuid,
    outbox: Arc<Outbox>,
    passwords: Passwords,
    _issuer: MockServer,
}

impl Install {
    /// Ada owns the install, Ben is an admin and Mia a member. `mail`: whether the server sends email.
    async fn new(mail: bool) -> Self {
        Self::at("https://vault.acme.test", mail).await
    }

    /// An install whose console address (`LOCKSMITH_CONSOLE_URL`) is `console`.
    async fn at(console: &'static str, mail: bool) -> Self {
        let issuer = MockServer::start().await;
        let passwords = Passwords::default();
        Mock::given(method("POST"))
            .and(path("/realms/acme/protocol/openid-connect/token"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "access_token": "admin-token" })),
            )
            .mount(&issuer)
            .await;
        Mock::given(method("PUT"))
            .and(path_regex(
                r"^/admin/realms/acme/users/[a-z]+/reset-password$",
            ))
            .respond_with(passwords.clone())
            .mount(&issuer)
            .await;
        Mock::given(method("POST"))
            .and(path_regex(r"^/admin/realms/acme/users/[a-z]+/logout$"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&issuer)
            .await;
        let admin = IssuerAdmin::new(
            &IssuerAdminConfig {
                url: issuer.uri(),
                realm: "acme".into(),
                client_id: "locksmith-api".into(),
                client_secret: "s3cret".into(),
            },
            ISSUER,
        )
        .unwrap();
        let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
        let setup = serde_json::to_value(single.open_setup().unwrap())
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        let outbox = Arc::new(Outbox::default());
        let mailer: Arc<dyn Mailer> = outbox.clone();
        let w = World::start_with(move |s| {
            let s = s
                .with_single_workspace(single)
                .with_issuer_admin(admin)
                .with_agent_oauth(AgentOAuth::new(console, None));
            if mail { s.with_mailer(mailer) } else { s }
        })
        .await;
        let done = w
            .as_("ada")
            .post(SETUP, json!({ "token": setup }))
            .await
            .expect(StatusCode::OK);
        let workspace = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
        if mail {
            // Inviting an admin takes a fresh code, which Ada reads in her email.
            w.as_("ada")
                .post("/v1/me/sign-in-code/step-up", json!({}))
                .await
                .expect(StatusCode::OK);
            let text = outbox.sent().last().unwrap().text.clone();
            let code = text
                .split(|c: char| !c.is_ascii_digit())
                .find(|part| part.len() == 6)
                .unwrap();
            w.as_("ada")
                .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
                .await
                .expect(StatusCode::OK);
        }
        for (who, role) in [("ben", "admin"), ("mia", "member")] {
            w.as_("ada")
                .org(workspace)
                .post(
                    "/v1/orgs/current/invites",
                    json!({ "email": format!("{who}@acme.test"), "role": role }),
                )
                .await
                .expect(StatusCode::CREATED);
            w.as_(who).get("/v1/orgs").await.expect(StatusCode::OK);
        }
        // The invites above were emailed; each test counts only its own emails.
        outbox.0.lock().unwrap().clear();
        Self {
            w,
            workspace,
            outbox,
            passwords,
            _issuer: issuer,
        }
    }

    async fn public_id(&self, who: &str) -> String {
        self.w
            .row("SELECT public_id FROM users WHERE subject = $1", who)
            .await
            .get("public_id")
    }

    async fn link(&self, by: &str, of: &str) -> common::people::Reply {
        let id = self.public_id(of).await;
        self.w
            .as_(by)
            .org(self.workspace)
            .post(
                &format!("/v1/orgs/current/members/{id}/password-reset-link"),
                json!({}),
            )
            .await
    }

    async fn kinds(&self) -> Vec<String> {
        self.w
            .ledger(self.workspace)
            .await
            .into_iter()
            .map(|e| e.0)
            .collect()
    }

    fn set(&self) -> Vec<(String, String)> {
        self.passwords.0.lock().unwrap().clone()
    }

    /// The emails sent once `n` are out (the server sends them after it answers), and a moment more for any extra.
    async fn sent(&self, n: usize) -> Vec<OutboundMail> {
        for _ in 0..100 {
            if self.outbox.sent().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        self.outbox.sent()
    }

    async fn user_id(&self, who: &str) -> Uuid {
        self.w
            .row("SELECT id FROM users WHERE subject = $1", who)
            .await
            .get("id")
    }
}

#[tokio::test]
async fn an_owner_makes_a_link_and_it_sets_the_password_once() {
    let t = Install::new(false).await;

    // A member makes none, nobody makes one for themselves, and an admin makes none for an owner.
    t.link("mia", "ben").await.expect(StatusCode::FORBIDDEN);
    t.link("ada", "ada").await.expect(StatusCode::CONFLICT);
    t.link("ben", "ada").await.expect(StatusCode::FORBIDDEN);

    let made = t.link("ada", "mia").await.expect(StatusCode::CREATED);
    let token = made.body["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 43);
    assert!(made.body["expires_at"].is_string());

    // Anyone holding the link sets the password, with no sign-in; too short is refused before the sign-in service.
    let r =
        t.w.anonymous()
            .post(RESET, json!({ "token": token, "password": "short" }))
            .await
            .expect(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        r.body["detail"].as_str().unwrap().contains("12"),
        "{}",
        r.body
    );
    // The sign-in service's own refusal leaves the link working.
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "weak but long enough" }),
        )
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.set(),
        vec![("mia".to_owned(), "correct horse battery".to_owned())]
    );
    // Spent.
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "another long password" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    // A wrong or malformed token is the same 404.
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": "x".repeat(43), "password": "another long password" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);

    // An admin may make one for a member; a newer link ends the older one.
    let first = t.link("ben", "mia").await.expect(StatusCode::CREATED);
    let second = t.link("ada", "mia").await.expect(StatusCode::CREATED);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": first.body["token"], "password": "another long password" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": second.body["token"], "password": "another long password" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);

    let kinds = t.kinds().await;
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "auth.password_reset.link_made")
            .count(),
        3,
        "{kinds:?}"
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| *k == "auth.password_reset.done")
            .count(),
        2,
        "{kinds:?}"
    );

    // Without email, asking for a link by email says to ask an owner or admin.
    let r =
        t.w.anonymous()
            .post(REQUEST, json!({ "email": "mia@acme.test" }))
            .await
            .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("owner or admin")
    );
}

#[tokio::test]
async fn forgot_password_emails_a_link_to_members_only_and_not_too_often() {
    let t = Install::new(true).await;

    // An address with no account gets the same answer and no email.
    t.w.anonymous()
        .post(REQUEST, json!({ "email": "nobody@acme.test" }))
        .await
        .expect(StatusCode::ACCEPTED);
    t.w.anonymous()
        .post(REQUEST, json!({ "email": "Mia@Acme.test" }))
        .await
        .expect(StatusCode::ACCEPTED);
    // Asking again at once sends nothing more.
    t.w.anonymous()
        .post(REQUEST, json!({ "email": "mia@acme.test" }))
        .await
        .expect(StatusCode::ACCEPTED);
    let sent = t.sent(1).await;
    assert_eq!(sent.len(), 1, "one email, to Mia");
    assert_eq!(sent[0].to, "mia@acme.test");
    let link = sent[0]
        .text
        .split_whitespace()
        .find(|w| w.starts_with("https://vault.acme.test/#/reset/"))
        .expect("the link is in the email");
    let token = link.rsplit('/').next().unwrap();

    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.set(),
        vec![("mia".to_owned(), "correct horse battery".to_owned())]
    );
    let kinds = t.kinds().await;
    assert!(
        kinds.contains(&"auth.password_reset.emailed".to_owned()),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&"auth.password_reset.done".to_owned()),
        "{kinds:?}"
    );
}

#[tokio::test]
async fn a_shared_install_has_no_password_reset() {
    let w = World::start_with(|s| s).await;
    w.anonymous()
        .post(REQUEST, json!({ "email": "mia@acme.test" }))
        .await
        .expect(StatusCode::NOT_FOUND);
    w.anonymous()
        .post(
            RESET,
            json!({ "token": "x".repeat(43), "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_unproven_address_gets_no_link() {
    let t = Install::new(true).await;
    let mia = t.user_id("mia").await;
    t.w.exec(
        "UPDATE users SET email_verified = false WHERE id = $1",
        &[mia],
    )
    .await;
    t.w.anonymous()
        .post(REQUEST, json!({ "email": "mia@acme.test" }))
        .await
        .expect(StatusCode::ACCEPTED);
    assert!(
        t.sent(1).await.is_empty(),
        "no email to an unproven address"
    );
}

#[tokio::test]
async fn removing_a_member_ends_their_link() {
    let t = Install::new(false).await;
    let made = t.link("ada", "mia").await.expect(StatusCode::CREATED);
    let token = made.body["token"].as_str().unwrap().to_owned();
    let mia = t.public_id("mia").await;
    t.w.as_("ada")
        .org(t.workspace)
        .delete(&format!("/v1/orgs/current/members/{mia}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    assert!(t.set().is_empty(), "no password was set");
}

#[tokio::test]
async fn the_server_command_makes_a_link_for_a_lone_owner() {
    let t = Install::new(false).await;
    let link = ls_control_plane::reset_link::run(
        t.w.pg.bootstrap(),
        " Ada@acme.test ",
        "https://vault.acme.test/",
    )
    .await
    .unwrap();
    let token = link
        .strip_prefix("https://vault.acme.test/#/reset/")
        .expect("a console link");
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": token, "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.set(),
        vec![("ada".to_owned(), "correct horse battery".to_owned())]
    );
    let ledger = t.w.ledger(t.workspace).await;
    let made = ledger
        .iter()
        .find(|e| e.0 == "auth.password_reset.link_made")
        .expect("audited");
    assert!(made.1.contains("server_command"), "{made:?}");

    let missing =
        ls_control_plane::reset_link::run(t.w.pg.bootstrap(), "nobody@acme.test", "https://x")
            .await
            .unwrap_err();
    assert!(missing.to_string().contains("no member"), "{missing}");
}

#[tokio::test]
async fn one_person_does_not_both_reset_and_pass_a_member_and_the_member_hears_of_it() {
    let t = Install::new(true).await;
    let mia = t.public_id("mia").await;
    let pass = format!("/v1/orgs/current/members/{mia}/sign-in-pass");

    // Ben makes Mia a reset link; he cannot then also let her in without a code, but Ada can.
    let made = t.link("ben", "mia").await.expect(StatusCode::CREATED);
    let r =
        t.w.as_("ben")
            .org(t.workspace)
            .post(&pass, json!({}))
            .await
            .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("another owner or admin")
    );
    t.w.as_("ada")
        .org(t.workspace)
        .post(&pass, json!({}))
        .await
        .expect(StatusCode::CREATED);
    // Ada gave the pass, so she cannot make the next reset link; Ben still can.
    t.link("ada", "mia").await.expect(StatusCode::CONFLICT);

    // Using the link emails Mia that her password changed (and she was told of the pass).
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": made.body["token"], "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    let sent = t.sent(2).await;
    // A link made long ago but used now still counts: the password it set is one Ben may know.
    t.w.exec(
        "UPDATE password_resets SET created_at = now() - interval '40 days', used_at = now() \
         WHERE user_id = $1",
        &[t.w.internal_id(&mia).await],
    )
    .await;
    let r =
        t.w.as_("ben")
            .org(t.workspace)
            .post(&pass, json!({}))
            .await
            .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("password reset link"),
        "{}",
        r.body
    );
    let to_mia: Vec<&str> = sent
        .iter()
        .filter(|m| m.to == "mia@acme.test")
        .map(|m| m.subject.as_str())
        .collect();
    assert!(
        to_mia.contains(&"You can sign in without a code"),
        "{to_mia:?}"
    );
    assert!(
        to_mia.contains(&"Your Locksmith password was changed"),
        "{to_mia:?}"
    );
}

#[tokio::test]
async fn an_install_that_sends_email_mails_the_invite_link() {
    let t = Install::new(true).await;
    let r =
        t.w.as_("ada")
            .org(t.workspace)
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": "zoe@acme.test", "role": "member" }),
            )
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(r.body["emailed"], json!(true));
    let token = r.body["token"].as_str().unwrap().to_owned();
    let sent = t.sent(1).await;
    let mail = sent
        .iter()
        .find(|m| m.to == "zoe@acme.test")
        .expect("an invite email");
    assert!(
        mail.text.contains(&format!("/#/invite/{token}")),
        "{}",
        mail.text
    );

    // Without email, nothing is sent and the answer says so.
    let quiet = Install::new(false).await;
    let r = quiet
        .w
        .as_("ada")
        .org(quiet.workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "zoe@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.body["emailed"], json!(false));
}

#[tokio::test]
async fn an_install_left_on_localhost_emails_no_links() {
    let t = Install::at("http://localhost:8080", true).await;
    let r =
        t.w.as_("ada")
            .org(t.workspace)
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": "zoe@acme.test", "role": "member" }),
            )
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(r.body["emailed"], json!(false));
    let r =
        t.w.anonymous()
            .post(REQUEST, json!({ "email": "mia@acme.test" }))
            .await
            .expect(StatusCode::CONFLICT);
    assert!(
        r.body
            .to_string()
            .contains("Ask a workspace owner or admin")
    );
    // An admin's link still works: the console builds it from the address in the browser.
    t.link("ben", "mia").await.expect(StatusCode::CREATED);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        t.outbox
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|m| !m.text.contains("localhost"))
    );
}

#[tokio::test]
async fn a_link_ends_when_its_maker_could_no_longer_make_it() {
    let t = Install::new(false).await;
    let mia = t.public_id("mia").await;
    let ben = t.public_id("ben").await;
    let use_link = |token: Value| {
        let t = &t;
        async move {
            t.w.anonymous()
                .post(
                    RESET,
                    json!({ "token": token, "password": "correct horse battery" }),
                )
                .await
        }
    };

    // Ben, an admin, makes Mia a link; Ada then makes Mia an owner. Only an owner makes an owner's link, so it is dead.
    let made = t.link("ben", "mia").await.expect(StatusCode::CREATED);
    t.w.as_("ada")
        .org(t.workspace)
        .patch(
            &format!("/v1/orgs/current/members/{mia}"),
            json!({ "role": "owner" }),
        )
        .await
        .expect(StatusCode::OK);
    use_link(made.body["token"].clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    t.w.as_("ada")
        .org(t.workspace)
        .patch(
            &format!("/v1/orgs/current/members/{mia}"),
            json!({ "role": "member" }),
        )
        .await
        .expect(StatusCode::OK);

    // Ben makes another, then leaves the workspace: his link goes with him.
    let made = t.link("ben", "mia").await.expect(StatusCode::CREATED);
    t.w.as_("ada")
        .org(t.workspace)
        .delete(&format!("/v1/orgs/current/members/{ben}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    use_link(made.body["token"].clone())
        .await
        .expect(StatusCode::NOT_FOUND);
    assert!(t.set().is_empty(), "no password was set");

    // An owner's link still works.
    let made = t.link("ada", "mia").await.expect(StatusCode::CREATED);
    use_link(made.body["token"].clone())
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_link_sets_the_password_of_the_way_in_that_has_one() {
    let t = Install::new(false).await;
    // Zoe joined with Google, then signed in with a password: one account, two identities at the sign-in service.
    t.w.as_("ada")
        .org(t.workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "zoe@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let google = json!({ "email": "zoe@acme.test", "identity_provider": "google" });
    t.w.as_with("zoegoogle", google)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);
    let password = json!({ "email": "zoe@acme.test" });
    t.w.as_with("zoe", password)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);

    let made = t.link("ada", "zoegoogle").await.expect(StatusCode::CREATED);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": made.body["token"], "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.set(),
        vec![("zoe".to_owned(), "correct horse battery".to_owned())]
    );
}

#[tokio::test]
async fn a_link_for_a_user_from_before_identities_still_sets_their_password() {
    let t = Install::new(false).await;
    // Mia signed in with a password before 0098: her first identity's provider is unknown (NULL, as the backfill
    // leaves it). She then signed in with Google, which linked a second identity.
    let mut c = t.w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE user_identities SET provider = NULL WHERE subject = 'mia'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    let google = json!({ "email": "mia@acme.test", "identity_provider": "google" });
    t.w.as_with("miagoogle", google)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);

    let made = t.link("ada", "mia").await.expect(StatusCode::CREATED);
    t.w.anonymous()
        .post(
            RESET,
            json!({ "token": made.body["token"], "password": "correct horse battery" }),
        )
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.set(),
        vec![("mia".to_owned(), "correct horse battery".to_owned())]
    );
}
