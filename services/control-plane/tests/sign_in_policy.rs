//! The paid sign-in policy seam (locksmith-roadmap `docs/design/sso-scim-audit-streaming.md`, slice E0), against a
//! real Postgres as the app role. The open build's answers are covered by `sign_in_code.rs` and `users.rs`; here a
//! test policy stands in for a workspace's single sign-on connection.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::human::{HumanIdentity, LoginProvider};
use ls_control_plane::db::Database;
use ls_control_plane::db::sql::Row as _;
use ls_control_plane::sign_in_policy::{PolicyFuture, SignInPolicy, SignInVerdict};
use ls_control_plane::users::ResolvedUser;
use serde_json::json;
use uuid::Uuid;

/// The brokered provider alias a workspace's connection would have at the issuer.
const CONNECTION: &str = "ws-acme-1";

/// A connection owned by one workspace (set once the test made it).
#[derive(Default)]
struct Connection {
    owner: Mutex<Option<Uuid>>,
    signed_in: Mutex<Vec<Uuid>>,
}

fn through_connection(identity: &HumanIdentity) -> bool {
    matches!(&identity.login_provider, LoginProvider::Federated(p) if p == CONNECTION)
}

impl SignInPolicy for Connection {
    fn links_by_email<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        let link = !through_connection(identity);
        Box::pin(async move { Ok(link) })
    }

    fn signed_in<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
        user: &'a ResolvedUser,
    ) -> PolicyFuture<'a, ()> {
        if through_connection(identity) {
            self.signed_in.lock().unwrap().push(user.user_id);
        }
        Box::pin(async { Ok(()) })
    }

    fn verdict<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
        user: &'a ResolvedUser,
        org_id: Uuid,
    ) -> PolicyFuture<'a, SignInVerdict> {
        let own = *self.owner.lock().unwrap() == Some(org_id);
        let personal = org_id == user.org_id;
        let verdict = match (own, through_connection(identity)) {
            // A user's personal workspace keeps the open rules.
            _ if personal => SignInVerdict::default(),
            // The workspace's own connection: accepted, and its identity provider owns the second step.
            (true, true) => SignInVerdict {
                method: Some(true),
                email_code: Some(false),
            },
            // Someone else's connection is refused here.
            (false, true) => SignInVerdict {
                method: Some(false),
                email_code: None,
            },
            _ => SignInVerdict::default(),
        };
        Box::pin(async move { Ok(verdict) })
    }

    fn invite_refusal<'a>(
        &'a self,
        _c: &'a mut ls_control_plane::db::sql::PgConnection,
        _org_id: Uuid,
        email: &'a str,
    ) -> PolicyFuture<'a, Option<String>> {
        let managed = email.ends_with("@managed.test");
        Box::pin(async move { Ok(managed.then(|| "Added by your directory".to_owned())) })
    }
}

async fn world() -> (World, Arc<Connection>) {
    let policy = Arc::new(Connection::default());
    let installed: Arc<dyn SignInPolicy> = policy.clone();
    let w = World::start_with(move |s| s.with_sign_in_policy(installed)).await;
    (w, policy)
}

/// Alice owns the workspace "Acme"; its id by public id and uuid.
async fn acme(w: &World) -> (String, Uuid) {
    w.person("alice").await;
    let r = w
        .as_("alice")
        .post("/v1/orgs", json!({ "name": "Acme" }))
        .await
        .expect(StatusCode::CREATED);
    let public = r.body["id"].as_str().unwrap().to_owned();
    let org = w.internal_id(&public).await;
    (public, org)
}

#[tokio::test]
async fn a_connection_identity_never_joins_another_users_personal_workspace_by_email() {
    let (w, policy) = world().await;
    let alice = w.person("alice").await;

    // The open answer, unchanged: a new identity with Alice's verified email joins her personal workspace.
    let google = json!({ "email": "alice@acme.test", "identity_provider": "google" });
    w.as_with("alice-google", google)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let row = w
        .row(
            "SELECT personal_org_id FROM users WHERE subject = $1",
            "alice-google",
        )
        .await;
    assert_eq!(row.get::<Uuid, _>("personal_org_id"), alice.org);

    // Through a connection the same email gets a personal workspace of its own, and the policy saw the sign-in.
    let sso = json!({ "email": "alice@acme.test", "identity_provider": CONNECTION });
    w.as_with("alice-sso", sso)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let row = w
        .row(
            "SELECT id, personal_org_id FROM users WHERE subject = $1",
            "alice-sso",
        )
        .await;
    assert_ne!(row.get::<Uuid, _>("personal_org_id"), alice.org);
    let sso_user: Uuid = row.get("id");
    assert!(policy.signed_in.lock().unwrap().contains(&sso_user));
}

#[tokio::test]
async fn the_policy_decides_method_and_email_code_before_the_workspace_rules() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    let sso = json!({ "identity_provider": CONNECTION, "sid": "s-1" });
    w.as_with("bob", sso.clone())
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let bob: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", "bob")
        .await
        .get("id");
    w.plant(org, bob, "member").await;

    // The workspace's open rules allow Google only and require an email code (set as the superuser: the route
    // itself is tested in sign_in_code.rs).
    w.exec(
        "UPDATE orgs SET allow_password = false, allow_github = false, require_email_code = true WHERE id = $1",
        &[org],
    )
    .await;

    // Through the workspace's own connection Bob is in, with no code.
    w.as_with("bob", sso.clone())
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    // With a password the open rules still refuse him.
    let r = w
        .as_with("bob", json!({ "sid": "s-2" }))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );

    // With Google the method passes and the workspace's code is still asked for.
    let r = w
        .as_with(
            "bob",
            json!({ "identity_provider": "google", "sid": "s-3" }),
        )
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );

    // A user's own "ask me every sign-in" still applies through the connection.
    w.exec(
        "UPDATE users SET email_code_on = true WHERE id = $1",
        &[bob],
    )
    .await;
    let r = w
        .as_with("bob", sso)
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );

    // Another workspace refuses a sign-in through Acme's connection.
    *policy.owner.lock().unwrap() = None;
    w.exec(
        "UPDATE users SET email_code_on = false WHERE id = $1",
        &[bob],
    )
    .await;
    let r = w
        .as_with(
            "bob",
            json!({ "identity_provider": CONNECTION, "sid": "s-4" }),
        )
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );
}

#[tokio::test]
async fn a_connection_identity_seen_first_is_never_a_link_target_later() {
    let (w, _policy) = world().await;
    // The connection asserts Vic's address before Vic ever signed up.
    let sso = json!({ "email": "vic@acme.test", "identity_provider": CONNECTION });
    w.as_with("vic-sso", sso)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let planted: Uuid = w
        .row(
            "SELECT personal_org_id FROM users WHERE subject = $1",
            "vic-sso",
        )
        .await
        .get("personal_org_id");

    // Vic signs in with Google: a personal workspace of their own, not the one the connection's identity owns.
    let google = json!({ "email": "vic@acme.test", "identity_provider": "google" });
    w.as_with("vic-google", google)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let vic: Uuid = w
        .row(
            "SELECT personal_org_id FROM users WHERE subject = $1",
            "vic-google",
        )
        .await
        .get("personal_org_id");
    assert_ne!(vic, planted);
}

#[tokio::test]
async fn a_connection_identity_cannot_take_an_invite_sent_to_its_address() {
    let (w, _policy) = world().await;
    let (_, org) = acme(&w).await;
    let invite = w
        .as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "carol@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = invite.body["token"].as_str().unwrap().to_owned();

    let sso = json!({ "email": "carol@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("carol-sso", sso)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await;
    assert_ne!(r.status, StatusCode::OK);
    assert_ne!(r.status, StatusCode::NO_CONTENT);
    let carol: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", "carol-sso")
        .await
        .get("id");
    assert_eq!(
        w.count("memberships", org, &format!("user_id = '{carol}'"))
            .await,
        0
    );

    // Carol signing in with Google takes it.
    let google = json!({ "email": "carol@acme.test", "identity_provider": "google" });
    let r = w
        .as_with("carol-google", google)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await;
    assert!(r.status.is_success(), "{:?}", r.body);
}

#[tokio::test]
async fn the_policy_can_refuse_an_invite_to_an_address_a_directory_manages() {
    let (w, _policy) = world().await;
    let (_, org) = acme(&w).await;
    let refused = w
        .as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "Dana@Managed.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(refused.body["detail"], "Added by your directory");
    assert_eq!(w.count("invites", org, "true").await, 0);
    // Other addresses (a contractor, say) are still invited.
    w.as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "erin@elsewhere.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn an_invite_made_before_the_address_was_managed_is_refused_when_taken() {
    let (w, _policy) = world().await;
    let (_, org) = acme(&w).await;
    // Made while the address was not managed (the test policy manages only @managed.test), then the address moved.
    let invite = w
        .as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "frank@later.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = invite.body["token"].as_str().unwrap().to_owned();
    w.exec("UPDATE invites SET email = 'frank@managed.test'", &[])
        .await;
    let frank = json!({ "email": "frank@managed.test", "identity_provider": "google" });
    let r = w
        .as_with("frank", frank)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(r.body["detail"], "Added by your directory");
    let frank_id: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", "frank")
        .await
        .get("id");
    assert_eq!(
        w.count("memberships", org, &format!("user_id = '{frank_id}'"))
            .await,
        0
    );
}
