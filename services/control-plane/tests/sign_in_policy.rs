//! The paid sign-in policy seam (locksmith-roadmap `docs/design/sso-scim-audit-streaming.md`, slice E0), against a
//! real Postgres as the app role. The open build's answers are covered by `sign_in_code.rs` and `users.rs`; here a
//! test policy stands in for a workspace's single sign-on connection.

mod common;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::auth::human::{HumanIdentity, LoginProvider};
use ls_control_plane::db::Database;
use ls_control_plane::db::sql::Row as _;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::install::SingleWorkspace;
use ls_control_plane::problem::{ApiError, Kind};
use ls_control_plane::sign_in_policy::{Admit, PolicyFuture, SignInPolicy, SignInVerdict};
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
    /// Just-in-time members: a sign-in through the connection joins its workspace as a member.
    jit: Mutex<bool>,
    /// The workspace proved the connection's domain: its identities link by email like any other.
    proved: Mutex<bool>,
    /// The workspace requires single sign-on: any other way in is refused there.
    required: Mutex<bool>,
    /// The policy vouches for the email of an identity through the connection that its issuer left unverified.
    vouches: Mutex<bool>,
    /// The only address the owner workspace opens from.
    only_from: Mutex<Option<IpAddr>>,
    /// The connection is not in use yet: a sign-in through it only tests it.
    draft: Mutex<bool>,
    /// What the policy was told was refused: the email and why.
    refused: Mutex<Vec<(String, Kind)>>,
}

fn through_connection(identity: &HumanIdentity) -> bool {
    matches!(&identity.login_provider, LoginProvider::Federated(p) if p == CONNECTION)
}

impl SignInPolicy for Connection {
    fn only_tests<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        let test = through_connection(identity) && *self.draft.lock().unwrap();
        Box::pin(async move { Ok(test) })
    }

    fn refused<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
        why: &'a ApiError,
    ) -> PolicyFuture<'a, ()> {
        let email = identity.email.clone().unwrap_or_default();
        self.refused.lock().unwrap().push((email, why.kind));
        // A policy that fails changes nothing about the answer.
        Box::pin(async { Err(ApiError::bare(Kind::Internal)) })
    }

    fn vouches_email<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        let vouch = through_connection(identity) && *self.vouches.lock().unwrap();
        Box::pin(async move { Ok(vouch) })
    }

    fn links_by_email<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
    ) -> PolicyFuture<'a, bool> {
        let link = !through_connection(identity) || *self.proved.lock().unwrap();
        Box::pin(async move { Ok(link) })
    }

    fn signed_in<'a>(
        &'a self,
        db: &'a Database,
        identity: &'a HumanIdentity,
        user: &'a ResolvedUser,
    ) -> PolicyFuture<'a, ()> {
        if !through_connection(identity) {
            return Box::pin(async { Ok(()) });
        }
        self.signed_in.lock().unwrap().push(user.user_id);
        let join = (*self.jit.lock().unwrap())
            .then(|| *self.owner.lock().unwrap())
            .flatten();
        let user_id = user.user_id;
        Box::pin(async move {
            let Some(org) = join else {
                return Ok(());
            };
            db.with_org(org, move |c| {
                Box::pin(async move {
                    sql::query(
                        "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'member') \
                         ON CONFLICT (org_id, user_id) DO NOTHING",
                    )
                    .bind(org)
                    .bind(user_id)
                    .execute(&mut *c)
                    .await?;
                    Ok::<_, ApiError>(())
                })
            })
            .await
        })
    }

    fn admits<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        identity: &'a HumanIdentity,
        org_id: Uuid,
    ) -> PolicyFuture<'a, Admit> {
        // Like the paid policy, it vouches only for a verified (or vouched) address.
        let own = through_connection(identity)
            && identity.email_verified
            && *self.owner.lock().unwrap() == Some(org_id);
        let jit = *self.jit.lock().unwrap();
        Box::pin(async move {
            Ok(Admit {
                invite: own,
                member: own && jit,
            })
        })
    }

    fn verdict<'a>(
        &'a self,
        _db: &'a Database,
        identity: &'a HumanIdentity,
        _user: &'a ResolvedUser,
        org_id: Uuid,
    ) -> PolicyFuture<'a, SignInVerdict> {
        let own = *self.owner.lock().unwrap() == Some(org_id);
        let required = *self.required.lock().unwrap();
        let verdict = match (own, through_connection(identity)) {
            // A workspace that requires its connection refuses every other way in.
            (true, false) if required => SignInVerdict {
                method: Some(false),
                email_code: None,
            },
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

    fn network_allowed<'a>(
        &'a self,
        _db: &'a Database,
        org_id: Uuid,
        _user_id: Uuid,
        ip: Option<IpAddr>,
    ) -> PolicyFuture<'a, bool> {
        let only = *self.only_from.lock().unwrap();
        let open = *self.owner.lock().unwrap() != Some(org_id) || only.is_none() || ip == only;
        Box::pin(async move { Ok(open) })
    }

    fn connection_workspace<'a>(
        &'a self,
        _db: &'a Database,
        provider: &'a LoginProvider,
    ) -> PolicyFuture<'a, Option<Uuid>> {
        let ours = matches!(provider, LoginProvider::Federated(p) if p == CONNECTION);
        let org = ours.then(|| *self.owner.lock().unwrap()).flatten();
        Box::pin(async move { Ok(org) })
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

/// A self-hosted install whose owner Ada set it up, with the test policy: the world, the policy and the workspace.
async fn install() -> (World, Arc<Connection>, Uuid) {
    let policy = Arc::new(Connection::default());
    let installed: Arc<dyn SignInPolicy> = policy.clone();
    let single = Arc::new(SingleWorkspace::new("Acme vault".into()));
    let token = serde_json::to_value(single.open_setup().unwrap()).unwrap();
    let w = World::start_with(move |s| {
        s.with_single_workspace(single)
            .with_sign_in_policy(installed)
    })
    .await;
    let done = w
        .as_("ada")
        .post("/v1/setup", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let workspace = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
    *policy.owner.lock().unwrap() = Some(workspace);
    (w, policy, workspace)
}

/// The role `subject` has in the workspace, or `None`.
async fn role_of(w: &World, org: Uuid, subject: &str) -> Option<String> {
    let user: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", subject)
        .await
        .get("id");
    for role in ["owner", "admin", "member"] {
        let filter = format!("user_id = '{user}' AND role = '{role}'");
        if w.count("memberships", org, &filter).await > 0 {
            return Some(role.to_owned());
        }
    }
    None
}

async fn users_named(w: &World, subject: &str) -> i64 {
    w.row(
        "SELECT count(*) AS n FROM users WHERE subject = $1",
        subject,
    )
    .await
    .get("n")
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
async fn a_connection_identity_never_joins_another_users_account_by_email() {
    let (w, policy) = world().await;
    let alice = w.person("alice").await;

    // The open answer: a new identity with Alice's verified email is another way into her account.
    let google = json!({ "email": "alice@acme.test", "identity_provider": "google" });
    w.as_with("alice-google", google)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let row = w
        .row(
            "SELECT user_id FROM user_identities WHERE subject = $1",
            "alice-google",
        )
        .await;
    assert_eq!(row.get::<Uuid, _>("user_id"), alice.id);

    // Through a connection the same email gets an account of its own, in no workspace until it is invited (decision
    // WA-2), and the policy saw the sign-in.
    let sso = json!({ "email": "alice@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("alice-sso", sso)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:no-workspace"));
    let row = w
        .row(
            "SELECT id, last_org_id FROM users WHERE subject = $1",
            "alice-sso",
        )
        .await;
    assert_eq!(row.get::<Option<Uuid>, _>("last_org_id"), None);
    let sso_user: Uuid = row.get("id");
    assert_ne!(sso_user, alice.id);
    assert!(policy.signed_in.lock().unwrap().contains(&sso_user));
}

#[tokio::test]
async fn the_policy_decides_method_and_email_code_before_the_workspace_rules() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    let sso = json!({ "identity_provider": CONNECTION, "sid": "s-1" });
    // Arriving through a connection, bob is in no workspace until he is added to one.
    w.as_with("bob", sso.clone())
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::CONFLICT);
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
        .expect(StatusCode::CONFLICT);
    let planted: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", "vic-sso")
        .await
        .get("id");

    // Vic signs in with Google: an account and first workspace of their own, not the connection identity's account.
    let google = json!({ "email": "vic@acme.test", "identity_provider": "google" });
    w.as_with("vic-google", google)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let vic: Uuid = w
        .row("SELECT id FROM users WHERE subject = $1", "vic-google")
        .await
        .get("id");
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

#[tokio::test]
async fn a_connection_identity_takes_an_invite_in_the_workspace_whose_connection_vouches_for_it() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    let invite = w
        .as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "carol@acme.test", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = invite.body["token"].as_str().unwrap().to_owned();
    let sso = json!({ "email": "carol@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("carol-sso", sso)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["role"], json!("admin"));
    assert_eq!(
        role_of(&w, org, "carol-sso").await.as_deref(),
        Some("admin")
    );
}

#[tokio::test]
async fn install_a_connection_identity_with_no_invite_stays_out_unless_the_policy_adds_it() {
    let (w, policy, _) = install().await;
    let sso = json!({ "email": "dave@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("dave-sso", sso)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:not-invited"));
    assert_eq!(
        users_named(&w, "dave-sso").await,
        0,
        "a refusal writes nothing"
    );
    assert_eq!(
        *policy.refused.lock().unwrap(),
        [("dave@acme.test".to_owned(), Kind::NotInvited)],
        "the policy hears why"
    );
}

#[tokio::test]
async fn install_just_in_time_and_directory_people_get_in_through_the_connection() {
    let (w, policy, workspace) = install().await;
    *policy.jit.lock().unwrap() = true;
    let sso = json!({ "email": "frank@acme.test", "identity_provider": CONNECTION });
    w.as_with("frank-sso", sso)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        role_of(&w, workspace, "frank-sso").await.as_deref(),
        Some("member")
    );

    // A password sign-in with the same address is still invite-only.
    w.as_with("frank-password", json!({ "email": "frank@acme.test" }))
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn install_an_invited_person_signing_in_through_the_connection_joins_with_the_invited_role() {
    let (w, _policy, workspace) = install().await;
    w.as_("ada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "erin@acme.test", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let sso = json!({ "email": "erin@acme.test", "identity_provider": CONNECTION });
    w.as_with("erin-sso", sso)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        role_of(&w, workspace, "erin-sso").await.as_deref(),
        Some("admin")
    );
    assert_eq!(
        w.count("invites", workspace, "accepted_at IS NOT NULL")
            .await,
        1
    );
}

#[tokio::test]
async fn install_an_invite_link_opened_then_signed_in_through_the_connection_works() {
    let (w, _policy, workspace) = install().await;
    let invite = w
        .as_("ada")
        .org(workspace)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "gina@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = invite.body["token"].as_str().unwrap().to_owned();
    let sso = json!({ "email": "gina@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("gina-sso", sso.clone())
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["role"], json!("member"));
    // Sent again (a reload), the same answer.
    w.as_with("gina-sso", sso)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_connection_on_a_proved_domain_links_and_a_required_connection_still_gates_the_other_ways()
 {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    *policy.proved.lock().unwrap() = true;
    let dana_google =
        json!({ "email": "dana@acme.test", "identity_provider": "google", "sid": "g-1" });
    let dana_sso =
        json!({ "email": "dana@acme.test", "identity_provider": CONNECTION, "sid": "s-1" });
    let dana = w
        .as_with("dana-google", dana_google.clone())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    let dana_own: Uuid = w
        .row(
            "SELECT last_org_id FROM users WHERE subject = $1",
            "dana-google",
        )
        .await
        .get("last_org_id");

    // The workspace proved the domain, so its connection's identity is Dana's account, not a second one.
    let through_sso = w
        .as_with("dana-sso", dana_sso.clone())
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(through_sso.body["user_id"], dana.body["user_id"]);
    let user: Uuid = w
        .row(
            "SELECT user_id FROM user_identities WHERE subject = $1",
            "dana-sso",
        )
        .await
        .get("user_id");
    w.plant(org, user, "member").await;

    // Acme requires its connection: the same person is in through it, and refused through Google.
    *policy.required.lock().unwrap() = true;
    w.as_with("dana-sso", dana_sso)
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let r = w
        .as_with("dana-google", dana_google.clone())
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );
    // Her own workspace still opens with Google.
    w.as_with("dana-google", dana_google)
        .org(dana_own)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn me_names_the_workspace_whose_connection_this_sign_in_came_through() {
    let (w, policy) = world().await;
    let (public, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    let sso = json!({ "email": "erin@acme.test", "identity_provider": CONNECTION });
    let r = w
        .as_with("erin-sso", sso)
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["single_sign_on_workspace"], json!(public));
    // Any other sign-in, the same email included, names none.
    let google = json!({ "email": "erin@acme.test", "identity_provider": "google" });
    let r = w
        .as_with("erin-google", google)
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["single_sign_on_workspace"], json!(null));
}

#[tokio::test]
async fn an_unverified_email_the_policy_vouches_for_counts_as_verified() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    *policy.jit.lock().unwrap() = true;
    let unverified = |provider: &str| json!({ "email": "dana@acme.test", "email_verified": false, "identity_provider": provider });

    // Unvouched, an unverified email is refused before the policy acts, through the connection or not.
    w.as_with("dana-sso", unverified(CONNECTION))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        *policy.refused.lock().unwrap(),
        [("dana@acme.test".to_owned(), Kind::EmailVerificationRequired)]
    );
    *policy.vouches.lock().unwrap() = true;
    w.as_with("dana-google", unverified("google"))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(users_named(&w, "dana-google").await, 0);

    policy.refused.lock().unwrap().clear();
    // Vouched: the user is written with a verified email and the policy's sign-in runs (here it joins Acme).
    w.as_with("dana-sso", unverified(CONNECTION))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let row = w
        .row(
            "SELECT id, email_verified FROM users WHERE subject = $1",
            "dana-sso",
        )
        .await;
    assert!(row.get::<bool, _>("email_verified"));
    assert!(
        policy
            .signed_in
            .lock()
            .unwrap()
            .contains(&row.get::<Uuid, _>("id"))
    );
    assert_eq!(
        role_of(&w, org, "dana-sso").await.as_deref(),
        Some("member")
    );
    assert!(policy.refused.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_policy_hears_of_a_known_user_who_is_refused_and_never_of_a_suspended_account() {
    let (w, policy) = world().await;
    let claims = |verified: bool, provider: &str| json!({ "email": "gina@acme.test", "email_verified": verified, "identity_provider": provider });
    w.as_with("gina", claims(true, "google"))
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);
    assert!(policy.refused.lock().unwrap().is_empty());

    // Her issuer takes the verification back: refused, though she has a user.
    let r = w
        .as_with("gina", claims(false, "google"))
        .get("/v1/orgs")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        "urn:locksmith:problem:email-verification-required"
    );
    assert_eq!(users_named(&w, "gina").await, 1);
    assert_eq!(
        *policy.refused.lock().unwrap(),
        [("gina@acme.test".to_owned(), Kind::EmailVerificationRequired)]
    );
    policy.refused.lock().unwrap().clear();

    // Suspended: the same answer to a way in she has and to a new one, and the policy hears of neither.
    w.exec(
        "UPDATE users SET suspended_at = now() WHERE subject = 'gina'",
        &[],
    )
    .await;
    for (subject, provider) in [("gina", "google"), ("gina-github", "github")] {
        let r = w
            .as_with(subject, claims(true, provider))
            .get("/v1/orgs")
            .await
            .expect(StatusCode::FORBIDDEN);
        assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");
    }
    assert!(policy.refused.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_sign_in_that_only_tests_a_connection_signs_nobody_in() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    *policy.jit.lock().unwrap() = true;
    *policy.draft.lock().unwrap() = true;

    let claims = json!({ "email": "tess@acme.test", "email_verified": true, "identity_provider": CONNECTION });
    let tester = || w.as_with("tess", claims.clone());
    for path in ["/v1/me", "/v1/orgs"] {
        let r = tester().get(path).await.expect(StatusCode::FORBIDDEN);
        assert_eq!(r.body["type"], "urn:locksmith:problem:sign-in-test");
    }
    assert_eq!(users_named(&w, "tess").await, 0);
    assert!(policy.signed_in.lock().unwrap().is_empty());
    assert!(policy.refused.lock().unwrap().is_empty());

    // In use: the same identity gets in.
    *policy.draft.lock().unwrap() = false;
    tester().get("/v1/me").await.expect(StatusCode::OK);
    assert_eq!(role_of(&w, org, "tess").await.as_deref(), Some("member"));
}

#[tokio::test]
async fn an_invite_is_taken_with_an_email_the_policy_vouches_for() {
    let (w, policy) = world().await;
    let (_, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    *policy.vouches.lock().unwrap() = true;
    let invite = w
        .as_("alice")
        .org(org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "erin@acme.test", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let token = invite.body["token"].as_str().unwrap().to_owned();
    let sso = json!({ "email": "erin@acme.test", "email_verified": false, "identity_provider": CONNECTION });
    w.as_with("erin-sso", sso)
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(role_of(&w, org, "erin-sso").await.as_deref(), Some("admin"));
}

#[tokio::test]
async fn a_workspace_closed_to_the_callers_network_refuses_it_and_leaves_their_others_open() {
    let (w, policy) = world().await;
    let alice = w.person("alice").await;
    let (acme, org) = acme(&w).await;
    *policy.owner.lock().unwrap() = Some(org);
    *policy.only_from.lock().unwrap() = Some("203.0.113.7".parse().unwrap());
    let from = |ip: &str| w.as_("alice").header("x-forwarded-for", ip);

    from("203.0.113.7")
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // Another address, one the caller wrote before the proxy's, and none at all.
    for ip in ["198.51.100.9", "203.0.113.7, 198.51.100.9"] {
        let r = from(ip)
            .org(org)
            .get("/v1/orgs/current")
            .await
            .expect(StatusCode::FORBIDDEN);
        assert_eq!(
            r.body["type"],
            json!("urn:locksmith:problem:network-not-allowed")
        );
        let detail = r.body["detail"].as_str().unwrap();
        assert!(detail.contains("198.51.100.9"), "{detail}");
    }
    let unknown = w.as_("alice").org(org).get("/v1/projects").await;
    assert_eq!(unknown.status, StatusCode::FORBIDDEN);
    from("198.51.100.9")
        .org(org)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::FORBIDDEN);

    // The list of their workspaces still answers, so they can open another one.
    let list = from("198.51.100.9")
        .org(org)
        .get("/v1/orgs")
        .await
        .expect(StatusCode::OK);
    let ids: Vec<&str> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&acme.as_str()) && ids.len() == 2, "{ids:?}");
    // So does an invite to another one, whatever workspace the request names.
    let bob = w.person("bob").await;
    let invite = w
        .as_("bob")
        .org(bob.org)
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "alice@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    from("198.51.100.9")
        .org(org)
        .post(
            "/v1/invites/accept",
            json!({ "token": invite.body["token"] }),
        )
        .await
        .expect(StatusCode::OK);
    from("198.51.100.9")
        .org(alice.org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn the_header_the_proxy_sets_names_the_caller() {
    let policy = Arc::new(Connection::default());
    let installed: Arc<dyn SignInPolicy> = policy.clone();
    let w = World::start_with(move |s| {
        s.with_sign_in_policy(installed)
            .with_client_ip_header(Some("true-client-ip".parse().unwrap()))
    })
    .await;
    let alice = w.person("alice").await;
    *policy.owner.lock().unwrap() = Some(alice.org);
    *policy.only_from.lock().unwrap() = Some("203.0.113.7".parse().unwrap());
    let from = |name: &str| {
        let call = w.as_("alice").org(alice.org);
        call.header(name, "203.0.113.7")
    };
    from("true-client-ip")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    from("x-forwarded-for")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}
