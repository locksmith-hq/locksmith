//! Deleting an account or a workspace, undoing it, and erasing what nobody brought back (migration 0190), against a
//! real Postgres as the app role.

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::{Person, World};
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::db::{Database, sql};
use ls_control_plane::erasure::{NotRemoved, Pass, SignIn, SignInRemover, run_all};
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use ls_control_plane::sign_in_policy::{PolicyFuture, SignInPolicy};
use serde_json::{Value, json};
use sqlx_core::sql_str::AssertSqlSafe;
use uuid::Uuid;

const DELETION: &str = "/v1/me/deletion";

/// Mail, removed sign-ins, and the state the runner needs.
#[derive(Default)]
struct Outside {
    mail: Mutex<Vec<OutboundMail>>,
    removed: Mutex<Vec<SignIn>>,
    refuse: Mutex<bool>,
}

impl Outside {
    /// `(to, subject)` of what was sent since the last look.
    fn mail(&self) -> Vec<(String, String)> {
        std::mem::take(&mut *self.mail.lock().unwrap())
            .into_iter()
            .map(|m| (m.to, m.subject))
            .collect()
    }
}

struct Post(Arc<Outside>);

impl Mailer for Post {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.mail.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

impl SignInRemover for Outside {
    fn remove<'a>(
        &'a self,
        sign_in: &'a SignIn,
    ) -> Pin<Box<dyn Future<Output = Result<(), NotRemoved>> + Send + 'a>> {
        Box::pin(async move {
            if *self.refuse.lock().unwrap() {
                return Err(NotRemoved { reason: "down" });
            }
            self.removed.lock().unwrap().push(sign_in.clone());
            Ok(())
        })
    }
}

/// The company of anyone whose address starts with `managed`.
struct Company;

impl SignInPolicy for Company {
    fn manages_account<'a>(&'a self, db: &'a Database, user_id: Uuid) -> PolicyFuture<'a, bool> {
        Box::pin(async move {
            db.with_account(user_id, move |c| {
                Box::pin(async move {
                    Ok(
                        sql::query_scalar("SELECT email LIKE 'managed%' FROM users WHERE id = $1")
                            .bind(user_id)
                            .fetch_one(c)
                            .await?,
                    )
                })
            })
            .await
        })
    }
}

async fn world() -> (World, AppState, Arc<Outside>) {
    world_with(|s| s).await
}

async fn world_with(
    configure: impl FnOnce(AppState) -> AppState,
) -> (World, AppState, Arc<Outside>) {
    let outside = Arc::new(Outside::default());
    let mut kept = None;
    let w = World::start_with(|s| {
        let s = configure(
            s.with_sign_in_remover(outside.clone())
                .with_sign_in_policy(Arc::new(Company)),
        );
        // The runner sends mail; the routes do not, so that they need no code.
        kept = Some(
            s.clone()
                .with_mailer(Arc::new(Post(outside.clone())))
                .with_agent_oauth(AgentOAuth::new("https://console.example.test", None)),
        );
        s
    })
    .await;
    (w, kept.unwrap(), outside)
}

async fn delete_account(w: &World, who: &str) -> common::people::Reply {
    w.as_(who)
        .post(DELETION, json!({ "confirm": format!("{who}@acme.test") }))
        .await
}

/// `alice` owns a team with `others`, beside the workspace she signed up with.
async fn team(w: &World, others: &[(Uuid, &str)]) -> Uuid {
    let r = w
        .as_("alice")
        .post("/v1/orgs", json!({ "name": "Team" }))
        .await
        .expect(StatusCode::CREATED);
    let team = w.internal_id(r.body["id"].as_str().unwrap()).await;
    for (user, role) in others {
        w.plant(team, *user, role).await;
    }
    team
}

fn outcomes(body: &Value) -> Vec<(String, String)> {
    let mut all: Vec<_> = body["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            let text = |k: &str| w[k].as_str().unwrap().to_owned();
            (text("name"), text("outcome"))
        })
        .collect();
    all.sort();
    all
}

/// Moves the deletion of the user and of every deleted workspace `days` into the past.
async fn days_pass(w: &World, days: i32) {
    let mut c = w.pg.admin().await;
    for q in [
        "UPDATE orgs SET deleted_at = deleted_at - make_interval(days => $1), \
                         erase_after = erase_after - make_interval(days => $1) WHERE deleted_at IS NOT NULL",
        "UPDATE users SET deletion_requested_at = deletion_requested_at - make_interval(days => $1), \
                          erase_after = erase_after - make_interval(days => $1) WHERE erase_after IS NOT NULL",
    ] {
        sql::query(q).bind(days).execute(&mut c).await.unwrap();
    }
}

async fn kinds(w: &World, org: Uuid) -> Vec<String> {
    w.ledger(org).await.into_iter().map(|e| e.0).collect()
}

#[tokio::test]
async fn the_last_owner_of_a_shared_workspace_is_refused_until_there_is_another() {
    let (w, ..) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    let team = team(&w, &[(bob.id, "admin")]).await;

    let seen = w.as_("alice").get(DELETION).await.expect(StatusCode::OK);
    assert!(seen.body["erase_after"].is_null());
    let states: Vec<_> = outcomes(&seen.body).into_iter().map(|o| o.1).collect();
    assert!(states.contains(&"needs_owner".to_owned()), "{states:?}");
    assert!(states.contains(&"deleted".to_owned()), "{states:?}");

    let refused = delete_account(&w, "alice")
        .await
        .expect(StatusCode::CONFLICT);
    assert!(refused.body["detail"].as_str().unwrap().contains("Team"));
    // Nothing changed, in any workspace.
    w.as_("alice")
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(w.role_of(team, alice.id).await.as_deref(), Some("owner"));
    assert_eq!(kinds(&w, alice.org).await, ["org.created"]);
    // The admin was not made an owner for her.
    assert_eq!(w.role_of(team, bob.id).await.as_deref(), Some("admin"));

    w.plant(team, bob.id, "owner").await;
    delete_account(&w, "alice").await.expect(StatusCode::OK);
    assert_eq!(w.role_of(team, alice.id).await, None);
    assert_eq!(w.role_of(team, bob.id).await.as_deref(), Some("owner"));
}

#[tokio::test]
async fn deleting_an_account_ends_its_access_at_once_and_an_undo_brings_it_back() {
    let (w, ..) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    let team = team(&w, &[(bob.id, "owner")]).await;
    let mut shared = w.pg.make(team).await;
    shared.user_agent("hers", alice.id).await;
    shared.user_agent("his", bob.id).await;
    let mut own = w.pg.make(alice.org).await;
    let env = own.place("shop", "dev").await.env;
    own.secret(env, "PAY_KEY").await;
    own.user_agent("laptop", alice.id).await;
    let her_app = w
        .row(
            "INSERT INTO mcp_clients (org_id, layer, principal, client_id) \
             SELECT m.org_id, 'hub', u.issuer || '|' || u.subject, 'app' FROM users u \
               JOIN memberships m ON m.user_id = u.id JOIN orgs o ON o.id = m.org_id \
              WHERE u.subject = $1 AND o.name = 'Team' RETURNING id",
            "alice",
        )
        .await;
    let her_app: Uuid = sql::Row::get(&her_app, "id");

    // A wrong address changes nothing.
    w.as_("alice")
        .post(DELETION, json!({ "confirm": "bob@acme.test" }))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let done = delete_account(&w, "alice").await.expect(StatusCode::OK);
    assert!(done.body["erase_after"].is_string());

    // Refused everywhere, in words that say why.
    for uri in ["/v1/me", "/v1/orgs/current", "/v1/orgs", "/v1/me/devices"] {
        let r = w.as_("alice").get(uri).await.expect(StatusCode::FORBIDDEN);
        assert_eq!(
            r.body["type"], "urn:locksmith:problem:account-deletion-pending",
            "{uri}"
        );
    }
    delete_account(&w, "alice")
        .await
        .expect(StatusCode::FORBIDDEN);
    // She left the shared workspace: only what was hers is gone from it.
    assert_eq!(w.role_of(team, alice.id).await, None);
    assert_eq!(w.count("agents", team, "true").await, 1);
    assert_eq!(w.count("agents", team, "name = 'his'").await, 1);
    let revoked = format!("id = '{her_app}' AND revoked_at IS NOT NULL");
    assert_eq!(w.count("mcp_clients", team, &revoked).await, 1);
    assert!(kinds(&w, team).await.contains(&"member.left".to_owned()));
    w.as_("bob")
        .org(team)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // Her own workspace is deleted with all it holds.
    assert_eq!(
        w.count("secrets", alice.org, "true").await,
        1,
        "kept for the undo"
    );
    assert_eq!(kinds(&w, alice.org).await, ["org.created", "org.deleted"]);

    // The two things she still can: see it, and undo it. Signing out works too.
    let seen = w.as_("alice").get(DELETION).await.expect(StatusCode::OK);
    assert_eq!(seen.body["erase_after"], done.body["erase_after"]);
    assert_eq!(seen.body["workspaces"], json!([]));
    w.as_("alice")
        .post("/v1/auth/sign-out", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    w.as_("alice")
        .delete(DELETION)
        .await
        .expect(StatusCode::NO_CONTENT);

    let back = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert!(back.body["id"].is_string());
    assert_eq!(w.count("secrets", alice.org, "true").await, 1);
    assert_eq!(w.count("agents", alice.org, "true").await, 1);
    // A membership does not come back.
    assert_eq!(w.role_of(team, alice.id).await, None);
    let log: Vec<_> = w.account_log(alice.id).await;
    let log: Vec<_> = log.iter().map(|e| e.0.as_str()).collect();
    assert!(
        log.contains(&"account.deletion_requested") && log.contains(&"account.deletion_cancelled")
    );
    w.as_("alice")
        .delete(DELETION)
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_account_its_company_manages_is_refused() {
    let (w, ..) = world().await;
    w.person("managed1").await;
    let seen = w.as_("managed1").get(DELETION).await.expect(StatusCode::OK);
    assert_eq!(seen.body["managed"], true);
    let r = delete_account(&w, "managed1")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:forbidden");
    w.as_("managed1").get("/v1/me").await.expect(StatusCode::OK);
}

#[tokio::test]
async fn a_deleted_workspace_is_restored_by_its_owners_only_and_only_in_time() {
    let (w, ..) = world().await;
    let (_alice, bob, carol) = (
        w.person("alice").await,
        w.person("bob").await,
        w.person("carol").await,
    );
    let team = team(&w, &[(bob.id, "owner"), (carol.id, "admin")]).await;
    let mut m = w.pg.make(team).await;
    let env = m.place("shop", "dev").await.env;
    m.secret(env, "PAY_KEY").await;
    let id = w.public_id("orgs", team).await;
    let restore = format!("/v1/orgs/{id}/restore");

    // Not deleted: nothing to restore.
    w.as_("alice")
        .post(&restore, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);
    // Secrets do not stop it.
    w.as_("alice")
        .org(team)
        .delete(&format!("/v1/orgs/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    for (who, listed) in [("alice", 1), ("bob", 1), ("carol", 0)] {
        let r = w
            .as_(who)
            .get("/v1/me/deleted-orgs")
            .await
            .expect(StatusCode::OK);
        assert_eq!(r.body["items"].as_array().unwrap().len(), listed, "{who}");
    }
    w.as_("carol")
        .post(&restore, json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);

    // Any owner, not only the one who deleted it. One who is deleting their account does not come back with it.
    delete_account(&w, "alice").await.expect(StatusCode::OK);
    w.as_("bob")
        .post(&restore, json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    w.as_("carol")
        .org(team)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(w.count("secrets", team, "true").await, 1);
    assert_eq!(w.count("memberships", team, "true").await, 2);
    assert!(kinds(&w, team).await.contains(&"org.restored".to_owned()));

    w.as_("bob")
        .org(team)
        .delete(&format!("/v1/orgs/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    days_pass(&w, 31).await;
    w.as_("bob")
        .post(&restore, json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    w.as_("alice")
        .delete(DELETION)
        .await
        .expect(StatusCode::CONFLICT);
}

/// Rows that name `org`, by table, but for the ledger's.
async fn left_of(w: &World, org: Uuid) -> Vec<(String, i64)> {
    let mut c = w.pg.admin().await;
    let tables: Vec<String> =
        sql::query_scalar("SELECT table_name FROM erasure_rules WHERE erase ORDER BY table_name")
            .fetch_all(&mut c)
            .await
            .unwrap();
    let mut left = Vec::new();
    for t in tables {
        let n: i64 = sql::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM {t} WHERE org_id = $1"
        )))
        .bind(org)
        .fetch_one(&mut c)
        .await
        .unwrap();
        if n > 0 {
            left.push((t, n));
        }
    }
    left
}

/// A workspace with something in most of its tables.
async fn fill(w: &World, who: Person) {
    let mut m = w.pg.make(who.org).await;
    let env = m.place("shop", "dev").await.env;
    let key = m.secret(env, "PAY_KEY").await;
    m.version(key, 1).await;
    let agent = m.user_agent("laptop", who.id).await;
    m.grant(agent, key).await;
    let gone = m.secret(env, "OLD_KEY").await;
    w.exec("DELETE FROM secrets WHERE id = $1", &[gone]).await;
}

#[tokio::test]
async fn what_nobody_brought_back_is_erased_and_the_ledger_stays() {
    let (w, state, outside) = world().await;
    let (alice, bob) = (w.person("alice").await, w.person("bob").await);
    let team = team(&w, &[(bob.id, "owner")]).await;
    w.pg.make(team).await.user_agent("hers", alice.id).await;
    fill(&w, alice).await;
    fill(&w, bob).await;
    let bobs = left_of(&w, bob.org).await;
    delete_account(&w, "alice").await.expect(StatusCode::OK);

    // Too early for anything, then a week left: one reminder, once.
    assert_eq!(run_all(&state).await, Pass::default());
    days_pass(&w, 24).await;
    let reminded = Pass {
        reminded: 1,
        ..Pass::default()
    };
    assert_eq!(run_all(&state).await, reminded);
    assert_eq!(outside.mail()[0].0, "alice@acme.test");
    assert_eq!(run_all(&state).await, Pass::default());
    assert!(!left_of(&w, alice.org).await.is_empty());

    days_pass(&w, 7).await;
    // The sign-in service is down: the account waits, so that nobody signs in to a new one with the old password.
    *outside.refuse.lock().unwrap() = true;
    let waits = Pass {
        workspaces: 1,
        failed: 1,
        ..Pass::default()
    };
    assert_eq!(run_all(&state).await, waits);
    assert_eq!(left_of(&w, alice.org).await, []);
    *outside.refuse.lock().unwrap() = false;
    let gone = Pass {
        accounts: 1,
        ..Pass::default()
    };
    assert_eq!(run_all(&state).await, gone);
    assert_eq!(outside.removed.lock().unwrap()[0].subject, "alice");
    let mail = outside.mail();
    assert_eq!(mail.len(), 1, "{mail:?}");
    assert_eq!(mail[0].0, "alice@acme.test");
    assert_eq!(run_all(&state).await, Pass::default());

    // Her ledger is whole and says what happened; nothing in the database has her address any more.
    let mut c = w.pg.admin().await;
    assert_eq!(
        kinds(&w, alice.org).await.last().map(String::as_str),
        Some("org.erased")
    );
    let traces: Vec<String> = sql::query_scalar(
        "SELECT 'users' FROM users WHERE id = $1 AND (email, display_name, avatar) IS DISTINCT FROM (NULL, NULL, NULL) \
         UNION ALL SELECT 'identities' FROM user_identities WHERE user_id = $1 \
         UNION ALL SELECT 'log' FROM account_events WHERE user_id = $1 \
         UNION ALL SELECT 'kept ' || table_name FROM deleted_rows WHERE row::text LIKE '%alice%' OR row::text LIKE '%' || $1 || '%'",
    )
    .bind(alice.id)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(traces, Vec::<String>::new());
    // Bob, and what he and she shared, are as they were.
    assert_eq!(left_of(&w, bob.org).await, bobs);
    w.as_("bob")
        .org(team)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // The same address can sign up again, as someone new.
    let again = w.person("alice").await;
    assert_ne!(again.id, alice.id);
}

#[tokio::test]
async fn the_database_refuses_to_erase_early_or_past_a_table_it_does_not_know() {
    let (w, state, _) = world().await;
    let alice = w.person("alice").await;
    fill(&w, alice).await;
    let db = state.db();
    let erase = async || {
        db.without_org(move |c| {
            Box::pin(async move {
                ls_control_plane::db::bind_org(c, alice.org).await?;
                sql::query_scalar::<_, i32>("SELECT erase_workspace(10)")
                    .fetch_one(c)
                    .await
            })
        })
        .await
    };
    let account = async || {
        db.with_account(alice.id, |c| {
            Box::pin(async move {
                sql::query_scalar::<_, bool>("SELECT erase_account()")
                    .fetch_one(c)
                    .await
            })
        })
        .await
    };
    // Live, then deleted but not for 30 days.
    erase().await.unwrap_err();
    account().await.unwrap_err();
    delete_account(&w, "alice").await.expect(StatusCode::OK);
    w.exec(
        "UPDATE orgs SET erase_after = now() WHERE id = $1",
        &[alice.org],
    )
    .await;
    w.exec(
        "UPDATE users SET erase_after = now() WHERE id = $1",
        &[alice.id],
    )
    .await;
    erase().await.unwrap_err();
    account().await.unwrap_err();

    days_pass(&w, 31).await;
    // The account waits for its workspace.
    assert!(!account().await.unwrap());
    let before = left_of(&w, alice.org).await;
    w.exec("CREATE TABLE paid_thing (org_id uuid)", &[]).await;
    let e = erase().await.unwrap_err().to_string();
    assert!(e.contains("no erasure rule for paid_thing"), "{e}");
    assert_eq!(left_of(&w, alice.org).await, before);
    w.exec("DROP TABLE paid_thing", &[]).await;
    assert!(erase().await.unwrap() > 0);
}

#[tokio::test]
async fn the_sign_in_is_removed_at_the_issuer_and_a_failure_there_is_not_taken_for_done() {
    use ls_control_plane::erasure::{SignIn, SignInRemover as _};
    use ls_control_plane::issuer_admin::{IssuerAdmin, IssuerAdminConfig};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let issuer = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/realms/acme/protocol/openid-connect/token"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "access_token": "admin-token" })),
        )
        .mount(&issuer)
        .await;
    for (subject, status) in [("here", 204), ("gone", 404), ("broken", 500)] {
        Mock::given(method("DELETE"))
            .and(path(format!("/admin/realms/acme/users/{subject}")))
            .and(header("authorization", "Bearer admin-token"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&issuer)
            .await;
    }
    let ours = "https://id.example.test/realms/acme";
    let admin = IssuerAdmin::new(
        &IssuerAdminConfig {
            url: issuer.uri(),
            realm: "acme".into(),
            client_id: "locksmith-api".into(),
            client_secret: "s3cret".into(),
        },
        ours,
    )
    .unwrap();
    let sign_in = |issuer: &str, subject: &str| SignIn {
        issuer: issuer.into(),
        subject: subject.into(),
    };
    assert_eq!(admin.remove(&sign_in(ours, "here")).await, Ok(()));
    assert_eq!(admin.remove(&sign_in(ours, "gone")).await, Ok(()));
    assert_eq!(
        admin
            .remove(&sign_in(ours, "broken"))
            .await
            .unwrap_err()
            .reason,
        "issuer_admin_delete_user"
    );
    // A company's own identity provider is not this server's to change: nothing is asked of it.
    let company = sign_in("https://login.company.test", "here");
    assert_eq!(admin.remove(&company).await, Ok(()));
}

/// A paid build can keep a workspace from being deleted, such as one others are linked to: neither its owner nor the
/// deletion of its last member's account removes it, and the owner reads why.
#[tokio::test]
async fn a_workspace_the_build_keeps_is_not_deleted() {
    let (w, ..) = world().await;
    w.person("alice").await;
    let team = team(&w, &[]).await;
    let id = w.public_id("orgs", team).await;
    let mut owner = w.pg.admin().await;
    sql::query("SET ROLE locksmith_owner")
        .execute(&mut owner)
        .await
        .unwrap();
    sql::query(
        "CREATE OR REPLACE FUNCTION workspace_deletion_blocked() RETURNS text \
         LANGUAGE sql STABLE AS $$ SELECT 'Unlink its linked workspaces first.'::text $$",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    drop(owner);
    let refused = w
        .as_("alice")
        .org(team)
        .delete(&format!("/v1/orgs/{id}"))
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(
        refused.body["detail"],
        "Unlink its linked workspaces first."
    );
    let preview = w
        .as_("alice")
        .get("/v1/me/deletion")
        .await
        .expect(StatusCode::OK);
    let kept = preview.body["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(kept["outcome"], "kept");
    assert_eq!(kept["reason"], "Unlink its linked workspaces first.");
    let refused = delete_account(&w, "alice")
        .await
        .expect(StatusCode::CONFLICT);
    let named = format!(
        "{}: Unlink its linked workspaces first.",
        kept["name"].as_str().unwrap()
    );
    let detail = refused.body["detail"].as_str().unwrap();
    assert!(detail.contains(&named), "{detail}");
    w.as_("alice")
        .org(team)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

/// Deleted by whoever runs the service, not by the user: the ledgers name the service.
#[tokio::test]
async fn a_service_deletes_an_account_and_brings_it_back() {
    const BY: ls_audit::Actor = ls_audit::Actor::Service(ls_audit::service::CONTROL_PLANE);
    let (w, state, _) = world().await;
    let (_, bob) = (w.person("alice").await, w.person("bob").await);
    let team = team(&w, &[(bob.id, "member")]).await;
    let user = bob.id;
    let done: Result<(), ls_control_plane::problem::ApiError> = state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move {
                ls_control_plane::account_deletion::schedule(c, user, None, BY).await?;
                Ok(())
            })
        })
        .await;
    done.unwrap();
    let by = |log: Vec<(String, String, Option<String>, String)>, kind: &str| {
        let found = log.into_iter().find(|e| e.0 == kind);
        found.unwrap_or_else(|| panic!("no {kind}")).1
    };
    let service = "service:control_plane";
    assert_eq!(w.role_of(team, user).await, None);
    assert_eq!(by(w.ledger(team).await, "member.removed"), service);
    assert_eq!(by(w.ledger(bob.org).await, "org.deleted"), service);

    let done: Result<(), ls_control_plane::problem::ApiError> = state
        .db()
        .with_account(user, move |c| {
            Box::pin(async move { ls_control_plane::account_deletion::undo(c, user, BY).await })
        })
        .await;
    done.unwrap();
    assert_eq!(by(w.ledger(bob.org).await, "org.restored"), service);
    w.as_("bob")
        .org(bob.org)
        .get("/v1/projects")
        .await
        .expect(StatusCode::OK);
}

/// A suspended user cannot sign in to undo it, so no email tells them to. The account is still erased in time.
#[tokio::test]
async fn a_suspended_account_is_erased_without_the_reminder() {
    let (w, state, outside) = world().await;
    let alice = w.person("alice").await;
    delete_account(&w, "alice").await.expect(StatusCode::OK);
    w.exec(
        "UPDATE users SET suspended_at = now() WHERE id = $1",
        &[alice.id],
    )
    .await;
    outside.mail();
    days_pass(&w, 24).await;
    assert_eq!(run_all(&state).await, Pass::default());
    assert_eq!(outside.mail(), []);
    days_pass(&w, 7).await;
    assert_eq!(run_all(&state).await.accounts, 1);
}
