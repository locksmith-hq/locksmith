//! Approval before a secret changes: an environment that asks for it holds a new value, a rename and a delete until
//! another user decides. A held restore is in `version_restores.rs`, beside its gateway.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::entities;
use common::people::{Person, Reply, World};
use ls_control_plane::app::AppState;
use ls_control_plane::audit;
use ls_control_plane::auth::{OrgBinding, OrgRole};
use ls_control_plane::authz::roles::Held;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::notify::fanout;
use ls_control_plane::problem::ApiError;
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use ls_control_plane::seal_keys::{ProvisionedSealKey, SealKeyFuture, SealKeySource};
use ls_control_plane::secret_changes::{self, Closing};
use serde_json::{Value, json};
use uuid::Uuid;

struct FakeCore;

impl SealKeySource for FakeCore {
    fn provision(&self, _org_id: Uuid, _environment_id: Uuid) -> SealKeyFuture<'_> {
        Box::pin(async move {
            Ok(ProvisionedSealKey {
                key_id: Uuid::now_v7(),
                public_key: vec![7; 1216],
                wrapped_private_key: vec![8; 80],
                wrap_key_id: "gateway:v1".to_owned(),
                signature: vec![9; 64 + 3309],
                signing_key_id: "seal-sign:0102030405060708".to_owned(),
            })
        })
    }
}

/// Project roles from `project_members` rows given to a person directly; owners and admins are admins everywhere.
struct RowAccess;

impl ProjectAccessSource for RowAccess {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async move {
            if caller.user.is_none()
                || matches!(
                    caller.org_role,
                    None | Some(OrgRole::Owner | OrgRole::Admin)
                )
            {
                return Ok(ProjectScope {
                    everywhere: Some(ProjectRole::Admin),
                    projects: BTreeMap::new(),
                    only: None,
                });
            }
            let rows: Vec<(Uuid, String)> =
                sql::query_as("SELECT project_id, role FROM project_members WHERE user_id = $1")
                    .bind(caller.user)
                    .fetch_all(c)
                    .await?;
            let projects = rows
                .into_iter()
                .map(|(p, r)| {
                    let role = match r.as_str() {
                        "admin" => ProjectRole::Admin,
                        "developer" => ProjectRole::Developer,
                        _ => ProjectRole::Viewer,
                    };
                    (p, role)
                })
                .collect();
            Ok(ProjectScope {
                everywhere: None,
                projects,
                only: None,
            })
        })
    }
}

/// An A0-7 blob of `len` bytes: magic, format 1, the algorithm and a key id.
fn blob(alg: u8, key: Uuid, len: usize) -> String {
    let mut b = vec![0x4c, 0x53, 1, alg];
    b.extend_from_slice(key.as_bytes());
    b.resize(len, 0xab);
    B64.encode(b)
}

/// Alice owns the workspace, Bob is an admin, Carol a member who is a developer of the project, Dave a member who
/// administers it. The environment asks for approval.
struct Setup {
    w: World,
    state: AppState,
    org: Uuid,
    alice: Person,
    bob: Person,
    carol: Person,
    dave: Person,
    project: Uuid,
    env: Uuid,
    env_path: String,
}

impl Setup {
    /// The caller as the API binds them.
    fn as_org(&self, who: Person) -> OrgBinding {
        let role = if who.id == self.alice.id {
            OrgRole::Owner
        } else if who.id == self.bob.id {
            OrgRole::Admin
        } else {
            OrgRole::Member
        };
        OrgBinding {
            org_id: self.org,
            role: Some(role),
            member: Some(who.id),
            user: Some(who.id),
            dev: false,
            held: Held::NONE,
        }
    }

    fn call(&self, who: &str) -> common::people::Call<'_> {
        self.w.as_(who).org(self.org)
    }

    /// What a private build does once it has checked that `who` may decide.
    async fn decide(&self, who: Person, change: Uuid, approve: bool) -> Result<(), StatusCode> {
        let org = self.as_org(who);
        let done = if approve {
            secret_changes::approve(&self.state, org, change, "fine").await
        } else {
            self.close(org, change, Closing::Denied { note: "no" })
                .await
        };
        done.map_err(|e| e.into_response().status())
    }

    async fn close(
        &self,
        org: OrgBinding,
        change: Uuid,
        closing: Closing<'static>,
    ) -> Result<(), ApiError> {
        let work = self.state.db().with_org(org, move |c| {
            Box::pin(async move { secret_changes::close_open(c, &org, change, closing).await })
        });
        work.await
    }

    async fn setting(&self, on: bool) {
        let mut c = self.w.pg.admin().await;
        sql::query("UPDATE environments SET require_approval = $2 WHERE id = $1")
            .bind(self.env)
            .bind(on)
            .execute(&mut c)
            .await
            .unwrap();
    }

    fn path(&self, secret: Uuid) -> String {
        format!("{}/secrets/{secret}", self.env_path)
    }

    async fn save(&self, who: &str, secret: Uuid, version: i32) -> Reply {
        self.save_as(who, secret, version, None).await
    }

    /// A write its client names, or not.
    async fn save_as(&self, who: &str, secret: Uuid, version: i32, name: Option<&str>) -> Reply {
        let k = self
            .call(who)
            .get(&format!("{}/seal-key", self.env_path))
            .await
            .expect(StatusCode::OK)
            .body;
        let key = ls_control_plane::public_id::from_ref(k["key_ref"].as_str().unwrap()).unwrap();
        let body = json!({
            "version": version,
            "key_ref": k["key_ref"],
            "ciphertext": blob(1, Uuid::now_v7(), 72),
            "wrapped_dek": blob(4, key, 1188),
            "client_ref": name,
        });
        self.call(who)
            .post(&format!("{}/sealed-versions", self.path(secret)), body)
            .await
    }

    /// The change a refused write was kept as.
    async fn held(&self, r: Reply) -> Uuid {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert!(
            r.body["type"]
                .as_str()
                .unwrap()
                .ends_with("approval-required"),
            "{}",
            r.body
        );
        let id = r.body["change_id"].as_str().unwrap();
        self.w.internal_id(id).await
    }

    async fn versions(&self, secret: Uuid) -> i64 {
        let mut c = self.w.pg.admin().await;
        sql::query_scalar("SELECT count(*) FROM secret_versions WHERE secret_id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap()
    }

    /// `(state, the row still has a sealed value)`.
    async fn stored(&self, change: Uuid) -> (String, bool) {
        let mut c = self.w.pg.admin().await;
        sql::query_as(
            "SELECT state, num_nonnulls(ciphertext, wrapped_dek, key_id) > 0 FROM secret_changes WHERE id = $1",
        )
        .bind(change)
        .fetch_one(&mut c)
        .await
        .unwrap()
    }

    async fn secret(&self, name: &str) -> Uuid {
        self.w.pg.make(self.org).await.secret(self.env, name).await
    }

    async fn valued_secret(&self, name: &str) -> Uuid {
        let secret = self.secret(name).await;
        self.w.pg.make(self.org).await.version(secret, 1).await;
        secret
    }

    async fn kinds(&self) -> Vec<String> {
        self.w
            .ledger(self.org)
            .await
            .into_iter()
            .map(|e| e.0)
            .collect()
    }
}

async fn setup() -> Setup {
    let mut state = None;
    let w = World::start_with(|s| {
        let s = s
            .with_seal_keys(Arc::new(FakeCore))
            .with_project_access(Arc::new(RowAccess));
        state = Some(s.clone());
        s
    })
    .await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    let dave = w.person("dave").await;
    let org = alice.org;
    w.plant(org, bob.id, "admin").await;
    w.plant(org, carol.id, "member").await;
    w.plant(org, dave.id, "member").await;
    let mut m = w.pg.make(org).await;
    let entities::Place { project, env } = m.place("p", "e").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         VALUES ($1, $2, $3, 'developer'), ($1, $2, $4, 'admin')",
        &[org, project, carol.id, dave.id],
    )
    .await;
    let s = Setup {
        w,
        state: state.unwrap(),
        org,
        alice,
        bob,
        carol,
        dave,
        project,
        env,
        env_path: format!("/v1/projects/{project}/environments/{env}"),
    };
    s.setting(true).await;
    s
}

#[tokio::test]
async fn a_new_value_waits_until_another_user_approves_it() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    assert_eq!(s.versions(secret).await, 0, "nothing is live yet");
    assert_eq!(s.stored(change).await, ("open".to_owned(), true));

    s.decide(s.dave, change, true).await.unwrap();
    assert_eq!(s.versions(secret).await, 1);
    assert_eq!(s.stored(change).await, ("approved".to_owned(), false));
    assert_eq!(
        s.decide(s.bob, change, true).await.unwrap_err(),
        StatusCode::CONFLICT
    );

    let ledger = s.w.ledger(s.org).await;
    let actor_of = |kind: &str| ledger.iter().find(|e| e.0 == kind).unwrap().1.clone();
    assert!(actor_of("secret.change_requested").contains(&s.carol.id.to_string()));
    assert!(actor_of("secret.change_decided").contains(&s.dave.id.to_string()));
    assert!(
        actor_of("secret.version_created").contains(&s.carol.id.to_string()),
        "the change is made in the name of the user who asked"
    );
}

#[tokio::test]
async fn a_named_write_that_waits_is_asked_for_once_and_tells_what_became_of_it() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let became = async |name: &str| {
        let path = format!("{}/writes/{name}", s.path(secret));
        let r = s.call("carol").get(&path).await.expect(StatusCode::OK);
        (r.body["state"].as_str().unwrap().to_owned(), r.body)
    };
    let first = s.save_as("carol", secret, 1, Some("a")).await;
    let shown = first.body["change_id"].clone();
    let change = s.held(first).await;
    assert_eq!(
        s.held(s.save_as("carol", secret, 1, Some("a")).await).await,
        change,
        "a repeat finds the change that waits instead of asking again"
    );
    let (state, body) = became("a").await;
    assert_eq!(state, "waiting_for_approval");
    assert_eq!(body["change_id"], shown);
    // Another user's write under the same name is theirs, not a repeat.
    s.save_as("dave", secret, 1, Some("a"))
        .await
        .expect(StatusCode::CONFLICT);

    s.decide(s.dave, change, false).await.unwrap();
    assert_eq!(became("a").await.0, "not_applied");
    // A denied one may be asked for again, and once approved the name belongs to the version.
    let again = s.held(s.save_as("carol", secret, 1, Some("a")).await).await;
    assert_ne!(again, change);
    s.decide(s.dave, again, true).await.unwrap();
    let (state, body) = became("a").await;
    assert_eq!((state.as_str(), &body["version"]), ("saved", &json!(1)));
    s.save_as("carol", secret, 2, Some("a"))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.versions(secret).await, 1);
}

#[tokio::test]
async fn a_named_write_is_no_longer_stuck_once_approval_is_turned_off() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save_as("carol", secret, 1, Some("a")).await).await;
    s.setting(false).await;
    let became = async || {
        let path = format!("{}/writes/a", s.path(secret));
        s.call("carol").get(&path).await.expect(StatusCode::OK).body["state"].clone()
    };
    assert_eq!(became().await, "not_applied");
    s.save_as("carol", secret, 1, Some("a"))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(became().await, "saved");
    // Approving the old change now applies nothing over it.
    assert_eq!(
        s.decide(s.dave, change, true).await.unwrap_err(),
        StatusCode::CONFLICT
    );
    assert_eq!(s.versions(secret).await, 1);
}

#[tokio::test]
async fn a_change_taken_back_changes_nothing() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("alice", secret, 1).await).await;
    s.close(s.as_org(s.alice), change, Closing::Withdrawn)
        .await
        .unwrap();
    assert_eq!(s.stored(change).await, ("withdrawn".to_owned(), false));
    assert_eq!(s.versions(secret).await, 0);
}

#[tokio::test]
async fn a_denied_change_changes_nothing() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    s.decide(s.bob, change, false).await.unwrap();
    assert_eq!(s.stored(change).await, ("denied".to_owned(), false));
    assert_eq!(s.versions(secret).await, 0);
}

#[tokio::test]
async fn a_secret_has_one_open_change() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let first = s.held(s.save("carol", secret, 1).await).await;
    // Another user's change has to be decided first, and the answer says whose it is.
    let r = s.save("dave", secret, 1).await.expect(StatusCode::CONFLICT);
    assert!(r.text.contains("carol@acme.test"), "{}", r.text);
    // Their own newer change replaces it.
    let second = s.held(s.save("carol", secret, 1).await).await;
    assert_eq!(s.stored(first).await, ("withdrawn".to_owned(), false));
    assert_eq!(s.stored(second).await, ("open".to_owned(), true));
}

#[tokio::test]
async fn a_rename_and_a_delete_wait_and_a_description_does_not() {
    let s = setup().await;
    let secret = s.valued_secret("OLD").await;
    let path = s.path(secret);
    s.call("carol")
        .patch(&path, json!({ "description": "d" }))
        .await
        .expect(StatusCode::OK);

    let rename = s
        .held(s.call("dave").patch(&path, json!({ "name": "NEW" })).await)
        .await;
    assert_eq!(s.w.count("secrets", s.org, "name = 'NEW'").await, 0);
    s.decide(s.bob, rename, true).await.unwrap();
    assert_eq!(
        s.w.count("secrets", s.org, "name = 'NEW' AND description = 'd'")
            .await,
        1
    );

    let delete = s.held(s.call("dave").delete(&path).await).await;
    assert_eq!(s.w.count("secrets", s.org, "true").await, 1);
    s.decide(s.bob, delete, true).await.unwrap();
    assert_eq!(s.stored(delete).await.0, "approved");
    assert_eq!(s.w.count("secrets", s.org, "true").await, 0);
    assert!(s.kinds().await.contains(&"secret.deleted".to_owned()));

    // A name that never had a value goes at once.
    let empty = s.secret("EMPTY").await;
    s.call("dave")
        .delete(&s.path(empty))
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn deleting_a_never_valued_secret_closes_its_open_change() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    s.call("dave")
        .delete(&s.path(secret))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(s.stored(change).await, ("outdated".to_owned(), false));
}

#[tokio::test]
async fn an_overtaken_or_late_change_is_not_applied() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    s.w.pg.make(s.org).await.version(secret, 1).await;
    assert_eq!(
        s.decide(s.bob, change, true).await.unwrap_err(),
        StatusCode::CONFLICT
    );
    assert_eq!(s.stored(change).await, ("outdated".to_owned(), false));
    assert_eq!(s.versions(secret).await, 1);

    let late = s.held(s.save("carol", secret, 2).await).await;
    s.w.exec(
        "UPDATE secret_changes SET expires_at = now() - interval '1 minute' WHERE id = $1",
        &[late],
    )
    .await;
    assert_eq!(
        s.decide(s.bob, late, true).await.unwrap_err(),
        StatusCode::CONFLICT
    );
    let db = s.w.pg.app_db(Default::default());
    fanout::run_org(&db, s.org, true).await;
    assert_eq!(s.stored(late).await, ("expired".to_owned(), false));
}

#[tokio::test]
async fn a_change_of_a_user_who_lost_access_is_not_applied() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    s.w.exec(
        "DELETE FROM project_members WHERE org_id = $1 AND user_id = $2",
        &[s.org, s.carol.id],
    )
    .await;
    assert_eq!(
        s.decide(s.bob, change, true).await.unwrap_err(),
        StatusCode::CONFLICT
    );
    assert_eq!(s.versions(secret).await, 0);
    // It still waits, and can be denied.
    s.decide(s.bob, change, false).await.unwrap();
    assert_eq!(s.stored(change).await.0, "denied");
}

/// A service account's change waits like a user's, is made in the account's name, and only while it may still make it.
#[tokio::test]
async fn a_service_accounts_change_waits_for_a_user_and_is_made_in_its_name() {
    let s = setup().await;
    let alice = || s.w.as_with("alice", json!({ "sid": "alice" })).org(s.org);
    let made = alice()
        .post("/v1/service-accounts", json!({ "name": "deploy" }))
        .await
        .expect(StatusCode::CREATED);
    let public = made.body["id"].as_str().unwrap();
    let account = s.w.internal_id(public).await;
    let at = format!("/v1/service-accounts/{public}");
    let give = async |level: &str| {
        let access = json!({ "access": { "secrets": level }, "project_ids": [s.project] });
        alice()
            .put(&format!("{at}/access"), access)
            .await
            .expect(StatusCode::OK);
    };
    give("change").await;
    let key = alice()
        .post(&format!("{at}/api-keys"), json!({ "name": "ci" }))
        .await
        .expect(StatusCode::CREATED);
    let bearer = format!("Bearer {}", key.body["key"].as_str().unwrap());
    let call = || s.w.anonymous().header("authorization", &bearer);

    let secret = s.valued_secret("OLD").await;
    let rename = async |name: &str| {
        let r = call().patch(&s.path(secret), json!({ "name": name })).await;
        s.held(r).await
    };
    let first = rename("FIRST").await;
    // Its newer change takes the place of its open one, and a user's does not.
    let change = rename("NEW").await;
    assert_eq!(s.stored(first).await.0, "withdrawn");
    let r = s
        .call("carol")
        .patch(&s.path(secret), json!({ "name": "MINE" }))
        .await
        .expect(StatusCode::CONFLICT);
    assert!(r.text.contains("a service account"), "{}", r.text);

    // Approving gives it nothing it lost.
    give("view").await;
    assert_eq!(
        s.decide(s.bob, change, true).await,
        Err(StatusCode::CONFLICT)
    );
    give("change").await;
    alice()
        .put(&format!("{at}/pause"), Value::Null)
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        s.decide(s.bob, change, true).await,
        Err(StatusCode::CONFLICT)
    );
    alice()
        .delete(&format!("{at}/pause"))
        .await
        .expect(StatusCode::OK);
    s.decide(s.bob, change, true).await.unwrap();
    let now = call().get(&s.path(secret)).await.expect(StatusCode::OK);
    assert_eq!(now.body["name"], "NEW");

    // It may delete only as a user may, and that too is in its name.
    let change = {
        let r = call().delete(&s.path(secret)).await;
        s.held(r).await
    };
    s.decide(s.alice, change, true).await.unwrap();
    let ledger = s.w.ledger(s.org).await;
    for kind in ["secret.change_requested", "secret.deleted"] {
        let event = ledger.iter().rfind(|e| e.0 == kind).expect(kind);
        assert!(
            event.1.contains(&account.to_string()),
            "{kind}: {}",
            event.1
        );
    }
}

/// Approval may be turned off while a change waits, and then the secret changes directly.
#[tokio::test]
async fn an_old_delete_or_rename_does_not_undo_what_came_after() {
    let s = setup().await;
    let secret = s.valued_secret("OLD").await;
    let path = s.path(secret);
    let outdated = async |change: Uuid| {
        assert_eq!(
            s.decide(s.bob, change, true).await.unwrap_err(),
            StatusCode::CONFLICT
        );
        assert_eq!(s.stored(change).await.0, "outdated");
    };

    // Another version came: the delete was asked for without it.
    let delete = s.held(s.call("dave").delete(&path).await).await;
    s.setting(false).await;
    s.save("carol", secret, 2).await.expect(StatusCode::CREATED);
    outdated(delete).await;
    assert_eq!(s.versions(secret).await, 2);

    // Another name came. A rename that waits outlives a new version.
    s.setting(true).await;
    let rename = async |to: &str| s.call("dave").patch(&path, json!({ "name": to })).await;
    let kept = s.held(rename("KEPT").await).await;
    s.setting(false).await;
    s.save("carol", secret, 3).await.expect(StatusCode::CREATED);
    s.decide(s.bob, kept, true).await.unwrap();
    s.setting(true).await;
    let late = s.held(rename("LATE").await).await;
    s.setting(false).await;
    rename("DIRECT").await.expect(StatusCode::OK);
    outdated(late).await;
    assert_eq!(s.w.count("secrets", s.org, "name = 'DIRECT'").await, 1);
}

#[tokio::test]
async fn the_environment_and_its_project_are_not_deleted_around_it() {
    let s = setup().await;
    s.call("alice")
        .delete(&s.env_path)
        .await
        .expect(StatusCode::CONFLICT);
    s.call("alice")
        .delete(&format!("/v1/projects/{}", s.project))
        .await
        .expect(StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_owner_turns_it_off_and_this_build_does_not_turn_it_on() {
    let s = setup().await;
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    // A project's admin is not enough: they would switch off the check on themselves.
    s.call("dave")
        .patch(&s.env_path, json!({ "require_approval": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    let env = s
        .call("alice")
        .patch(&s.env_path, json!({ "require_approval": false }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(env["require_approval"], Value::Bool(false));
    assert!(s.kinds().await.contains(&"environment.changed".to_owned()));
    let r = s
        .call("alice")
        .patch(&s.env_path, json!({ "require_approval": true }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert!(r.text.contains("plan-feature"), "{}", r.text);
    // What waited is still decided.
    s.decide(s.bob, change, true).await.unwrap();
    assert_eq!(s.versions(secret).await, 1);
    // Writes go straight through again.
    s.save("carol", secret, 2).await.expect(StatusCode::CREATED);
}

#[tokio::test]
async fn those_who_decide_are_told_and_the_one_who_asked_hears_the_answer() {
    let s = setup().await;
    let db = s.w.pg.app_db(Default::default());
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    fanout::run_org(&db, s.org, true).await;
    let told = async |who: &str, kind: &str| {
        let page = s
            .call(who)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body;
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == kind)
            .cloned()
    };
    for who in ["alice", "bob", "dave"] {
        let n = told(who, "secret.change_requested")
            .await
            .expect(who)
            .to_string();
        assert!(n.contains("API_KEY") && n.contains("/approvals"), "{n}");
    }
    assert!(told("carol", "secret.change_requested").await.is_none());
    s.decide(s.bob, change, false).await.unwrap();
    fanout::run_org(&db, s.org, true).await;
    let n = told("carol", "secret.change_decided")
        .await
        .unwrap()
        .to_string();
    assert!(n.contains("denied your change to e / API_KEY"), "{n}");
    assert!(told("dave", "secret.change_decided").await.is_none());
}

#[tokio::test]
async fn a_policy_says_who_is_told_of_a_change_and_a_bypass_reaches_owners_too() {
    let s = setup().await;
    let db = s.w.pg.app_db(Default::default());
    let secret = s.secret("API_KEY").await;
    let change = s.held(s.save("carol", secret, 1).await).await;
    // As a build with approval policies does: dave alone approves, so the owner and admin are not asked.
    let mut c = s.w.pg.admin().await;
    sql::query(
        "CREATE OR REPLACE FUNCTION secret_change_by_policy(change uuid) RETURNS boolean LANGUAGE sql STABLE \
         AS $f$ SELECT true $f$",
    )
    .execute(&mut c)
    .await
    .unwrap();
    let told = async |who: &str, kind: &str| {
        let r = s.call(who).get("/v1/notifications").await;
        let items = r.expect(StatusCode::OK).body["items"].clone();
        let items = items.as_array().unwrap().iter();
        items.filter(|i| i["kind"] == kind).count()
    };
    fanout::run_org(&db, s.org, true).await;
    let asked = "secret.change_requested";
    assert_eq!(
        (told("dave", asked).await, told("alice", asked).await),
        (1, 0)
    );

    let code = ls_audit::event::Code::new;
    let who = s.as_org(s.carol).actor();
    let events = [
        audit::secret_change_approval_given(
            who,
            secret,
            change,
            code("value"),
            code("more_needed"),
        ),
        audit::secret_change_approval_given(who, secret, change, code("value"), code("next_step")),
        audit::secret_change_bypassed(who, secret, change, code("value")),
    ];
    let org = s.org;
    db.with_org(s.as_org(s.carol), move |c| {
        Box::pin(async move {
            for event in &events {
                audit::append(&mut *c, org, event).await?;
            }
            Ok::<_, ApiError>(())
        })
    })
    .await
    .unwrap();
    fanout::run_org(&db, s.org, true).await;
    // Only the end of a step asks somebody else.
    let next = "secret.change_approval_given";
    assert_eq!(
        (told("dave", next).await, told("alice", next).await),
        (1, 0)
    );
    let bypassed = "secret.change_bypassed";
    for (who, times) in [("alice", 1), ("bob", 1), ("dave", 1), ("carol", 0)] {
        assert_eq!(told(who, bypassed).await, times, "{who}");
    }
}
