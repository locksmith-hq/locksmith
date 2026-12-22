//! Team orgs: a signed-in person creates, lists, renames and deletes an org and sets its icon,
//! against a real Postgres with every migration applied, as the app role. Ported from the NestJS
//! API's `org-actions.test.ts` when the routes moved to Rust (decision AR-7).

mod common;

use axum::http::StatusCode;
use common::people::{Person, World};
use serde_json::{Value, json};
use uuid::Uuid;

/// Alice, bob, carol and dave signed in, each with a first workspace.
struct Cast {
    w: World,
    alice: Person,
    bob: Person,
    carol: Person,
    dave: Person,
}

async fn cast() -> Cast {
    let w = World::start().await;
    let (alice, bob, carol, dave) = (
        w.person("alice").await,
        w.person("bob").await,
        w.person("carol").await,
        w.person("dave").await,
    );
    Cast {
        w,
        alice,
        bob,
        carol,
        dave,
    }
}

impl Cast {
    async fn create(&self, who: &str, name: &str) -> Uuid {
        let r = self
            .w
            .as_(who)
            .post("/v1/orgs", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
        self.w.internal_id(r.body["id"].as_str().unwrap()).await
    }

    /// The org's public id.
    async fn pid(&self, org: Uuid) -> String {
        self.w.public_id("orgs", org).await
    }

    /// `/v1/orgs/<public id>`.
    async fn org_path(&self, org: Uuid) -> String {
        format!("/v1/orgs/{}", self.pid(org).await)
    }

    /// A team alice owns, with bob as admin and carol as member.
    async fn team(&self, name: &str) -> Uuid {
        let team = self.create("alice", name).await;
        self.w.plant(team, self.bob.id, "admin").await;
        self.w.plant(team, self.carol.id, "member").await;
        team
    }

    async fn mine(&self, who: &str) -> Vec<Value> {
        let r = self.w.as_(who).get("/v1/orgs").await.expect(StatusCode::OK);
        r.body["items"].as_array().unwrap().clone()
    }

    async fn mine_ids(&self, who: &str) -> Vec<String> {
        let items = self.mine(who).await;
        items
            .iter()
            .map(|o| o["id"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn name_of(&self, org: Uuid) -> String {
        use ls_control_plane::db::sql::Row as _;
        self.w
            .row(
                "SELECT name FROM orgs WHERE id = $1::uuid",
                &org.to_string(),
            )
            .await
            .get("name")
    }

    /// A project with an environment, an agent, an MCP client and an open invite: a used org,
    /// short of a secret. Returns the project and environment ids.
    async fn fill(&self, org: Uuid, inviter: Uuid) -> (Uuid, Uuid) {
        use ls_control_plane::db::sql::Row as _;
        let o = org.to_string();
        let project: Uuid = self
            .w
            .row(
                "INSERT INTO projects (org_id, name) VALUES ($1::uuid, 'p') RETURNING id",
                &o,
            )
            .await
            .get("id");
        self.w
            .exec(
                "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e')",
                &[org, project],
            )
            .await;
        let env: Uuid = self
            .w
            .row(
                "SELECT id FROM environments WHERE org_id = $1::uuid AND name = 'e'",
                &o,
            )
            .await
            .get("id");
        self.w
            .exec("INSERT INTO agents (org_id, name) VALUES ($1, 'a')", &[org])
            .await;
        self.w
            .exec(
                "INSERT INTO invites (org_id, email, role, token_hash, invited_by, expires_at) \
                 VALUES ($1, 'new@acme.test', 'member', sha256(uuidv7()::text::bytea), $2, now() + interval '1 day')",
                &[org, inviter],
            )
            .await;
        self.w
            .exec(
                "INSERT INTO mcp_clients (org_id, layer, client_id, principal) VALUES ($1, 'hub', 'c', 'p')",
                &[org],
            )
            .await;
        (project, env)
    }
}

fn org_event(kind: &str, user: Uuid, org: Uuid) -> (String, String, Option<String>, String) {
    (
        kind.to_owned(),
        format!("user:{user}"),
        Some(format!("org:{org}")),
        "{}".to_owned(),
    )
}

#[tokio::test]
async fn a_signed_in_person_creates_a_team_org_owns_it_lists_it_and_acts_in_it() {
    let c = cast().await;
    // The org header plays no part in a create, even one that names no org of the caller.
    let res =
        c.w.as_("alice")
            .org(c.dave.org)
            .post("/v1/orgs", json!({ "name": "Acme" }))
            .await
            .expect(StatusCode::CREATED);
    let pid = res.body["id"].as_str().unwrap().to_owned();
    let id: Uuid = c.w.internal_id(&pid).await;
    assert_eq!(res.headers["location"], c.org_path(id).await);
    let mut keys: Vec<_> = res.body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "created_at",
            "id",
            "name",
            "region",
            "seal_ref",
            "updated_at"
        ]
    );
    assert_eq!(c.w.count("memberships", id, "true").await, 1);
    let owner = format!("user_id = '{}' AND role = 'owner'", c.alice.id);
    assert_eq!(c.w.count("memberships", id, &owner).await, 1);
    assert!(
        c.mine("alice")
            .await
            .contains(&json!({ "id": pid, "name": "Acme", "role": "owner" }))
    );
    let current = c.w.as_("alice").org(id).get("/v1/orgs/current").await;
    assert_eq!(current.expect(StatusCode::OK).body, res.body);
    assert_eq!(
        c.w.ledger(id).await,
        [org_event("org.created", c.alice.id, id)]
    );
    // Nobody else sees or reaches it.
    assert_eq!(c.mine_ids("bob").await, [c.pid(c.bob.org).await]);
    let bob = c.w.as_("bob").org(id).get("/v1/orgs/current").await;
    bob.expect(StatusCode::NOT_FOUND);
    // The workspace sign-up made is an ordinary one (decision WA-2).
    let alice_org = c.pid(c.alice.org).await;
    assert!(
        c.mine("alice")
            .await
            .iter()
            .any(|o| { o["id"] == json!(alice_org) && o["role"] == json!("owner") })
    );
}

#[tokio::test]
async fn create_refuses_a_bad_token_an_unverified_email_and_a_bad_name_and_creates_nothing() {
    let c = cast().await;
    let orgs = || async {
        use ls_control_plane::db::sql::Row as _;
        let n: i64 =
            c.w.row("SELECT count(*) AS n FROM orgs WHERE $1 = ''", "")
                .await
                .get("n");
        n
    };
    let before = orgs().await;
    let bad =
        c.w.anonymous()
            .header("authorization", "Bearer NOT.A.TOKEN");
    bad.post("/v1/orgs", json!({ "name": "A" }))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let post = |who: &'static str, body: Value| c.w.as_(who).post("/v1/orgs", body);
    post("xavier", json!({ "name": "A" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    for body in [
        json!({}),
        json!({ "name": "  " }),
        json!({ "name": "A", "extra": 1 }),
    ] {
        post("alice", body).await.expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(orgs().await, before);
}

#[tokio::test]
async fn the_dev_auth_create_is_unchanged_no_token_no_member_no_ledger_event() {
    let c = cast().await;
    let res =
        c.w.anonymous()
            .post("/v1/orgs", json!({ "name": "Dev" }))
            .await
            .expect(StatusCode::CREATED);
    let pid = res.body["id"].as_str().unwrap().to_owned();
    let id: Uuid = c.w.internal_id(&pid).await;
    assert_eq!(res.headers["location"], c.org_path(id).await);
    assert_eq!(c.w.count("memberships", id, "true").await, 0);
    assert!(c.w.ledger(id).await.is_empty());
    let current = c.w.anonymous().dev(id).get("/v1/orgs/current").await;
    current.expect(StatusCode::OK);
    // The dev header names no person: it lists the bound org alone, as its owner.
    let list = c.w.anonymous().dev(id).get("/v1/orgs").await;
    assert_eq!(
        list.expect(StatusCode::OK).body,
        json!({ "items": [{ "id": pid, "name": "Dev", "role": "owner" }] })
    );
}

#[tokio::test]
async fn list_pages_by_org_id() {
    let c = cast().await;
    for name in ["One", "Two"] {
        c.create("alice", name).await;
    }
    let first = c.w.as_("alice").get("/v1/orgs?limit=2").await;
    let first = first.expect(StatusCode::OK).body;
    assert_eq!(first["items"].as_array().unwrap().len(), 2);
    let next = first["next"].as_str().expect("a second page");
    let second =
        c.w.as_("alice")
            .get(&format!("/v1/orgs?limit=2&cursor={next}"))
            .await;
    let second = second.expect(StatusCode::OK).body;
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert!(second.get("next").is_none());
    let bad = c.w.as_("alice").get("/v1/orgs?limit=0").await;
    bad.expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_owner_and_an_admin_rename_and_the_ledger_records_it_without_the_name() {
    let c = cast().await;
    let team = c.team("Team").await;
    let path = c.org_path(team).await;
    let before = c.w.as_("alice").org(team).get("/v1/orgs/current").await;
    let before = before.expect(StatusCode::OK).body;
    let res =
        c.w.as_("alice")
            .org(team)
            .patch(&path, json!({ "name": "Team Two" }))
            .await
            .expect(StatusCode::OK);
    assert_eq!(res.body["id"], json!(c.pid(team).await));
    assert_eq!(res.body["name"], "Team Two");
    assert_eq!(res.body["created_at"], before["created_at"]);
    assert!(res.body["updated_at"].as_str() > before["updated_at"].as_str());
    let bob =
        c.w.as_("bob")
            .org(team)
            .patch(&path, json!({ "name": "Team Three" }))
            .await;
    assert_eq!(bob.expect(StatusCode::OK).body["name"], "Team Three");
    assert_eq!(c.name_of(team).await, "Team Three");
    let ledger = c.w.ledger(team).await;
    assert_eq!(
        ledger[1..],
        [
            org_event("org.renamed", c.alice.id, team),
            org_event("org.renamed", c.bob.id, team)
        ]
    );
    assert!(!format!("{ledger:?}").contains("Team"));
    // The workspace sign-up made can be renamed by its owner too.
    let first = c.org_path(c.alice.org).await;
    let mine =
        c.w.as_("alice")
            .org(c.alice.org)
            .patch(&first, json!({ "name": "Mine" }));
    mine.await.expect(StatusCode::OK);
}

#[tokio::test]
async fn rename_member_is_403_non_member_and_other_ids_404_dev_header_401() {
    let c = cast().await;
    let team = c.team("Team").await;
    let path = c.org_path(team).await;
    let first = c.org_path(c.alice.org).await;
    let no = || json!({ "name": "No" });
    let in_team = |who: &'static str| c.w.as_(who).org(team);
    in_team("carol")
        .patch(&path, no())
        .await
        .expect(StatusCode::FORBIDDEN);
    in_team("dave")
        .patch(&path, no())
        .await
        .expect(StatusCode::NOT_FOUND);
    // Bound to one org, naming another in the path: both ways round, and across people.
    in_team("alice")
        .patch(&first, no())
        .await
        .expect(StatusCode::NOT_FOUND);
    c.w.as_("alice")
        .org(c.alice.org)
        .patch(&path, no())
        .await
        .expect(StatusCode::NOT_FOUND);
    c.w.as_("dave")
        .patch(&path, no())
        .await
        .expect(StatusCode::NOT_FOUND);
    in_team("alice")
        .patch("/v1/orgs/not-a-public-id", no())
        .await
        .expect(StatusCode::NOT_FOUND);
    let dev = c.w.anonymous().dev(team).patch(&path, no()).await;
    dev.expect(StatusCode::UNAUTHORIZED);
    for body in [
        json!({ "name": " " }),
        json!({ "name": "No", "region": "x" }),
    ] {
        in_team("alice")
            .patch(&path, body)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    assert_eq!(c.name_of(team).await, "Team");
    assert_ne!(c.name_of(c.alice.org).await, "No");
    let kinds: Vec<_> = c.w.ledger(team).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds, ["org.created", "member.permission_refused"]);
}

const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";

#[tokio::test]
async fn an_owner_or_admin_sets_and_clears_the_icon_everyone_reads_it_and_it_is_not_ledgered() {
    let c = cast().await;
    let team = c.team("Icons").await;
    let uri = "/v1/orgs/current/icon";
    let get = |who: &'static str| c.w.as_(who).org(team).get(uri);
    let put =
        |who: &'static str, icon: Value| c.w.as_(who).org(team).put(uri, json!({ "icon": icon }));
    let none = json!({ "icon": null });
    let png = json!({ "icon": PNG });
    assert_eq!(get("carol").await.expect(StatusCode::OK).body, none);
    assert_eq!(
        put("alice", json!(PNG)).await.expect(StatusCode::OK).body,
        png
    );
    assert_eq!(get("carol").await.expect(StatusCode::OK).body, png);
    let stored: Option<String> = {
        use ls_control_plane::db::sql::Row as _;
        let id = team.to_string();
        c.w.row("SELECT icon FROM orgs WHERE id = $1::uuid", &id)
            .await
            .get("icon")
    };
    assert_eq!(stored.as_deref(), Some(PNG));
    assert_eq!(
        put("bob", Value::Null).await.expect(StatusCode::OK).body,
        none
    );
    assert_eq!(get("alice").await.expect(StatusCode::OK).body, none);
    assert_eq!(c.w.ledger(team).await.len(), 1, "only org.created");
}

#[tokio::test]
async fn icon_member_is_403_non_member_404_and_anything_but_a_small_image_data_url_is_400() {
    let c = cast().await;
    let team = c.team("Icons").await;
    let uri = "/v1/orgs/current/icon";
    let put = |who: &'static str, body: Value| c.w.as_(who).org(team).put(uri, body);
    put("carol", json!({ "icon": PNG }))
        .await
        .expect(StatusCode::FORBIDDEN);
    put("dave", json!({ "icon": PNG }))
        .await
        .expect(StatusCode::NOT_FOUND);
    let dave = c.w.as_("dave").org(team).get(uri).await;
    dave.expect(StatusCode::NOT_FOUND);
    for bad in [
        "https://example.com/logo.png".to_owned(),
        "data:text/html;base64,PHNjcmlwdD4=".to_owned(),
        "data:image/png;base64,not base64!".to_owned(),
        format!("data:image/png;base64,{}", "A".repeat(90_000)),
    ] {
        put("alice", json!({ "icon": bad }))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    for body in [json!({ "icon": PNG, "extra": 1 }), json!({})] {
        put("alice", body).await.expect(StatusCode::BAD_REQUEST);
    }
    let get = c.w.as_("alice").org(team).get(uri).await;
    assert_eq!(get.expect(StatusCode::OK).body, json!({ "icon": null }));
}

#[tokio::test]
async fn only_an_owner_may_delete() {
    let c = cast().await;
    let team = c.team("Doomed").await;
    let path = c.org_path(team).await;
    for who in ["bob", "carol"] {
        let r = c.w.as_(who).org(team).delete(&path).await;
        r.expect(StatusCode::FORBIDDEN);
    }
    let dave = c.w.as_("dave").org(team).delete(&path).await;
    dave.expect(StatusCode::NOT_FOUND);
    let unbound = c.w.as_("alice").delete(&path).await;
    unbound.expect(StatusCode::NOT_FOUND);
    let other = c.org_path(c.alice.org).await;
    let crossed = c.w.as_("alice").org(team).delete(&other).await;
    crossed.expect(StatusCode::NOT_FOUND);
    let dev = c.w.anonymous().dev(team).delete(&path).await;
    dev.expect(StatusCode::UNAUTHORIZED);
    assert_eq!(c.w.count("memberships", team, "true").await, 3);
    let kinds: Vec<_> = c.w.ledger(team).await.into_iter().map(|e| e.0).collect();
    assert_eq!(
        kinds,
        [
            "org.created",
            "member.permission_refused",
            "member.permission_refused"
        ]
    );
}

#[tokio::test]
async fn delete_is_409_while_a_secret_exists_and_the_first_workspace_deletes_like_any_other() {
    let c = cast().await;
    let team = c.team("Doomed").await;
    let (project, env) = c.fill(team, c.alice.id).await;
    c.w.exec(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, 's')",
        &[team, project, env],
    )
    .await;
    let res =
        c.w.as_("alice")
            .org(team)
            .delete(&c.org_path(team).await)
            .await
            .expect(StatusCode::CONFLICT);
    assert_eq!(res.body["detail"], "the organization still has secrets");
    for table in [
        "memberships",
        "projects",
        "environments",
        "agents",
        "secrets",
    ] {
        assert!(c.w.count(table, team, "true").await > 0, "{table}");
    }
    assert_eq!(c.w.count("invites", team, "revoked_at IS NULL").await, 1);
    assert_eq!(c.w.ledger(team).await.len(), 1, "only org.created");

    // The workspace sign-up made is deleted like any other (decision WA-2).
    let first = c.org_path(c.alice.org).await;
    let res = c.w.as_("alice").org(c.alice.org).delete(&first).await;
    res.expect(StatusCode::NO_CONTENT);
    assert!(
        !c.mine_ids("alice")
            .await
            .contains(&c.pid(c.alice.org).await)
    );
}

#[tokio::test]
async fn an_owner_deletes_an_org_with_no_secret_a_soft_delete_that_keeps_its_data() {
    let c = cast().await;
    let team = c.team("Doomed").await;
    c.fill(team, c.alice.id).await;
    // A second org of the same owner must be untouched.
    let other = c.create("alice", "Kept").await;
    c.w.plant(other, c.bob.id, "member").await;
    c.fill(other, c.alice.id).await;

    let path = c.org_path(team).await;
    let gone = c.w.as_("alice").org(team).delete(&path).await;
    gone.expect(StatusCode::NO_CONTENT);
    for who in ["alice", "bob", "carol"] {
        assert!(!c.mine_ids(who).await.contains(&c.pid(team).await));
        let r = c.w.as_(who).org(team).get("/v1/orgs/current").await;
        r.expect(StatusCode::NOT_FOUND);
    }
    // Nothing is deleted for real: the org is marked, and its rows wait for the retention purge.
    assert_eq!(c.name_of(team).await, "Doomed");
    assert_eq!(c.w.count("memberships", team, "true").await, 3);
    for table in ["projects", "environments", "agents"] {
        assert_eq!(c.w.count(table, team, "true").await, 1, "{table}");
    }
    // The dev header cannot act in it either.
    let dev = c.w.anonymous().dev(team).get("/v1/orgs/current").await;
    dev.expect(StatusCode::NOT_FOUND);
    assert_eq!(c.w.count("invites", team, "revoked_at IS NULL").await, 0);
    assert_eq!(
        c.w.count("mcp_clients", team, "revoked_at IS NULL").await,
        0
    );
    // The ledger keeps the org's chain, with the delete on it.
    assert_eq!(
        c.w.ledger(team).await,
        [
            org_event("org.created", c.alice.id, team),
            org_event("org.deleted", c.alice.id, team)
        ]
    );
    // A second delete finds nothing to act in.
    let again = c.w.as_("alice").org(team).delete(&path).await;
    again.expect(StatusCode::NOT_FOUND);

    assert_eq!(c.w.count("memberships", other, "true").await, 2);
    for table in ["projects", "environments", "agents"] {
        assert_eq!(c.w.count(table, other, "true").await, 1, "{table}");
    }
    assert_eq!(c.w.count("invites", other, "revoked_at IS NULL").await, 1);
    assert_eq!(
        c.w.count("mcp_clients", other, "revoked_at IS NULL").await,
        1
    );
    assert!(c.mine_ids("bob").await.contains(&c.pid(other).await));
}
