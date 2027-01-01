//! Plans and limits (roadmap T12) against a real Postgres with every migration, as the app role
//! (row-level security applies), through the whole app. Ported from the NestJS module's
//! `plans.test.ts` when the check moved to Rust (AR-7).

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql::{self, Row};
use serde_json::{Value, json};
use uuid::Uuid;

const ENTITLEMENTS: &str = "/v1/entitlements";
const DEFAULTS: &str = "/v1/orgs/current/default-environments";
const PLAN_LIMIT: &str = "urn:locksmith:problem:plan-limit";

async fn org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let id = r.expect(StatusCode::CREATED).body["id"].clone();
    w.internal_id(id.as_str().unwrap()).await
}

async fn project(w: &World, org: Uuid, name: &str) -> common::people::Reply {
    w.anonymous()
        .dev(org)
        .post("/v1/projects", json!({ "name": name }))
        .await
}

fn id(body: &Value) -> Uuid {
    body["id"].as_str().unwrap().parse().unwrap()
}

fn names(list: &Value) -> Vec<&str> {
    let items = list["items"].as_array().unwrap().iter();
    items.map(|i| i["name"].as_str().unwrap()).collect()
}

async fn entitlements(w: &World, org: Uuid) -> Value {
    let r = w.anonymous().dev(org).get(ENTITLEMENTS).await;
    r.expect(StatusCode::OK).body
}

#[tokio::test]
async fn the_catalog_is_seeded_and_a_workspace_with_no_plan_is_on_free_with_no_limit() {
    let w = World::start().await;
    let mut admin = w.pg.admin().await;
    let rows = sql::query("SELECT id, features, limits::text AS limits FROM plans ORDER BY rank")
        .fetch_all(&mut admin)
        .await
        .unwrap();
    let ids: Vec<String> = rows.iter().map(|r| r.get("id")).collect();
    assert_eq!(ids, ["free", "team", "business", "enterprise"]);
    let features: Vec<Vec<String>> = rows.iter().map(|r| r.get("features")).collect();
    // Each plan includes the one before it; the open build names no limit.
    assert!(features[0].is_empty());
    for plan in 1..rows.len() {
        let (less, more) = (&features[plan - 1], &features[plan]);
        assert!(less.iter().all(|f| more.contains(f)));
    }
    assert!(features[1].contains(&"groups".to_owned()));
    for f in [
        "scim",
        "custom_roles",
        "approval_policies",
        "audit_streaming",
    ] {
        assert!(features[2].contains(&f.to_owned()) && !features[1].contains(&f.to_owned()));
    }
    // MCP stewards and access requests are Enterprise only; Team keeps its approvals for secrets.
    assert!(
        features[3].contains(&"mcp_approvals".to_owned())
            && !features[2].contains(&"mcp_approvals".to_owned())
    );
    assert!(features[1].contains(&"approvals".to_owned()));
    // Every feature key a plan names is one the code knows.
    for f in features.iter().flatten() {
        assert!(ls_entitlements::Feature::from_key(f).is_some(), "{f}");
    }
    assert!(rows.iter().all(|r| r.get::<String, _>("limits") == "{}"));

    let a = org(&w, "W").await;
    for n in ["a", "b", "c", "d"] {
        project(&w, a, n).await.expect(StatusCode::CREATED);
    }
    let e = entitlements(&w, a).await;
    assert_eq!(
        e["plan"],
        json!({ "id": "free", "name": "Free", "rank": 0 })
    );
    assert_eq!(e["source"], "default");
    assert_eq!(e["features"], json!([]));
    assert_eq!((&e["seats"], &e["ends_at"]), (&Value::Null, &Value::Null));
    let limits = e["limits"].as_object().unwrap();
    assert_eq!(limits.len(), ls_entitlements::Limit::ALL.len());
    assert!(limits.values().all(Value::is_null));
    assert_eq!(
        e["usage"],
        json!({ "users": 0, "projects": 4, "agents": 0, "workload_identities": 0, "service_accounts": 0, "kms_keys": 0, "kms_operations_this_month": 0, "scan_repositories": 0,
            "share_links": 0, "syncs": 0, "mcp_servers": 0, "certificate_authorities": 0, "active_certificates": 0 })
    );
    let anonymous = w.anonymous().get(ENTITLEMENTS).await;
    anonymous.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn one_project_over_the_limit_is_refused_and_every_project_that_exists_is_kept() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    project(&w, a, "a").await.expect(StatusCode::CREATED);
    project(&w, a, "b").await.expect(StatusCode::CREATED);
    w.exec(
        r#"UPDATE plans SET limits = '{"projects": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let over = project(&w, a, "c").await.expect(StatusCode::FORBIDDEN);
    assert_eq!(over.body["type"], PLAN_LIMIT);
    assert_eq!(over.body["status"], 403);
    assert_eq!(over.body["detail"], "The Free plan includes 2 projects");
    let list = w.anonymous().dev(a).get("/v1/projects").await;
    let list = list.expect(StatusCode::OK).body;
    assert_eq!(names(&list), ["a", "b"]);

    // Lowering the limit below what the workspace has hides nothing and removes nothing, and
    // what exists can still be changed and can still hold secrets.
    w.exec(
        r#"UPDATE plans SET limits = '{"projects": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let still = w.anonymous().dev(a).get("/v1/projects").await;
    assert_eq!(names(&still.expect(StatusCode::OK).body).len(), 2);
    let p = id(&list["items"][0]);
    let patched = w
        .anonymous()
        .dev(a)
        .patch(
            &format!("/v1/projects/{p}"),
            json!({ "description": "still mine" }),
        )
        .await;
    patched.expect(StatusCode::OK);
    let envs = w
        .anonymous()
        .dev(a)
        .get(&format!("/v1/projects/{p}/environments"))
        .await;
    let env = id(&envs.expect(StatusCode::OK).body["items"][0]);
    let secret = w
        .anonymous()
        .dev(a)
        .post(
            &format!("/v1/projects/{p}/environments/{env}/secrets"),
            json!({ "name": "API_KEY" }),
        )
        .await;
    secret.expect(StatusCode::CREATED);

    // Another workspace counts its own projects.
    let b = org(&w, "B").await;
    project(&w, b, "a").await.expect(StatusCode::CREATED);
}

#[tokio::test]
async fn environments_per_project_are_limited_and_a_new_project_gets_only_that_many() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    let p = id(&project(&w, a, "a").await.expect(StatusCode::CREATED).body);
    w.exec(
        r#"UPDATE plans SET limits = '{"environments_per_project": 3}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let env = w
        .anonymous()
        .dev(a)
        .post(
            &format!("/v1/projects/{p}/environments"),
            json!({ "name": "qa" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(env.body["type"], PLAN_LIMIT);
    assert_eq!(
        env.body["detail"],
        "The Free plan includes 3 environments in a project"
    );
    let four = json!({ "items": [{ "name": "one" }, { "name": "two" }, { "name": "three" }, { "name": "four" }] });
    let refused = w.anonymous().dev(a).put(DEFAULTS, four.clone()).await;
    assert_eq!(
        refused.expect(StatusCode::FORBIDDEN).body["type"],
        PLAN_LIMIT
    );
    w.exec("UPDATE plans SET limits = '{}' WHERE id = 'free'", &[])
        .await;
    let stored = w.anonymous().dev(a).put(DEFAULTS, four).await;
    stored.expect(StatusCode::OK);
    w.exec(
        r#"UPDATE plans SET limits = '{"environments_per_project": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let q = id(&project(&w, a, "b").await.expect(StatusCode::CREATED).body);
    let envs = w
        .anonymous()
        .dev(a)
        .get(&format!("/v1/projects/{q}/environments"))
        .await;
    assert_eq!(names(&envs.expect(StatusCode::OK).body), ["one", "two"]);
}

#[tokio::test]
async fn a_new_project_with_room_for_two_environments_gets_development_and_production() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    let before = id(&project(&w, a, "before")
        .await
        .expect(StatusCode::CREATED)
        .body);
    let made = async |project: &Uuid| {
        let path = format!("/v1/projects/{project}/environments");
        let envs = w.anonymous().dev(a).get(&path).await.expect(StatusCode::OK);
        let marked = envs.body["items"].as_array().unwrap().iter();
        marked
            .map(|e| {
                (
                    e["name"].as_str().unwrap().to_owned(),
                    e["production"] == true,
                )
            })
            .collect::<Vec<_>>()
    };
    let two = [
        ("development".to_owned(), false),
        ("production".to_owned(), true),
    ];

    w.exec(
        r#"UPDATE plans SET limits = '{"environments_per_project": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let p = id(&project(&w, a, "b").await.expect(StatusCode::CREATED).body);
    assert_eq!(made(&p).await, two);
    assert_eq!(made(&before).await.len(), 3, "what is there already stays");
    // The settings show what a new project gets, and can save it as it is.
    let shown = w.anonymous().dev(a).get(DEFAULTS).await;
    let shown = shown.expect(StatusCode::OK).body.clone();
    assert_eq!(names(&shown), ["development", "production"]);
    let saved = w.anonymous().dev(a).put(DEFAULTS, shown).await;
    saved.expect(StatusCode::OK);

    // Room for one is the first of the list, as it says.
    w.exec(
        r#"UPDATE plans SET limits = '{"environments_per_project": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let q = id(&project(&w, a, "c").await.expect(StatusCode::CREATED).body);
    assert_eq!(made(&q).await, two[..1]);
    // The saved list is still shown whole, so saving the settings loses none of it.
    let whole = w.anonymous().dev(a).get(DEFAULTS).await;
    let whole = whole.expect(StatusCode::OK).body.clone();
    assert_eq!(names(&whole), ["development", "production"]);
}

#[tokio::test]
async fn agents_workload_identities_and_users_are_limited() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    w.exec(
        r#"UPDATE plans SET limits = '{"agents": 1, "workload_identities": 1, "users": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let one = w
        .anonymous()
        .dev(a)
        .post("/v1/agents", json!({ "name": "one" }))
        .await;
    let agent = id(&one.expect(StatusCode::CREATED).body["agent"]);
    let two = w
        .anonymous()
        .dev(a)
        .post("/v1/agents", json!({ "name": "two" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(two.body["type"], PLAN_LIMIT);
    assert_eq!(two.body["detail"], "The Free plan includes 1 agent");

    let policy = |name: &str| {
        json!({
            "name": name,
            "issuer_kind": "github",
            "audience": "locksmith",
            "agent_id": agent,
            "conditions": [{ "claim": "repository", "pattern": "acme/app" }],
        })
    };
    let first = w
        .anonymous()
        .dev(a)
        .post("/v1/workload-identities", policy("ci"))
        .await;
    first.expect(StatusCode::CREATED);
    let second = w
        .anonymous()
        .dev(a)
        .post("/v1/workload-identities", policy("cd"))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        second.body["detail"],
        "The Free plan includes 1 workload identity"
    );

    // Users: the members and the invites still open. Olga owns her org; one invite fills it.
    let olga = w.person("olga").await;
    let invite = |email: &str| json!({ "email": email, "role": "member" });
    let sent = w
        .as_("olga")
        .post("/v1/orgs/current/invites", invite("ravi@example.com"))
        .await;
    let sent = sent.expect(StatusCode::CREATED);
    let full = w
        .as_("olga")
        .post("/v1/orgs/current/invites", invite("lea@example.com"))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        full.body["detail"],
        "This workspace has room for 2 users on the Free plan, and users and open invites both count. Remove a user or cancel an invite to make room."
    );
    assert_eq!(entitlements(&w, olga.org).await["usage"]["users"], 2);
    // A revoked invite gives its place back.
    let invite_id = sent.body["invite"]["id"].as_str().unwrap().to_owned();
    let revoked = w
        .as_("olga")
        .delete(&format!("/v1/orgs/current/invites/{invite_id}"))
        .await;
    assert!(revoked.status.is_success(), "{}", revoked.body);
    let again = w
        .as_("olga")
        .post("/v1/orgs/current/invites", invite("lea@example.com"))
        .await;
    again.expect(StatusCode::CREATED);
}

#[tokio::test]
async fn an_assigned_plan_gives_its_features_and_seats_until_it_ends_and_stays_in_its_workspace() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    let b = org(&w, "B").await;
    w.exec(
        r#"UPDATE plans SET limits = '{"projects": 100, "users": 999}' WHERE id = 'team'"#,
        &[],
    )
    .await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id, seats, source) VALUES ($1, 'team', 4, 'assigned')",
        &[a],
    )
    .await;
    let e = entitlements(&w, a).await;
    assert_eq!(
        e["plan"],
        json!({ "id": "team", "name": "Team", "rank": 1 })
    );
    assert_eq!((&e["source"], &e["seats"]), (&json!("assigned"), &json!(4)));
    assert_eq!(e["ends_at"], Value::Null);
    assert!(e["features"].as_array().unwrap().contains(&json!("groups")));
    assert_eq!(e["limits"]["projects"], 100);
    // The seats bought are the user limit.
    assert_eq!(e["limits"]["users"], 4);
    assert_eq!(e["limits"]["agents"], Value::Null);
    // The other workspace is on Free.
    assert_eq!(entitlements(&w, b).await["plan"]["id"], "free");

    // A plan whose end has passed is Free again.
    w.exec(
        "UPDATE org_plans SET ends_at = now() - interval '1 minute' WHERE org_id = $1",
        &[a],
    )
    .await;
    let after = entitlements(&w, a).await;
    assert_eq!(after["plan"]["id"], "free");
    assert_eq!(after["source"], "default");
    assert_eq!(after["features"], json!([]));
}

#[tokio::test]
async fn the_app_role_reads_the_catalog_but_cannot_add_or_remove_a_plan() {
    let w = World::start().await;
    let a = org(&w, "A").await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id) VALUES ($1, 'enterprise')",
        &[a],
    )
    .await;
    let db = w.pg.app_db(Default::default());
    let refused = |r: Result<(), sql::Error>| {
        let e = r.unwrap_err();
        let code = e.as_database_error().and_then(|d| d.code()).unwrap();
        assert_eq!(code, "42501", "permission denied expected");
    };
    refused(
        db.without_org(|c| {
            Box::pin(async move {
                sql::query("INSERT INTO plans (id, name, rank) VALUES ('x', 'X', 9)")
                    .execute(c)
                    .await
                    .map(|_| ())
            })
        })
        .await,
    );
    refused(
        db.without_org(|c| {
            Box::pin(async move { sql::query("DELETE FROM plans").execute(c).await.map(|_| ()) })
        })
        .await,
    );
    // With no org bound, the app sees the catalog and no workspace's plan.
    let (plans, org_plans): (i64, i64) = db
        .without_org(|c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT (SELECT count(*) FROM plans), (SELECT count(*) FROM org_plans)",
                )
                .fetch_one(c)
                .await
            })
        })
        .await
        .map_err(|e: sql::Error| e)
        .unwrap();
    assert_eq!((plans, org_plans), (4, 0));
}

/// A paid build can hold seats outside memberships and open invites (people a company's directory added who have not
/// signed in yet) by replacing `seats_held_elsewhere()`. The open build holds none; held seats count like invites.
#[tokio::test]
async fn seats_a_paid_build_holds_count_toward_the_user_limit() {
    let w = World::start().await;
    w.exec(
        r#"UPDATE plans SET limits = '{"users": 3}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let olga = w.person("olga").await;
    assert_eq!(entitlements(&w, olga.org).await["usage"]["users"], 1);
    // As a paid build's migration does: as the owner role, which must own the function to replace it.
    let mut owner = w.pg.admin().await;
    sql::query("SET ROLE locksmith_owner")
        .execute(&mut owner)
        .await
        .unwrap();
    sql::query(
        "CREATE OR REPLACE FUNCTION seats_held_elsewhere() RETURNS bigint \
         LANGUAGE sql STABLE AS $$ SELECT 2::bigint $$",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    drop(owner);
    assert_eq!(entitlements(&w, olga.org).await["usage"]["users"], 3);
    let full = w
        .as_("olga")
        .post(
            "/v1/orgs/current/invites",
            json!({ "email": "ravi@example.com", "role": "member" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(full.body["type"], PLAN_LIMIT);
}

/// Replaces a function a paid build may replace, as its migration does: as the owner role, which owns it.
async fn replace(w: &World, function: &'static str) {
    let mut owner = w.pg.admin().await;
    sql::query("SET ROLE locksmith_owner")
        .execute(&mut owner)
        .await
        .unwrap();
    sql::query(function).execute(&mut owner).await.unwrap();
}

/// A paid build can share seats between a company's workspaces: a user who has one already is added when all are taken,
/// anyone else is not.
#[tokio::test]
async fn a_user_who_already_has_a_seat_is_added_when_every_seat_is_taken() {
    let w = World::start().await;
    w.exec(
        r#"UPDATE plans SET limits = '{"users": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    w.person("olga").await;
    let invite = async |email: &str| {
        w.as_("olga")
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": email, "role": "member" }),
            )
            .await
    };
    // Workspaces are not linked in this build: nobody has a seat elsewhere.
    let full = invite("ravi@example.com").await;
    assert_eq!(full.expect(StatusCode::FORBIDDEN).body["type"], PLAN_LIMIT);
    replace(
        &w,
        "CREATE OR REPLACE FUNCTION seat_already_held(email text) RETURNS boolean \
         LANGUAGE sql STABLE AS $$ SELECT email = 'ravi@example.com' $$",
    )
    .await;
    invite("ravi@example.com").await.expect(StatusCode::CREATED);
    let full = invite("mina@example.com").await;
    assert_eq!(full.expect(StatusCode::FORBIDDEN).body["type"], PLAN_LIMIT);
}

/// Adding a user waits for the workspace whose seats this one uses, so two that share seats cannot both take the last.
#[tokio::test]
async fn adding_a_user_waits_for_the_workspace_whose_seats_it_uses() {
    let w = World::start().await;
    w.exec(
        r#"UPDATE plans SET limits = '{"users": 5}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    w.person("olga").await;
    replace(
        &w,
        "CREATE OR REPLACE FUNCTION seat_pool() RETURNS uuid \
         LANGUAGE sql STABLE AS $$ SELECT '00000000-0000-7000-8000-000000000001'::uuid $$",
    )
    .await;
    // Another workspace of the pool is adding a user: it holds the lock until its transaction ends.
    let mut other = w.pg.admin().await;
    sql::query("SELECT pg_advisory_lock(hashtextextended('plan-limit:00000000-0000-7000-8000-000000000001:users', 0))")
        .execute(&mut other)
        .await
        .unwrap();
    let invite = async {
        w.as_("olga")
            .post(
                "/v1/orgs/current/invites",
                json!({ "email": "ravi@example.com", "role": "member" }),
            )
            .await
    };
    tokio::pin!(invite);
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut invite).await;
    assert!(early.is_err(), "the invite did not wait");
    drop(other);
    invite.await.expect(StatusCode::CREATED);
}

/// A linked workspace's plan is a copy of another's, and says so.
#[tokio::test]
async fn a_plan_that_comes_from_another_workspace_says_so() {
    let w = World::start().await;
    let a = org(&w, "W").await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id, source) VALUES ($1, 'enterprise', 'linked')",
        &[a],
    )
    .await;
    let e = entitlements(&w, a).await;
    assert_eq!(e["source"], "linked");
    let features = e["features"].as_array().unwrap();
    assert!(features.contains(&json!("linked_workspaces")));
}

#[tokio::test]
async fn a_monthly_limit_can_grow_with_the_users() {
    let w = World::start().await;
    let (seats, members, contract) = (
        org(&w, "A").await,
        w.person("ada").await.org,
        org(&w, "C").await,
    );
    w.exec(
        r#"UPDATE plans SET limits = '{"kms_operations_per_user": 100, "relayed_requests_per_user": 50}' WHERE id = 'team'"#,
        &[],
    )
    .await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id, seats) VALUES ($1, 'team', 4), ($2, 'team', NULL)",
        &[seats, members],
    )
    .await;
    w.exec(
        r#"INSERT INTO org_plans (org_id, plan_id, seats, limits)
           VALUES ($1, 'team', 4, '{"kms_operations_per_month": 7, "relayed_requests_per_month": null}')"#,
        &[contract],
    )
    .await;
    let month = async |org: Uuid| {
        let limits = entitlements(&w, org).await["limits"].clone();
        (
            limits["kms_operations_per_month"].clone(),
            limits["relayed_requests_per_month"].clone(),
        )
    };
    assert_eq!(month(seats).await, (json!(400), json!(200)));
    // With no seats bought, the members count.
    assert_eq!(month(members).await, (json!(100), json!(50)));
    // A contract's own number, or none, stands.
    assert_eq!(month(contract).await, (json!(7), Value::Null));
    // A contract's own number for each user counts for the month, and "no limit" for each user means none for the month.
    w.exec(
        r#"UPDATE org_plans SET limits = '{"kms_operations_per_user": 1000, "relayed_requests_per_user": null}'
           WHERE org_id = $1"#,
        &[contract],
    )
    .await;
    assert_eq!(month(contract).await, (json!(4000), Value::Null));
}
