//! What a project starts with and who may touch it: default environments, deleting a project
//! with its environments, and the project access seam. Create, read, patch, paging and input
//! checks of projects and environments are in `api.rs`.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::project_access::{
    AccessFuture, Caller, OpenAccess, ProjectAccessSource, ProjectRole, ProjectScope,
};
use serde_json::{Value, json};
use uuid::Uuid;

const DEFAULTS: &str = "/v1/orgs/current/default-environments";
const ROLES: &str = "/v1/orgs/current/project-roles";

/// A world with two orgs that no person belongs to, used with the dev header.
async fn two_orgs(w: &World) -> (Uuid, Uuid) {
    let mut ids = Vec::new();
    for name in ["A", "B"] {
        let r = w
            .anonymous()
            .post("/v1/orgs", json!({ "name": name }))
            .await;
        let id = r.expect(StatusCode::CREATED).body["id"].clone();
        ids.push(w.internal_id(id.as_str().unwrap()).await);
    }
    (ids[0], ids[1])
}

async fn project(w: &World, org: Uuid, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .dev(org)
        .post("/v1/projects", json!({ "name": name }))
        .await;
    let id = r.expect(StatusCode::CREATED).body["id"].clone();
    id.as_str().unwrap().parse().unwrap()
}

/// The project's environments as `(id, name, production)`, in list order.
async fn environments(w: &World, org: Uuid, project: Uuid) -> Vec<(Uuid, String, bool)> {
    let r = w
        .anonymous()
        .dev(org)
        .get(&format!("/v1/projects/{project}/environments"))
        .await
        .expect(StatusCode::OK);
    let items = r.body["items"].as_array().unwrap().iter();
    items
        .map(|e| {
            (
                e["id"].as_str().unwrap().parse().unwrap(),
                e["name"].as_str().unwrap().to_owned(),
                e["production"].as_bool().unwrap(),
            )
        })
        .collect()
}

fn named(envs: &[(Uuid, String, bool)]) -> Vec<(&str, bool)> {
    envs.iter().map(|(_, n, p)| (n.as_str(), *p)).collect()
}

const BUILT_IN: [(&str, bool); 3] = [
    ("development", false),
    ("staging", false),
    ("production", true),
];

#[tokio::test]
async fn a_project_starts_with_the_three_environments_and_is_deleted_with_its_empty_ones() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let p = project(&w, a, "p").await;
    // In this order (the order the console shows them in), and only production tagged.
    assert_eq!(named(&environments(&w, a, p).await), BUILT_IN);
    let dev = w.anonymous().dev(a);
    dev.post(
        &format!("/v1/projects/{p}/environments"),
        json!({ "name": "dev" }),
    )
    .await
    .expect(StatusCode::CREATED);
    let path = format!("/v1/projects/{p}");
    let gone = w.anonymous().dev(a).delete(&path).await;
    gone.expect(StatusCode::NO_CONTENT);
    let after = w.anonymous().dev(a).get(&path).await;
    after.expect(StatusCode::NOT_FOUND);
    // Nothing is deleted for real: the project and its four environments are kept.
    assert_eq!(
        w.count("deleted_rows", a, "table_name = 'environments'")
            .await,
        4
    );
    assert_eq!(
        w.count("deleted_rows", a, "table_name = 'projects'").await,
        1
    );
}

#[tokio::test]
async fn a_project_whose_environment_holds_a_secret_is_not_deleted_and_nothing_changes() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let p = project(&w, a, "p").await;
    let envs = environments(&w, a, p).await;
    w.exec(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) VALUES ($1, $2, $3, 'K')",
        &[a, p, envs[0].0],
    )
    .await;
    let r = w
        .anonymous()
        .dev(a)
        .delete(&format!("/v1/projects/{p}"))
        .await
        .expect(StatusCode::CONFLICT);
    let why = r.body["detail"].as_str().unwrap();
    assert!(why.contains("still has secrets"), "{why}");
    assert_eq!(environments(&w, a, p).await.len(), 3);
}

/// The console's delete, which names what goes and asks for the project's name first.
#[tokio::test]
async fn a_project_or_an_environment_is_deleted_with_its_secrets_when_the_caller_asks_for_that() {
    let w = World::start().await;
    let (a, b) = two_orgs(&w).await;
    let mut m = w.pg.make(a).await;
    let place = m.place("shop", "live").await;
    let spare = m.environment(place.project, "spare").await;
    let agent = m.agent("bot").await;
    for (env, name) in [
        (place.env, "PAY_KEY"),
        (place.env, "MAIL_KEY"),
        (spare, "OLD_KEY"),
    ] {
        let secret = m.secret(env, name).await;
        m.version(secret, 1).await;
        m.grant(agent, secret).await;
    }
    let project = format!("/v1/projects/{}", place.project);
    let env = format!("{project}/environments/{spare}");

    // Another workspace finds neither, and an unknown word in the query deletes nothing.
    for path in [&project, &env] {
        let other = w.anonymous().dev(b);
        let r = other.delete(&format!("{path}?delete_secrets=true")).await;
        r.expect(StatusCode::NOT_FOUND);
        let r = w
            .anonymous()
            .dev(a)
            .delete(&format!("{path}?force=true"))
            .await;
        assert!(r.status.is_client_error(), "{}", r.status);
    }
    assert_eq!(w.count("secrets", a, "true").await, 3);

    let r = w.anonymous().dev(a).delete(&env).await;
    r.expect(StatusCode::CONFLICT);
    let r = w
        .anonymous()
        .dev(a)
        .delete(&format!("{env}?delete_secrets=true"))
        .await;
    r.expect(StatusCode::NO_CONTENT);
    assert_eq!(w.count("secrets", a, "true").await, 2);

    let r = w
        .anonymous()
        .dev(a)
        .delete(&format!("{project}?delete_secrets=true"))
        .await;
    r.expect(StatusCode::NO_CONTENT);
    for table in ["projects", "environments", "secrets", "agent_grants"] {
        assert_eq!(w.count(table, a, "true").await, 0, "{table}");
    }
    // Kept until the purge, and each secret's end is in the ledger.
    assert_eq!(
        w.count("deleted_rows", a, "table_name = 'secrets'").await,
        3
    );
    assert_eq!(
        w.count("audit_events", a, "kind = 'secret.deleted'").await,
        3
    );
}

/// Deleting one key takes a wait of 7 to 30 days; the project it is in is no way around that.
#[tokio::test]
async fn a_project_with_an_encryption_key_is_deleted_only_after_the_keys_own_wait() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let p = project(&w, a, "vault").await;
    w.exec(
        "INSERT INTO kms_keys (org_id, project_id, name, spec) VALUES ($1, $2, 'orders', 'aes-256-gcm')",
        &[a, p],
    )
    .await;
    let path = format!("/v1/projects/{p}?delete_secrets=true");
    let refused = async || {
        let r = w.anonymous().dev(a).delete(&path).await;
        let r = r.expect(StatusCode::CONFLICT);
        let why = r.body["detail"].as_str().unwrap().to_owned();
        assert!(why.contains("encryption keys"), "{why}");
        assert_eq!(w.count("kms_keys", a, "true").await, 1);
    };
    refused().await;
    w.exec(
        "UPDATE kms_keys SET state = 'pending_deletion', deletion_at = now() + interval '1 day' WHERE org_id = $1",
        &[a],
    )
    .await;
    refused().await;
    w.exec(
        "UPDATE kms_keys SET deletion_at = now() - interval '1 minute' WHERE org_id = $1",
        &[a],
    )
    .await;
    let r = w.anonymous().dev(a).delete(&path).await;
    r.expect(StatusCode::NO_CONTENT);
}

/// An owner's role covers every project, so a list of what a project holds must not answer "nothing" for one that is
/// not there.
#[tokio::test]
async fn what_an_unknown_or_foreign_project_holds_is_not_found() {
    let w = World::start().await;
    let (a, b) = two_orgs(&w).await;
    let theirs = project(&w, b, "theirs").await;
    for p in [Uuid::now_v7(), theirs] {
        for list in ["connections", "kms/keys", "production-access", "syncs"] {
            let path = format!("/v1/projects/{p}/{list}");
            let r = w.anonymous().dev(a).get(&path).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        }
        let key = json!({ "project_id": p, "name": "orders" });
        let r = w.anonymous().dev(a).post("/v1/kms/keys", key).await;
        assert!(
            [StatusCode::NOT_FOUND, StatusCode::SERVICE_UNAVAILABLE].contains(&r.status),
            "{}",
            r.status
        );
    }
}

#[tokio::test]
async fn the_default_list_is_the_built_in_three_until_the_workspace_sets_its_own() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let got = w.anonymous().dev(a).get(DEFAULTS).await;
    assert_eq!(
        got.expect(StatusCode::OK).body,
        json!({ "items": [
            { "name": "development", "production": false },
            { "name": "staging", "production": false },
            { "name": "production", "production": true },
        ]})
    );
    let nobody = w.anonymous().get(DEFAULTS).await;
    nobody.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_list_is_copied_into_each_new_project_in_order_and_existing_projects_keep_theirs() {
    let w = World::start().await;
    let (a, b) = two_orgs(&w).await;
    let before = project(&w, a, "old").await;
    let items = json!([
        { "name": "dev", "production": false },
        { "name": " stg " },
        { "name": "prd", "production": true },
        { "name": "dr", "production": true },
    ]);
    let put = w
        .anonymous()
        .dev(a)
        .put(DEFAULTS, json!({ "items": items }))
        .await
        .expect(StatusCode::OK);
    // Names are trimmed, and `production` is false unless asked for.
    let stored = json!({ "items": [
        { "name": "dev", "production": false },
        { "name": "stg", "production": false },
        { "name": "prd", "production": true },
        { "name": "dr", "production": true },
    ]});
    assert_eq!(put.body, stored);
    let got = w.anonymous().dev(a).get(DEFAULTS).await;
    assert_eq!(got.expect(StatusCode::OK).body, stored);
    // Another workspace still has the built-in list.
    let other = w.anonymous().dev(b).get(DEFAULTS).await;
    assert_eq!(other.body["items"].as_array().unwrap().len(), 3);

    let new = project(&w, a, "new").await;
    assert_eq!(
        named(&environments(&w, a, new).await),
        [("dev", false), ("stg", false), ("prd", true), ("dr", true)]
    );
    assert_eq!(named(&environments(&w, a, before).await), BUILT_IN);

    // Replacing the list again keeps the replaced rows (nothing is deleted for real).
    let again = json!({ "items": [{ "name": "main", "production": true }] });
    let r = w.anonymous().dev(a).put(DEFAULTS, again).await;
    r.expect(StatusCode::OK);
    assert_eq!(
        w.count("deleted_rows", a, "table_name = 'default_environments'")
            .await,
        4
    );
}

/// For a client that creates the environments itself, such as Terraform: its own `production` must not collide.
#[tokio::test]
async fn a_project_is_made_without_the_default_environments_when_the_caller_says_so() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let body = json!({ "name": "bare", "with_default_environments": false });
    let r = w.anonymous().dev(a).post("/v1/projects", body).await;
    let id = r.expect(StatusCode::CREATED).body["id"].clone();
    let bare: Uuid = id.as_str().unwrap().parse().unwrap();
    assert!(environments(&w, a, bare).await.is_empty());
    let own = json!({ "name": "production", "production": true });
    let r = w.anonymous().dev(a);
    r.post(&format!("/v1/projects/{bare}/environments"), own)
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(
        named(&environments(&w, a, bare).await),
        [("production", true)]
    );
}

#[tokio::test]
async fn an_empty_oversized_duplicated_or_malformed_list_is_400_and_changes_nothing() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let put = async |body: Value| {
        let r = w.anonymous().dev(a).put(DEFAULTS, body).await;
        let r = r.expect(StatusCode::BAD_REQUEST);
        assert_eq!(r.body["type"], "urn:locksmith:problem:validation");
        r.body["detail"].as_str().map(str::to_owned)
    };
    assert_eq!(
        put(json!({ "items": [] })).await.as_deref(),
        Some("`items` must hold at least one environment")
    );
    let many: Vec<Value> = (0..21)
        .map(|i| json!({ "name": format!("e{i}") }))
        .collect();
    assert_eq!(
        put(json!({ "items": many })).await.as_deref(),
        Some("`items` must hold at most 20 environments")
    );
    assert_eq!(
        put(json!({ "items": [{ "name": "x" }, { "name": " x" }] }))
            .await
            .as_deref(),
        Some("each environment name must appear once")
    );
    put(json!({ "items": [{ "name": " " }] })).await;
    put(json!({ "items": [{ "name": "x", "extra": 1 }] })).await;
    put(json!({})).await;
    let nobody = w
        .anonymous()
        .put(DEFAULTS, json!({ "items": [{ "name": "x" }] }))
        .await;
    nobody.expect(StatusCode::UNAUTHORIZED);
    let got = w.anonymous().dev(a).get(DEFAULTS).await;
    assert_eq!(got.body["items"].as_array().unwrap().len(), 3);
    assert_eq!(w.count("default_environments", a, "true").await, 0);
}

#[tokio::test]
async fn an_owner_or_admin_replaces_the_list_and_a_member_is_refused() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    let items = json!({ "items": [{ "name": "main", "production": true }] });
    w.plant(bob.org, carol.id, "member").await;
    let refused = w.as_("carol").org(bob.org).put(DEFAULTS, items.clone());
    let refused = refused.await.expect(StatusCode::FORBIDDEN);
    assert_eq!(refused.body["type"], "urn:locksmith:problem:forbidden");
    // A member still reads the list.
    let read = w.as_("carol").org(bob.org).get(DEFAULTS).await;
    assert_eq!(
        read.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    w.plant(bob.org, carol.id, "admin").await;
    let by_admin = w.as_("carol").org(bob.org).put(DEFAULTS, items.clone());
    by_admin.await.expect(StatusCode::OK);
    let by_owner = w.as_("bob").put(DEFAULTS, items.clone()).await;
    assert_eq!(
        by_owner.expect(StatusCode::OK).body["items"],
        items["items"]
    );
}

/// A stand-in for a paid source: off, it answers as the open build; on, the caller holds `role`
/// on the one project `seen` and nothing else.
#[derive(Default)]
struct Reach {
    on: Mutex<Option<(Uuid, ProjectRole)>>,
    created: Mutex<Vec<Uuid>>,
}

impl ProjectAccessSource for Reach {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        let on = *self.on.lock().unwrap();
        match on {
            None => OpenAccess.scope(c, caller),
            Some(one) => Box::pin(async move {
                Ok(ProjectScope {
                    everywhere: None,
                    projects: [one].into_iter().collect(),
                    only: None,
                })
            }),
        }
    }

    fn created<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _caller: Caller,
        project_id: Uuid,
    ) -> AccessFuture<'a, ()> {
        self.created.lock().unwrap().push(project_id);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn a_project_out_of_reach_is_hidden_and_a_role_that_is_too_low_is_refused() {
    let reach = Arc::new(Reach::default());
    let source = Arc::clone(&reach);
    let w = World::start_with(move |state| state.with_project_access(source)).await;
    let (a, _) = two_orgs(&w).await;
    let call = || w.anonymous().dev(a);
    let seen = project(&w, a, "seen").await;
    let hidden = project(&w, a, "hidden").await;
    let env = environments(&w, a, seen).await[0].0;
    let secrets = format!("/v1/projects/{seen}/environments/{env}/secrets");
    let kept = call().post(&secrets, json!({ "name": "KEPT" })).await;
    let kept = kept.expect(StatusCode::CREATED).body["id"].clone();
    let kept = format!("{secrets}/{}", kept.as_str().unwrap());
    // The source heard about both projects, each in its creating request.
    assert_eq!(*reach.created.lock().unwrap(), [seen, hidden]);

    // The open build: every member is a project admin everywhere.
    let open = call().get(ROLES).await.expect(StatusCode::OK);
    assert_eq!(open.body, json!({ "everywhere": "admin", "projects": [] }));

    let hold = |role| *reach.on.lock().unwrap() = Some((seen, role));
    hold(ProjectRole::Viewer);
    let mine = call().get(ROLES).await.expect(StatusCode::OK);
    assert_eq!(
        mine.body,
        json!({ "everywhere": null, "projects": [{ "project_id": seen, "role": "viewer" }] })
    );
    let list = call().get("/v1/projects").await.expect(StatusCode::OK);
    let ids: Vec<&str> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(ids, [seen.to_string()]);
    let project_path = |id: Uuid| format!("/v1/projects/{id}");
    let (seen_path, hidden_path) = (project_path(seen), project_path(hidden));
    let hidden_envs = format!("{hidden_path}/environments");
    for r in [
        call().get(&hidden_path).await,
        call().get(&hidden_envs).await,
        call().delete(&hidden_path).await,
    ] {
        let r = r.expect(StatusCode::NOT_FOUND);
        assert_eq!(r.body["type"], "urn:locksmith:problem:not-found");
    }

    // A viewer reads names, and changes nothing.
    let versions = format!("{kept}/versions");
    for path in [&seen_path, &secrets, &versions] {
        call().get(path).await.expect(StatusCode::OK);
    }
    let refused = call().post(&secrets, json!({ "name": "NEW" })).await;
    let refused = refused.expect(StatusCode::FORBIDDEN);
    assert_eq!(refused.body["type"], "urn:locksmith:problem:forbidden");
    assert_eq!(refused.body["status"], 403);
    let patch = call().patch(&seen_path, json!({ "description": "x" }));
    patch.await.expect(StatusCode::FORBIDDEN);

    // A developer adds and changes secrets, but does not delete them or change the project.
    hold(ProjectRole::Developer);
    let new = call().post(&secrets, json!({ "name": "NEW" })).await;
    new.expect(StatusCode::CREATED);
    let changed = call().patch(&kept, json!({ "description": "d" })).await;
    changed.expect(StatusCode::OK);
    call().delete(&kept).await.expect(StatusCode::FORBIDDEN);
    let seen_envs = format!("{seen_path}/environments");
    let qa = call().post(&seen_envs, json!({ "name": "qa" })).await;
    qa.expect(StatusCode::FORBIDDEN);

    // An admin manages the project.
    hold(ProjectRole::Admin);
    call().delete(&kept).await.expect(StatusCode::NO_CONTENT);
    let patch = call().patch(&seen_path, json!({ "description": "x" }));
    patch.await.expect(StatusCode::OK);
}

#[tokio::test]
async fn a_rename_is_trimmed_refuses_a_taken_name_and_is_ledgered_without_the_name() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let p = project(&w, a, "payments").await;
    project(&w, a, "billing").await;
    let path = format!("/v1/projects/{p}");
    let call = || w.anonymous().dev(a);

    let r = call().patch(&path, json!({ "name": "  checkout  " })).await;
    assert_eq!(r.expect(StatusCode::OK).body["name"], "checkout");
    // The same name again, or only a new description, is no rename.
    call()
        .patch(
            &path,
            json!({ "name": "checkout", "description": "Card payments" }),
        )
        .await
        .expect(StatusCode::OK);
    // Another project's name is taken; a blank one is refused.
    let taken = call().patch(&path, json!({ "name": "billing" })).await;
    taken.expect(StatusCode::CONFLICT);
    let blank = call().patch(&path, json!({ "name": "   " })).await;
    blank.expect(StatusCode::BAD_REQUEST);
    // A name is part of an address and of a command, so it takes no spaces or capitals, here or on a new project.
    for odd in ["Check out", "-checkout", "check/out"] {
        let renamed = call().patch(&path, json!({ "name": odd })).await;
        renamed.expect(StatusCode::BAD_REQUEST);
        let made = call().post("/v1/projects", json!({ "name": odd })).await;
        made.expect(StatusCode::BAD_REQUEST);
    }

    let got = call().get(&path).await.expect(StatusCode::OK).body;
    assert_eq!(
        (got["name"].clone(), got["description"].clone()),
        (json!("checkout"), json!("Card payments"))
    );
    let ledger = w.ledger(a).await;
    let renames: Vec<_> = ledger.iter().filter(|e| e.0 == "project.renamed").collect();
    assert_eq!(renames.len(), 1, "{ledger:?}");
    assert_eq!(renames[0].2, Some(format!("org:{a}")));
    assert!(renames[0].3.contains(&p.to_string()));
    let text = format!("{ledger:?}");
    assert!(!text.contains("checkout") && !text.contains("payments"));
}

/// Names from before the rule for new ones (or from a provider's import) stay editable; a new name must follow it.
#[tokio::test]
async fn a_resource_with_an_old_style_name_can_still_be_edited() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let p = project(&w, a, "payments").await;
    let env = environments(&w, a, p).await[0].0;
    let call = || w.anonymous().dev(a);
    let project_path = format!("/v1/projects/{p}");
    let env_path = format!("{project_path}/environments/{env}");
    let secrets = format!("{env_path}/secrets");
    let made = call().post(&secrets, json!({ "name": "API_KEY" })).await;
    let made = made.expect(StatusCode::CREATED).body["id"].clone();
    let secret_path = format!("{secrets}/{}", made.as_str().unwrap());

    let mut c = w.pg.admin().await;
    for update in [
        "UPDATE projects SET name = U&'Old payments\\200B' WHERE org_id = $1",
        "UPDATE secrets SET name = U&'old key!\\200B' WHERE org_id = $1",
        "INSERT INTO default_environments (org_id, name, production, position) VALUES ($1, U&'Pre prod\\200B', false, 0)",
    ] {
        sql::query(update).bind(a).execute(&mut c).await.unwrap();
    }
    sql::query("UPDATE environments SET name = U&'Old env\\200B' WHERE id = $1")
        .bind(env)
        .execute(&mut c)
        .await
        .unwrap();

    for (path, old) in [
        (&project_path, "Old payments\u{200b}"),
        (&env_path, "Old env\u{200b}"),
        (&secret_path, "old key!\u{200b}"),
    ] {
        let kept = json!({ "name": old, "description": "still editable" });
        let kept = call().patch(path, kept).await.expect(StatusCode::OK);
        assert_eq!(kept.body["description"], "still editable", "{path}");
        let renamed = call().patch(path, json!({ "name": "also bad!" })).await;
        renamed.expect(StatusCode::BAD_REQUEST);
    }

    // The workspace's default environments are sent as a whole list, old names included.
    let list = |new: &str| json!({ "items": [{ "name": "Pre prod\u{200b}" }, { "name": new }] });
    let bad = call().put(DEFAULTS, list("Also bad")).await;
    bad.expect(StatusCode::BAD_REQUEST);
    let good = call().put(DEFAULTS, list("qa")).await;
    assert_eq!(
        good.expect(StatusCode::OK).body["items"][0]["name"],
        "Pre prod\u{200b}"
    );
}

/// Right after Postgres restarts the pool holds connections it closed: the next requests take fresh ones.
#[tokio::test]
async fn requests_after_the_database_dropped_its_connections_are_answered() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    for round in 0..3 {
        // Several at once, so that the pool holds more than one connection.
        let ask = async || w.anonymous().dev(a).get("/v1/projects").await.status;
        let before = tokio::join!(ask(), ask(), ask(), ask());
        assert_eq!(before.0, StatusCode::OK);
        w.exec(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = current_database() AND pid <> pg_backend_pid()",
            &[],
        )
        .await;
        assert_eq!(ask().await, StatusCode::OK, "round {round}");
        assert_eq!(ask().await, StatusCode::OK, "round {round}");
    }
}

/// Postgres ends a session that sat idle for too long (`idle_session_timeout`, as in our cloud). The pool may not have
/// noticed, as in a process that was frozen in between: the next request takes a fresh connection.
#[tokio::test]
async fn a_request_after_the_database_ended_an_idle_connection_is_answered() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    w.exec(
        "ALTER ROLE locksmith_app SET idle_session_timeout = '200ms'",
        &[],
    )
    .await;
    // The setting holds for new connections, so the ones from before it go.
    w.exec(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = current_database() AND pid <> pg_backend_pid()",
        &[],
    )
    .await;
    let ask = async || w.anonymous().dev(a).get("/v1/projects").await.status;
    for round in 0..3 {
        assert_eq!(ask().await, StatusCode::OK, "round {round}");
        // Longer than Postgres waits, and shorter than the pool trusts a connection without asking it.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// Postgres text cannot hold a NUL character: the caller's mistake, not the server's.
#[tokio::test]
async fn a_nul_character_in_a_text_is_refused_as_bad_input() {
    let w = World::start().await;
    let (a, _) = two_orgs(&w).await;
    let bad = json!({ "name": "bot", "description": "x\u{0}" });
    let r = w.anonymous().dev(a).post("/v1/agents", bad).await;
    assert!(r.status.is_client_error(), "{}", r.status);
    assert!(r.body["detail"].as_str().unwrap().contains("NUL"));
}
