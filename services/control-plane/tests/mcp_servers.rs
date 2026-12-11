//! The org's MCP servers (`/v1/mcp-servers`): connecting, the access rules and who may write them, the gateway's
//! decisions, the check, one purpose per secret, and the move of the old `mcp` bindings (migration 0067).

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use common::people::{Call, ORG, Reply, World};
use ls_control_plane::auth::{OrgRole, ServiceToken};
use ls_control_plane::db::sql::{self, Row as _};
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use uuid::Uuid;

// A test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const SERVERS: &str = "/v1/mcp-servers";

/// Project roles from `project_members` rows given to a person directly, as the paid build reads them; owners and
/// admins are admins everywhere. The open build makes no member a project's admin.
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
            })
        })
    }
}

async fn world() -> World {
    World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(Arc::new(RowAccess))
    })
    .await
}

/// A workspace olga owns, with a project, an environment and three secrets.
struct Org {
    id: Uuid,
    secrets: [Uuid; 3],
}

async fn workspace(w: &World, name: &str) -> Org {
    w.person("olga").await;
    let r = w
        .as_("olga")
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let id = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    let mut c = w.pg.admin().await;
    let project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'p') RETURNING id")
            .bind(id)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let env: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e') RETURNING id",
    )
    .bind(id)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let mut secrets = [Uuid::nil(); 3];
    for (i, name) in ["one", "two", "three"].into_iter().enumerate() {
        secrets[i] = sql::query_scalar(
            "INSERT INTO secrets (org_id, project_id, environment_id, name) \
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(id)
        .bind(project)
        .bind(env)
        .bind(name)
        .fetch_one(&mut c)
        .await
        .unwrap();
    }
    Org { id, secrets }
}

/// A member of `org` with `role`.
async fn member(w: &World, org: Uuid, subject: &str, role: &str) -> Uuid {
    let p = w.person(subject).await;
    w.plant(org, p.id, role).await;
    p.id
}

/// An agent, connected by `person` when given (a user agent), else a service agent.
async fn agent(w: &World, org: Uuid, name: &str, person: Option<Uuid>) -> Uuid {
    let mut c = w.pg.admin().await;
    let id: Uuid = sql::query_scalar(
        "INSERT INTO agents (org_id, name, enrollment_hash) VALUES ($1, $2, '$argon2id$stub') \
         RETURNING id",
    )
    .bind(org)
    .bind(name)
    .fetch_one(&mut c)
    .await
    .unwrap();
    if let Some(p) = person {
        sql::query(
            "INSERT INTO agent_profiles (org_id, agent_id, connected_by, connected_at) \
             VALUES ($1, $2, $3, now())",
        )
        .bind(org)
        .bind(id)
        .bind(p)
        .execute(&mut c)
        .await
        .unwrap();
    }
    id
}

async fn project(w: &World, org: Uuid, name: &str) -> Uuid {
    let mut c = w.pg.admin().await;
    sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, $2) RETURNING id")
        .bind(org)
        .bind(name)
        .fetch_one(&mut c)
        .await
        .unwrap()
}

async fn group_of(w: &World, org: Uuid, name: &str, members: &[Uuid]) -> Uuid {
    let mut c = w.pg.admin().await;
    let g: Uuid =
        sql::query_scalar("INSERT INTO groups (org_id, name) VALUES ($1, $2) RETURNING id")
            .bind(org)
            .bind(name)
            .fetch_one(&mut c)
            .await
            .unwrap();
    for m in members {
        sql::query("INSERT INTO group_members (org_id, group_id, user_id) VALUES ($1, $2, $3)")
            .bind(org)
            .bind(g)
            .bind(m)
            .execute(&mut c)
            .await
            .unwrap();
    }
    g
}

fn custom(slug: &str, secret: Uuid) -> Value {
    json!({
        "slug": slug, "display_name": slug, "url": format!("https://mcp.example.com/{slug}"),
        "credential": { "auth": "secret_header", "secret_id": secret },
    })
}

fn open_server(slug: &str) -> Value {
    json!({
        "slug": slug, "display_name": slug, "url": format!("https://mcp.example.com/{slug}"),
        "credential": { "auth": "none" },
    })
}

/// A person's call in the org.
fn as_in<'w>(w: &'w World, who: &str, org: Uuid) -> Call<'w> {
    w.as_(who).org(org)
}

/// Olga connects a server and gets its uuid.
async fn connect(w: &World, org: Uuid, body: Value) -> Uuid {
    let r = as_in(w, "olga", org).post(SERVERS, body).await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

fn rules_uri(server: Uuid) -> String {
    format!("{SERVERS}/{server}/rules")
}

async fn add_rule(w: &World, who: &str, org: Uuid, server: Uuid, rule: Value) -> Reply {
    as_in(w, who, org).post(&rules_uri(server), rule).await
}

/// Olga adds a rule and gets its uuid.
async fn rule(w: &World, org: Uuid, server: Uuid, body: Value) -> Uuid {
    let r = add_rule(w, "olga", org, server, body).await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

#[track_caller]
fn problem(r: &Reply, status: StatusCode, kind: &str) {
    assert_eq!(r.status, status, "{}", r.body);
    assert_eq!(
        r.body["type"],
        format!("urn:locksmith:problem:{kind}"),
        "{}",
        r.body
    );
}

/// The gateway's call: the service token and the org it names.
fn gateway(w: &World, org: Uuid) -> Call<'_> {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header(ORG, &org.to_string())
}

fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

fn seen(name: &str, hash: char) -> Value {
    json!({ "name": name, "description_sha256": sha(hash) })
}

async fn decisions(w: &World, org: Uuid, server: Uuid, agent: Uuid, tools: Value) -> Value {
    let r = gateway(w, org)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": agent, "tools": tools }),
        )
        .await;
    r.expect(StatusCode::OK).body
}

/// `name -> (decision, reason)` of an answer's tools.
fn by_tool(answer: &Value) -> BTreeMap<String, (String, Option<String>)> {
    answer["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                (
                    t["decision"].as_str().unwrap().to_owned(),
                    t["reason"].as_str().map(str::to_owned),
                ),
            )
        })
        .collect()
}

fn d(decision: &str) -> (String, Option<String>) {
    (decision.to_owned(), None)
}

fn hidden(reason: &str) -> (String, Option<String>) {
    ("hide".to_owned(), Some(reason.to_owned()))
}

async fn review(w: &World, org: Uuid, server: Uuid, tool: &str, risk: &str) {
    as_in(w, "olga", org)
        .put(
            &format!("{SERVERS}/{server}/tools/{tool}/risk"),
            json!({ "risk": risk }),
        )
        .await
        .expect(StatusCode::OK);
}

async fn kinds(w: &World, org: Uuid) -> Vec<String> {
    w.ledger(org)
        .await
        .into_iter()
        .map(|e| e.0)
        .filter(|k| k.starts_with("mcp."))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Servers

#[tokio::test]
async fn an_owner_connects_lists_changes_and_removes_servers_with_a_ledger_event_each_time() {
    let w = world().await;
    let x = workspace(&w, "servers").await;
    let [s1, s2, _] = x.secrets;
    let olga = || as_in(&w, "olga", x.id);

    let made = olga().post(SERVERS, custom("linear", s1)).await;
    let made = made.expect(StatusCode::CREATED).body;
    assert_eq!(made["slug"], "linear");
    assert_eq!(made["catalog_key"], Value::Null);
    assert_eq!(made["url"], "https://mcp.example.com/linear");
    assert_eq!(made["auth"], "secret_header");
    assert_eq!(made["header"], "Authorization");
    assert_eq!(made["template"], "Bearer {secret}");
    assert_eq!(made["secret_version"], 1);
    assert_eq!(made["enabled"], true);
    assert_eq!(made["project_grant_max"], "read");
    assert_eq!(made["require_secret_grant"], false);
    let custom_id = w.internal_id(made["id"].as_str().unwrap()).await;
    assert_eq!(w.internal_id(made["secret_id"].as_str().unwrap()).await, s1);

    // A catalog server takes its URL and credential shape from the catalog.
    let gh = olga()
        .post(
            SERVERS,
            json!({
                "slug": "github", "display_name": "GitHub", "catalog_key": "github",
                "credential": { "auth": "secret_header", "secret_id": s2 },
            }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(gh["catalog_key"], "github");
    assert_eq!(gh["url"], "https://api.githubcopilot.com/mcp/");
    assert_eq!(gh["header"], "Authorization");
    let gh_id = w.internal_id(gh["id"].as_str().unwrap()).await;

    let list = olga().get(SERVERS).await.expect(StatusCode::OK).body;
    let slugs: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["github", "linear"]);

    let path = format!("{SERVERS}/{custom_id}");
    let got = olga().get(&path).await.expect(StatusCode::OK).body;
    assert_eq!(got["slug"], "linear");

    let changed = olga()
        .patch(
            &path,
            json!({ "display_name": "Linear", "url": "https://mcp.example.com/v2",
                    "enabled": false, "project_grant_max": "write" }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(changed["display_name"], "Linear");
    assert_eq!(changed["url"], "https://mcp.example.com/v2");
    assert_eq!(changed["enabled"], false);
    assert_eq!(changed["project_grant_max"], "write");
    // A catalog server's URL is the catalog's.
    let r = olga()
        .patch(
            &format!("{SERVERS}/{gh_id}"),
            json!({ "url": "https://evil.example.com/mcp" }),
        )
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");

    olga().delete(&path).await.expect(StatusCode::NO_CONTENT);
    olga().delete(&path).await.expect(StatusCode::NOT_FOUND);
    olga().get(&path).await.expect(StatusCode::NOT_FOUND);
    assert_eq!(
        w.count("deleted_rows", x.id, "table_name = 'mcp_servers'")
            .await,
        1
    );
    // Its secret is free again.
    olga()
        .post(SERVERS, custom("linear", s1))
        .await
        .expect(StatusCode::CREATED);

    assert_eq!(
        kinds(&w, x.id).await,
        [
            "mcp.server_added",
            "mcp.server_added",
            "mcp.server_changed",
            "mcp.server_removed",
            "mcp.server_added",
        ]
    );
    // No event carries the URL, header or template.
    let text = format!("{:?}", w.ledger(x.id).await);
    for word in ["example.com", "Bearer", "Authorization", "githubcopilot"] {
        assert!(!text.contains(word), "{word}");
    }
}

#[tokio::test]
async fn bad_servers_taken_slugs_and_used_secrets_are_refused_and_a_member_changes_nothing() {
    let w = world().await;
    let x = workspace(&w, "refuse").await;
    let [s1, s2, s3] = x.secrets;
    member(&w, x.id, "carol", "member").await;
    let olga = || as_in(&w, "olga", x.id);

    // A member connects, changes and removes nothing.
    let r = as_in(&w, "carol", x.id)
        .post(SERVERS, custom("linear", s1))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let id = connect(&w, x.id, custom("linear", s1)).await;
    let path = format!("{SERVERS}/{id}");
    let carol = || as_in(&w, "carol", x.id);
    carol().get(&path).await.expect(StatusCode::OK);
    carol()
        .patch(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    carol().delete(&path).await.expect(StatusCode::FORBIDDEN);

    // The same slug, and the same secret on a second server.
    let r = olga().post(SERVERS, custom("linear", s2)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let r = olga().post(SERVERS, custom("other", s1)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    // ... and moved onto another server with a new credential.
    let other = connect(&w, x.id, custom("other", s2)).await;
    let r = olga()
        .patch(
            &format!("{SERVERS}/{other}"),
            json!({ "credential": { "auth": "secret_header", "secret_id": s1 } }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");

    // A secret that has a gateway binding.
    let binding = json!({ "kind": "http", "name": "stripe", "spec": {
        "secret_id": s3, "origin": "https://api.stripe.com",
        "header": "Authorization", "template": "Bearer {secret}",
    }});
    olga()
        .post("/v1/gateway-bindings", binding)
        .await
        .expect(StatusCode::CREATED);
    let r = olga().post(SERVERS, custom("bound", s3)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");

    let with = |field: &str, value: Value| {
        let mut b = custom("bad", Uuid::now_v7());
        b[field] = value;
        b
    };
    for body in [
        with("url", json!("http://mcp.example.com/mcp")),
        with("url", json!("https://mcp.example.com/mcp?token=1")),
        with("url", json!("https://user:pw@mcp.example.com/mcp")),
        with("url", json!("https://mcp.example.com/mcp#frag")),
        with("slug", json!("Bad Slug")),
        with("display_name", json!(" ")),
        with("catalog_key", json!("nope")),
        with("credential", json!({ "auth": "none", "secret_id": s1 })),
        with("credential", json!({ "auth": "secret_header" })),
        with("extra", json!(1)),
        json!({
            "slug": "gh", "display_name": "GitHub", "catalog_key": "github",
            "url": "https://mcp.example.com/gh", "credential": { "auth": "none" },
        }),
        json!({ "slug": "nourl", "display_name": "x", "credential": { "auth": "none" } }),
    ] {
        let r = olga().post(SERVERS, body.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.body);
        assert_eq!(r.body["type"], "urn:locksmith:problem:validation", "{body}");
    }
    // A secret of another org is not this org's.
    let y = workspace(&w, "refuse-other").await;
    let r = olga().post(SERVERS, custom("theirs", y.secrets[0])).await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    // `auth: none` serves with no secret.
    let none = olga()
        .post(SERVERS, open_server("open"))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(none["secret_id"], Value::Null);
    assert_eq!(none["header"], Value::Null);
    assert_eq!(
        kinds(&w, x.id).await,
        ["mcp.server_added", "mcp.server_added", "mcp.server_added"]
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Rules

#[tokio::test]
async fn who_may_write_which_rule() {
    let w = world().await;
    let x = workspace(&w, "rules").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let dave = member(&w, x.id, "dave", "member").await;
    let erin = member(&w, x.id, "erin", "member").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let mine = project(&w, x.id, "mine").await;
    let theirs = project(&w, x.id, "theirs").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, id, $2, 'admin' FROM projects WHERE id = $1",
        &[mine, carol],
    )
    .await;
    let daves = agent(&w, x.id, "daves", Some(dave)).await;
    let bobs = agent(&w, x.id, "bobs", Some(bob)).await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let group = group_of(&w, x.id, "devs", &[carol]).await;
    // The gateway reports three tools; olga reviews two.
    decisions(
        &w,
        x.id,
        server,
        service,
        json!([seen("r1", 'a'), seen("w1", 'b'), seen("u1", 'c')]),
    )
    .await;
    review(&w, x.id, server, "r1", "read").await;
    review(&w, x.id, server, "w1", "write").await;

    // An owner writes any rule but a group's, which is the Team plan's.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let group_rule =
        json!({ "subject_kind": "group", "subject_id": group, "tools": "all", "effect": "allow" });
    let r = add_rule(&w, "olga", x.id, server, group_rule.clone()).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");

    // A project's admin: their project, reviewed tools up to the server's `project_grant_max` (read), any deny.
    let carol_rule = async |body: Value| add_rule(&w, "carol", x.id, server, body).await;
    let proj = |tools: Value, effect: &str| {
        let mut b = json!({ "subject_kind": "project", "subject_id": mine, "effect": effect });
        for (k, v) in tools.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    carol_rule(proj(
        json!({ "tools": "risk", "risk_max": "read" }),
        "allow",
    ))
    .await
    .expect(StatusCode::CREATED);
    carol_rule(proj(
        json!({ "tools": "named", "tool_names": ["r1"] }),
        "approve",
    ))
    .await
    .expect(StatusCode::CREATED);
    for (tools, effect) in [
        (json!({ "tools": "risk", "risk_max": "write" }), "allow"),
        (json!({ "tools": "all" }), "allow"),
        (json!({ "tools": "all" }), "approve"),
        (json!({ "tools": "named", "tool_names": ["w1"] }), "allow"),
        (json!({ "tools": "named", "tool_names": ["u1"] }), "allow"),
        (
            json!({ "tools": "named", "tool_names": ["r1", "never-seen"] }),
            "allow",
        ),
    ] {
        let body = proj(tools, effect);
        let r = carol_rule(body.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{body}: {}", r.body);
        assert_eq!(
            r.body["type"], "urn:locksmith:problem:policy-denied",
            "{body}"
        );
    }
    carol_rule(proj(json!({ "tools": "all" }), "deny"))
        .await
        .expect(StatusCode::CREATED);
    // Not another project, not everyone, not a group.
    let mut other_project = proj(json!({ "tools": "all" }), "deny");
    other_project["subject_id"] = json!(theirs);
    // A project she does not see is not found.
    let r = carol_rule(other_project).await;
    problem(&r, StatusCode::NOT_FOUND, "not-found");
    let r =
        carol_rule(json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny" })).await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    let r = carol_rule(group_rule.clone()).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    // With `project_grant_max: none` a project's admin only denies.
    as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "project_grant_max": "none" }),
        )
        .await
        .expect(StatusCode::OK);
    let r = carol_rule(proj(
        json!({ "tools": "risk", "risk_max": "read" }),
        "allow",
    ))
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    carol_rule(proj(
        json!({ "tools": "named", "tool_names": ["w1"] }),
        "deny",
    ))
    .await
    .expect(StatusCode::CREATED);

    // A member narrows an agent they connected: deny or approve, never allow, and nothing on another's agent.
    let dave_rule = async |agent: Uuid, effect: &str| {
        add_rule(
            &w,
            "dave",
            x.id,
            server,
            json!({ "subject_kind": "agent", "subject_id": agent, "tools": "all", "effect": effect }),
        )
        .await
    };
    let dave_deny = dave_rule(daves, "deny")
        .await
        .expect(StatusCode::CREATED)
        .body;
    dave_rule(daves, "approve")
        .await
        .expect(StatusCode::CREATED);
    problem(
        &dave_rule(daves, "allow").await,
        StatusCode::FORBIDDEN,
        "policy-denied",
    );
    for a in [bobs, service] {
        for effect in ["deny", "approve", "allow"] {
            problem(
                &dave_rule(a, effect).await,
                StatusCode::FORBIDDEN,
                "policy-denied",
            );
        }
    }
    let r = add_rule(
        &w,
        "dave",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny" }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    // Removing his own deny widens his agent: that takes what an allow would.
    let deny_id = w.internal_id(dave_deny["id"].as_str().unwrap()).await;
    let r = as_in(&w, "dave", x.id)
        .delete(&format!("{}/{deny_id}", rules_uri(server)))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");

    // A steward writes any rule but a group's, turns the server off, and changes nothing else.
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, group_of(&w, x.id, "stewards", &[erin]).await],
    )
    .await;
    add_rule(
        &w,
        "erin",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await
    .expect(StatusCode::CREATED);
    add_rule(
        &w,
        "erin",
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": bobs, "tools": "all", "effect": "allow" }),
    )
    .await
    .expect(StatusCode::CREATED);
    let r = add_rule(&w, "erin", x.id, server, group_rule).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    as_in(&w, "erin", x.id)
        .delete(&format!("{}/{deny_id}", rules_uri(server)))
        .await
        .expect(StatusCode::NO_CONTENT);
    let erin_ = || as_in(&w, "erin", x.id);
    let path = format!("{SERVERS}/{server}");
    let off = erin_()
        .patch(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(off.body["enabled"], false);
    for body in [
        json!({ "url": "https://evil.example.com/mcp" }),
        json!({ "display_name": "mine" }),
        json!({ "project_grant_max": "destructive" }),
        json!({ "credential": { "auth": "none" } }),
    ] {
        erin_()
            .patch(&path, body)
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    erin_().delete(&path).await.expect(StatusCode::FORBIDDEN);
    // A steward reviews tools; a member does not.
    erin_()
        .put(
            &format!("{path}/tools/u1/risk"),
            json!({ "risk": "destructive" }),
        )
        .await
        .expect(StatusCode::OK);
    as_in(&w, "dave", x.id)
        .put(&format!("{path}/tools/u1/risk"), json!({ "risk": "read" }))
        .await
        .expect(StatusCode::FORBIDDEN);

    // Every member reads the rules.
    let listed = as_in(&w, "dave", x.id)
        .get(&rules_uri(server))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(listed["items"].as_array().unwrap().len(), 8);
    let k = kinds(&w, x.id).await;
    assert_eq!(k.iter().filter(|k| *k == "mcp.rule_added").count(), 9);
    assert_eq!(k.iter().filter(|k| *k == "mcp.rule_removed").count(), 1);
    assert_eq!(k.iter().filter(|k| *k == "mcp.tool_reviewed").count(), 3);
}

// ---------------------------------------------------------------------------------------------------------------
// Decisions

#[tokio::test]
async fn the_gateway_gets_each_tools_decision_and_the_check_agrees() {
    let w = world().await;
    let x = workspace(&w, "decide").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let service = agent(&w, x.id, "ci", None).await;
    let users = agent(&w, x.id, "bobs", Some(bob)).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let tools = json!([
        seen("read_x", 'a'),
        seen("write_y", 'b'),
        seen("del_z", 'c')
    ]);

    // No rule: nothing, and the tools are kept unreviewed.
    let none = decisions(&w, x.id, server, service, tools.clone()).await;
    assert_eq!(none["reachable"], false);
    assert!(by_tool(&none).values().all(|v| *v == hidden("no_rule")));
    assert_eq!(
        w.count(
            "mcp_server_tools",
            x.id,
            "risk = 'unreviewed' AND reviewed_at IS NULL"
        )
        .await,
        3
    );
    let listed = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(listed["items"].as_array().unwrap().len(), 3);

    let everyone = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await;
    let denied = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["del_z"], "effect": "deny" }),
    )
    .await;
    // A deny beats an allow, however specific the allow.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": service, "tools": "named",
                "tool_names": ["read_x", "del_z"], "effect": "allow" }),
    )
    .await;
    // On a user agent the agent's own rule only narrows.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": users, "tools": "named",
                "tool_names": ["read_x"], "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user_agents", "tools": "named", "tool_names": ["write_y"],
                "effect": "allow" }),
    )
    .await;

    let svc = decisions(&w, x.id, server, service, tools.clone()).await;
    assert_eq!(svc["reachable"], true);
    assert_eq!(
        by_tool(&svc),
        BTreeMap::from([
            ("read_x".to_owned(), d("allow")),
            ("write_y".to_owned(), d("approve")),
            ("del_z".to_owned(), hidden("denied")),
        ])
    );
    let rule_of = |answer: &Value, tool: &str| {
        answer["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap()["rule_id"]
            .clone()
    };
    assert_eq!(rule_of(&svc, "write_y"), json!(everyone));
    assert_eq!(rule_of(&svc, "del_z"), json!(denied));
    let usr = decisions(&w, x.id, server, users, tools.clone()).await;
    assert_eq!(usr["reachable"], true);
    assert_eq!(
        by_tool(&usr),
        BTreeMap::from([
            ("read_x".to_owned(), d("approve")),
            ("write_y".to_owned(), d("allow")),
            ("del_z".to_owned(), hidden("denied")),
        ])
    );

    // The check a person runs gives the same answers.
    for (agent, expected) in [(service, &svc), (users, &usr)] {
        let check = as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/check?agent_id={agent}"))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(check["reachable"], expected["reachable"]);
        assert_eq!(by_tool(&check), by_tool(expected));
        for tool in ["read_x", "write_y", "del_z"] {
            let (a, b) = (rule_of(&check, tool), rule_of(expected, tool));
            match (a.as_str(), b.as_str()) {
                (Some(a), Some(b)) => assert_eq!(w.internal_id(a).await, w.internal_id(b).await),
                _ => assert_eq!(a, b),
            }
        }
    }
    // Another org's agent is not this org's.
    let y = workspace(&w, "decide-other").await;
    let stranger = agent(&w, y.id, "stranger", None).await;
    let r = gateway(&w, x.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": stranger, "tools": [] }),
        )
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    // Nor is its server.
    let r = gateway(&w, y.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": stranger, "tools": [] }),
        )
        .await;
    r.expect(StatusCode::NOT_FOUND);
    // A person's credential is not the gateway's.
    let r = as_in(&w, "olga", x.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": service, "tools": [] }),
        )
        .await;
    r.expect(StatusCode::UNAUTHORIZED);

    // A server that is off: no agent reaches it.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    let off = decisions(&w, x.id, server, service, tools).await;
    assert_eq!(off["reachable"], false);
    assert!(by_tool(&off).values().all(|v| *v == hidden("server_off")));
}

#[tokio::test]
async fn a_tool_whose_description_changes_goes_back_to_unreviewed_and_a_risk_rule_stops_covering_it()
 {
    let w = world().await;
    let x = workspace(&w, "drift").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
    )
    .await;
    let first = decisions(&w, x.id, server, service, json!([seen("t1", 'a')])).await;
    assert_eq!(by_tool(&first)["t1"], hidden("no_rule"));
    review(&w, x.id, server, "t1", "read").await;
    let reviewed = decisions(&w, x.id, server, service, json!([seen("t1", 'a')])).await;
    assert_eq!(by_tool(&reviewed)["t1"], d("allow"));
    assert_eq!(reviewed["reachable"], true);

    let changed = decisions(&w, x.id, server, service, json!([seen("t1", 'b')])).await;
    assert_eq!(by_tool(&changed)["t1"], hidden("no_rule"));
    let tools = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    let t1 = &tools["items"][0];
    assert_eq!(t1["risk"], "unreviewed");
    assert_eq!(t1["reviewed_at"], Value::Null);
    assert_ne!(t1["changed_at"], Value::Null);
    // A review above the rule's risk still does not cover it.
    review(&w, x.id, server, "t1", "write").await;
    let write = decisions(&w, x.id, server, service, json!([seen("t1", 'b')])).await;
    assert_eq!(by_tool(&write)["t1"], hidden("no_rule"));
    // A tool the gateway never reported cannot be reviewed.
    as_in(&w, "olga", x.id)
        .put(
            &format!("{SERVERS}/{server}/tools/never/risk"),
            json!({ "risk": "read" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    // Bad reports are refused whole.
    for bad in [
        json!([{ "name": "bad name" }]),
        json!([{ "name": "t", "description_sha256": "ABC" }]),
        json!([{ "name": "t", "extra": 1 }]),
    ] {
        let r = gateway(&w, x.id)
            .post(
                &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
                json!({ "agent_id": service, "tools": bad }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// One purpose per secret

#[tokio::test]
async fn a_servers_secret_gets_no_binding_no_pin_and_no_relay_grant() {
    let w = world().await;
    let x = workspace(&w, "purpose").await;
    let [s1, s2, _] = x.secrets;
    let service = agent(&w, x.id, "ci", None).await;
    connect(&w, x.id, custom("linear", s1)).await;
    let olga = || as_in(&w, "olga", x.id);

    let spec = json!({
        "secret_id": s1, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let mut pin = spec.clone();
    pin["agent_id"] = json!(service);
    let r = gateway(&w, x.id)
        .post("/internal/v1/gateway/org-bindings/pin", pin)
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let grants = format!("/v1/agents/{service}/grants");
    let r = olga().post(&grants, json!({ "secret_id": s1 })).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(w.count("gateway_binding_defs", x.id, "true").await, 0);
    assert_eq!(w.count("agent_grants", x.id, "true").await, 0);

    // A server moved from an old binding still asks for a relay grant on its secret.
    let moved = connect(&w, x.id, custom("moved", s2)).await;
    w.exec(
        "UPDATE mcp_servers SET require_secret_grant = true WHERE id = $1",
        &[moved],
    )
    .await;
    olga()
        .post(&grants, json!({ "secret_id": s2 }))
        .await
        .expect(StatusCode::CREATED);
    // It still gets no binding.
    let mut spec2 = spec.clone();
    spec2["secret_id"] = json!(s2);
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec2 }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

// ---------------------------------------------------------------------------------------------------------------
// Migration 0067

#[tokio::test]
async fn migration_0067_moves_an_mcp_binding_to_a_server_with_rules() {
    use ls_control_plane::migrate;
    use sqlx_core::migrate::Migrator;
    use sqlx_postgres::PgPoolOptions;

    let pg = common::Pg::start().await;
    let all = migrate::migrator();
    let before =
        Migrator::with_migrations(all.iter().filter(|m| m.version < 67).cloned().collect());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pg.bootstrap())
        .await
        .unwrap();
    before.run(&pool).await.unwrap();
    pool.close().await;

    let mut c = pg.admin().await;
    let org: Uuid = sql::query_scalar("INSERT INTO orgs (name) VALUES ('moved') RETURNING id")
        .fetch_one(&mut c)
        .await
        .unwrap();
    let project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'p') RETURNING id")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let env: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let secret: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) \
         VALUES ($1, $2, $3, 'TOKEN') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .bind(env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let spec = json!({
        "url": "https://mcp.example.com/mcp", "secret_id": secret, "header": "Authorization",
        "template": "Bearer {secret}", "default": "hold", "tools": { "a": "allow", "b": "deny" },
    });
    sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec) VALUES ($1, 'mcp', 'linear', $2::jsonb)",
    )
    .bind(org)
    .bind(spec.to_string())
    .execute(&mut c)
    .await
    .unwrap();

    migrate::run(pg.bootstrap()).await.unwrap();

    let count: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers WHERE org_id = $1")
        .bind(org)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let row = sql::query(
        "SELECT id, slug, source, auth, secret_id, header, template, require_secret_grant \
         FROM mcp_servers WHERE org_id = $1",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let text = |column: &str| row.get::<String, _>(column);
    assert_eq!(
        [
            text("slug"),
            text("source"),
            text("auth"),
            text("header"),
            text("template")
        ],
        [
            "linear",
            "custom",
            "secret_header",
            "Authorization",
            "Bearer {secret}"
        ]
    );
    assert_eq!(row.get::<Option<Uuid>, _>("secret_id"), Some(secret));
    assert!(row.get::<bool, _>("require_secret_grant"));
    let server: Uuid = row.get("id");
    let mut rules: Vec<(String, String, Vec<String>, String)> = sql::query_as(
        "SELECT subject_kind, tools, tool_names, effect FROM mcp_access_rules WHERE server_id = $1",
    )
    .bind(server)
    .fetch_all(&mut c)
    .await
    .unwrap();
    rules.sort();
    let row = |tools: &str, names: &[&str], effect: &str| {
        (
            "everyone".to_owned(),
            tools.to_owned(),
            names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            effect.to_owned(),
        )
    };
    assert_eq!(
        rules,
        [
            row("all", &[], "approve"),
            row("named", &["a"], "allow"),
            row("named", &["b"], "deny"),
        ]
    );
    let left: i64 =
        sql::query_scalar("SELECT count(*) FROM gateway_binding_defs WHERE kind = 'mcp'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(left, 0);
}
