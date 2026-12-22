//! What an owner, an admin, a member and the development caller are answered on every route: `authz_matrix.json`
//! holds the status of each, so a change to who may do what shows up in review.
//!
//! Each operation is called with a body made from its schema's required fields ([`example`], [`body_of`]), once with ids
//! that do not exist and (when it has ids) once with a new project, environment, secret, agent, grant and member of the
//! caller's workspace. A check that needs more than that
//! (a session, a connection, an approval) is covered by the tests of its own route.
//!
//! Run with `UPDATE_AUTHZ_MATRIX=1` to rewrite the file.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::http::Method;
use common::people::{DEV_ORG, ORG, World};
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::{self, AgentOAuth, AppState};
use ls_control_plane::authz::routes::{Need, need_of};
use ls_control_plane::db::sql::{self, PgConnection};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Each caller, with a workspace of their own so that no call changes what another sees.
const CALLERS: [&str; 4] = ["owner", "admin", "member", "dev"];
/// These change what every later request of the workspace is answered, so they run last.
const LAST: [&str; 4] = ["pause", "holds", "/orgs/", "/v1/me"];

/// Fields [`example`] cannot guess: operation, field, JSON value.
const BODIES: &[(&str, &str, &str)] = &[
    ("block_agent", "duration", r#""1h""#),
    ("block_member_agents", "duration", r#""1h""#),
    ("change_access_grant", "can_write", "true"),
    ("create_secret", "name", r#""EXAMPLE""#),
    (
        "create_mcp_server",
        "url",
        r#""https://mcp.example.test/mcp""#,
    ),
    (
        "probe_mcp_server",
        "url",
        r#""https://mcp.example.test/mcp""#,
    ),
    // The workspace starts without GitHub sign-in, so these rules loosen it.
    ("set_sign_in_rules", "require_email_code", "false"),
    ("create_workload_identity", "issuer_kind", r#""github""#),
    ("update_environment", "description", r#""new""#),
    ("update_project", "description", r#""new""#),
    ("update_secret", "description", r#""new""#),
    (
        "create_gateway_binding",
        "spec",
        r#"{"host": "api.example.test"}"#,
    ),
    ("set_mcp_server_icon", "icon", PNG),
    ("set_project_avatar", "avatar", PNG),
    ("set_org_icon", "icon", PNG),
    ("set_my_avatar", "avatar", PNG),
];
/// Signed-in routes that answer something else first: an invite's token is looked at before its user, and with dev auth
/// on (never in production) a workspace can be made by nobody.
const EARLY: [&str; 2] = ["accept_invite", "create_org"];
const PNG: &str = "\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==\"";

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5a; 32])).unwrap();
    s.with_agent_signer(signer)
        .with_agent_oauth(AgentOAuth::new("https://console.example.test", None))
}

/// A value the schema accepts: each required field, the first choice of an enum, and `ids` for a field named like one.
fn example(spec: &Value, schema: &Value, name: &str, ids: &BTreeMap<String, String>) -> Value {
    if let Some(target) = schema["$ref"].as_str() {
        let target = spec.pointer(target.trim_start_matches('#')).unwrap();
        return example(spec, target, name, ids);
    }
    if let Some(first) = schema["enum"].get(0) {
        return first.clone();
    }
    for of in ["oneOf", "anyOf"] {
        if let Some(first) = schema[of]
            .as_array()
            .and_then(|a| a.iter().find(|s| s["type"] != "null"))
        {
            return example(spec, first, name, ids);
        }
    }
    let kind = schema["type"]
        .as_str()
        .or_else(|| schema["type"][0].as_str())
        .unwrap_or("object");
    match kind {
        "string" => match ids.get(name) {
            Some(id) => json!(id),
            None if name.ends_with("_id") => json!(Uuid::from_u128(1)),
            None if name == "email" => json!("someone@acme.test"),
            None => json!("example"),
        },
        "integer" | "number" => json!(schema["minimum"].as_i64().unwrap_or(1).max(1)),
        "boolean" => json!(true),
        "array" => {
            let singular = name.strip_suffix('s').unwrap_or(name);
            json!([example(spec, &schema["items"], singular, ids)])
        }
        _ => {
            let required = schema["required"].as_array().cloned().unwrap_or_default();
            let mut out = serde_json::Map::new();
            for field in required.iter().filter_map(Value::as_str) {
                let of = &schema["properties"][field];
                out.insert(field.to_owned(), example(spec, of, field, ids));
            }
            Value::Object(out)
        }
    }
}

/// The body for operation `id`. The ones a schema cannot describe are written out.
fn body_of(spec: &Value, op: &Value, id: &str, ids: &BTreeMap<String, String>) -> Value {
    let schema = &op["requestBody"]["content"]["application/json"]["schema"];
    let mut body = match schema {
        Value::Null => json!({}),
        s => example(spec, s, "", ids),
    };
    for (name, field, value) in BODIES {
        if *name == id {
            body[*field] = serde_json::from_str(value).unwrap();
        }
    }
    body
}

/// Every public operation: its id, method, path and definition.
fn operations(spec: &Value) -> Vec<(String, Method, String, Value)> {
    let mut ops = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        if path.starts_with("/internal/") {
            continue;
        }
        for (method, op) in item.as_object().unwrap() {
            let method: Method = method.to_uppercase().parse().unwrap();
            ops.push((
                op["operationId"].as_str().unwrap().to_owned(),
                method,
                path.clone(),
                op.clone(),
            ));
        }
    }
    ops.sort_by_key(|(id, m, path, _)| {
        let last = LAST.iter().any(|l| path.contains(l));
        (id == "delete_org", last, m != Method::GET, id.clone())
    });
    ops
}

/// New rows in `org`: path parameter name to public id. The agent identity and its grant are another member's.
async fn seed(c: &mut PgConnection, org: Uuid) -> BTreeMap<String, String> {
    let tag = Uuid::now_v7().simple().to_string();
    let rows: Vec<(String, String)> = sql::query_as(
        "WITH project AS (INSERT INTO projects (org_id, name) VALUES ($1, 'p' || $2) RETURNING id, public_id), \
              environment AS (INSERT INTO environments (org_id, project_id, name) \
                  SELECT $1, id, 'dev' FROM project RETURNING id, project_id, public_id), \
              secret AS (INSERT INTO secrets (org_id, project_id, environment_id, name) \
                  SELECT $1, project_id, id, 'KEY' FROM environment RETURNING id, public_id), \
              person AS (INSERT INTO users (issuer, subject, email_verified) VALUES ('matrix', $2, true) \
                  RETURNING id, public_id), \
              membership AS (INSERT INTO memberships (org_id, user_id, role) SELECT $1, id, 'member' FROM person), \
              agent AS (INSERT INTO agents (org_id, name, created_by) SELECT $1, 'a' || $2, id FROM person \
                  RETURNING id, public_id), \
              given AS (INSERT INTO agent_grants (org_id, agent_id, secret_id) \
                  SELECT $1, agent.id, secret.id FROM agent, secret RETURNING public_id) \
         SELECT 'project_id', public_id FROM project UNION ALL SELECT 'environment_id', public_id FROM environment \
         UNION ALL SELECT 'secret_id', public_id FROM secret UNION ALL SELECT 'user_id', public_id FROM person \
         UNION ALL SELECT 'agent_id', public_id FROM agent UNION ALL SELECT 'grant_id', public_id FROM given",
    )
    .bind(org)
    .bind(tag)
    .fetch_all(c)
    .await
    .unwrap();
    rows.into_iter().collect()
}

/// `path` with each `{name}` filled from `ids`, else with something that does not exist. Whether an id was used.
fn fill(path: &str, ids: &BTreeMap<String, String>) -> (String, bool) {
    let mut used = false;
    let parts: Vec<String> = path
        .split('/')
        .map(|part| {
            let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) else {
                return part.to_owned();
            };
            if let Some(id) = ids.get(name) {
                used = true;
                return id.clone();
            }
            match name {
                "version" => "1".to_owned(),
                "layer" => "org".to_owned(),
                _ => Uuid::from_u128(1).to_string(),
            }
        })
        .collect();
    (parts.join("/"), used)
}

/// The status `caller` is answered on every operation.
async fn answers(w: &World, caller: &'static str) -> BTreeMap<String, u16> {
    let people = format!("{caller}-boss");
    let boss = w.person(&people).await;
    let me = w.person(caller).await;
    // The caller owns nothing here but what their role gives: the workspace is another user's.
    if caller != "dev" {
        w.plant(boss.org, me.id, caller).await;
    }
    // One connection and one lookup of the workspace's public id: a new connection for each is slow in a test build.
    let mut admin = w.pg.admin().await;
    sql::query("UPDATE orgs SET allow_github = false WHERE id = $1")
        .bind(boss.org)
        .execute(&mut admin)
        .await
        .unwrap();
    let public = w.public_id("orgs", boss.org).await;
    let bearer = format!("Bearer {}", w.token(caller));
    let mut out = BTreeMap::new();
    let spec = app::openapi();
    for (id, method, path, op) in operations(&spec) {
        for kind in ["missing", "real"] {
            let ids = match kind {
                "real" if path.contains('{') => {
                    let mut ids = seed(&mut admin, boss.org).await;
                    ids.insert("org_id".to_owned(), public.clone());
                    let key = match id.as_str() {
                        "set_policy" => "protect_production",
                        _ => "admin.matrix",
                    };
                    ids.insert("key".to_owned(), key.to_owned());
                    ids
                }
                _ => BTreeMap::new(),
            };
            let (uri, used) = fill(&path, &ids);
            if kind == "real" && !used {
                continue;
            }
            let call = match caller {
                "dev" => w.anonymous().header(DEV_ORG, &public),
                _ => w
                    .anonymous()
                    .header("authorization", &bearer)
                    .header(ORG, &public),
            };
            let body = (method != Method::GET && method != Method::DELETE)
                .then(|| body_of(&spec, &op, &id, &ids));
            let r = call.send(method.clone(), &uri, body).await;
            out.insert(format!("{id} {kind}"), r.status.as_u16());
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_answers_each_role_as_recorded() {
    let w = World::start_with(configure).await;
    let [owner, admin, member, dev] = CALLERS;
    let (owner, admin, member, dev) = tokio::join!(
        answers(&w, owner),
        answers(&w, admin),
        answers(&w, member),
        answers(&w, dev)
    );
    // A route that asks for a permission refuses a member whatever they send, whether or not the thing exists.
    for (op, status) in &member {
        let (id, _) = op.split_once(' ').unwrap();
        if let Some(Need::Permission(p)) = need_of(id) {
            assert_eq!(
                *status,
                403,
                "{op} asks for {} and answered a member",
                p.key()
            );
        }
    }
    // One line per operation: [owner, admin, member, dev].
    let mut text = String::from("{\n");
    let last = owner.len() - 1;
    for (i, (op, status)) in owner.iter().enumerate() {
        let row = json!([status, admin[op], member[op], dev[op]]);
        let end = if i == last { "\n" } else { ",\n" };
        text.push_str(&format!("  {}: {row}{end}", Value::from(op.as_str())));
    }
    text.push_str("}\n");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/authz_matrix.json");
    if std::env::var_os("UPDATE_AUTHZ_MATRIX").is_some_and(|v| v == "1") {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let recorded = std::fs::read_to_string(&path).unwrap_or_default();
    let changed: Vec<String> = text
        .lines()
        .filter(|l| !recorded.lines().any(|r| r == *l))
        .map(str::to_owned)
        .chain(
            recorded
                .lines()
                .filter(|r| !text.lines().any(|l| l == *r))
                .map(|r| format!("recorded: {r}")),
        )
        .collect();
    assert!(
        changed.is_empty(),
        "who may do what changed ([owner, admin, member, dev]):\n{}\nIf that is intended, run: \
         UPDATE_AUTHZ_MATRIX=1 cargo test -p ls-control-plane --test authz_matrix",
        changed.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_public_routes_answer_a_request_that_is_not_signed_in() {
    let w = World::start_with(configure).await;
    let spec = app::openapi();
    let mut open = Vec::new();
    for (id, method, path, op) in operations(&spec) {
        if need_of(&id) == Some(Need::Public) || EARLY.contains(&id.as_str()) {
            continue;
        }
        let none = BTreeMap::new();
        let body = (method != Method::GET && method != Method::DELETE)
            .then(|| body_of(&spec, &op, &id, &none));
        let r = w
            .anonymous()
            .send(method, &fill(&path, &none).0, body)
            .await;
        if r.status != 401 {
            open.push(format!("{id}: {}", r.status));
        }
    }
    assert!(open.is_empty(), "not declared public:\n{}", open.join("\n"));
}
