//! The MCP servers' test world (`/v1/mcp-servers`): a workspace with secrets, members, agents, projects and groups,
//! servers and rules, and the gateway's decisions call. Used by `mcp_servers.rs` and `mcp_policy_matrix.rs`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use ls_control_plane::auth::{OrgRole, ServiceToken};
use ls_control_plane::db::sql;
use ls_control_plane::mcp_check::{CheckFuture, CheckedTool, McpCheck, Outcome};
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use uuid::Uuid;

use super::people::{Call, ORG, Reply, World};

// A test-only token value.
pub const TOKEN: &str = "test-only-gateway-service-token-0123456789";
pub const SERVERS: &str = "/v1/mcp-servers";

/// Project roles from `project_members` rows given to a person directly, as the paid build reads them; owners and
/// admins are admins everywhere. The open build makes no member a project's admin.
pub struct RowAccess;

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

/// [`RowAccess`] in a build that knows who a user reports to: `managers` says whose manager each user has.
#[derive(Default)]
pub struct ManagedAccess {
    pub managers: Mutex<BTreeMap<Uuid, Uuid>>,
}

impl ManagedAccess {
    pub fn reports(&self, user: Uuid, manager: Uuid) {
        self.managers.lock().unwrap().insert(user, manager);
    }
}

impl ProjectAccessSource for ManagedAccess {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        RowAccess.scope(c, caller)
    }

    fn manager_of<'a>(
        &'a self,
        c: &'a mut PgConnection,
        _: Uuid,
        user: Uuid,
    ) -> AccessFuture<'a, Option<Uuid>> {
        let manager = self.managers.lock().unwrap().get(&user).copied();
        Box::pin(async move {
            let logged: bool = sql::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM audit_events WHERE xmin = pg_current_xact_id()::xid)",
            )
            .fetch_one(c)
            .await?;
            assert!(
                !logged,
                "manager_of after an audit event deadlocks with a sync"
            );
            Ok(manager)
        })
    }

    fn reports_of<'a>(
        &'a self,
        _: &'a mut PgConnection,
        _: Uuid,
        user: Uuid,
    ) -> AccessFuture<'a, Vec<Uuid>> {
        let all = self.managers.lock().unwrap();
        let reports = all.iter().filter(|(_, m)| **m == user).map(|(u, _)| *u);
        let reports = reports.collect();
        Box::pin(async move { Ok(reports) })
    }
}

/// The gateway's check, faked: it answers what the test set (no tools, at first) and keeps each check it ran.
#[derive(Default)]
pub struct FakeCheck {
    pub answer: Mutex<Option<Outcome>>,
    /// Given once, before `answer`.
    pub first: Mutex<Option<Outcome>>,
    pub ran: Mutex<Vec<(Uuid, Uuid)>>,
}

impl FakeCheck {
    pub fn lists(&self, names: &[&str]) {
        let tools = names
            .iter()
            .map(|n| CheckedTool {
                name: (*n).to_owned(),
                title: None,
                description_sha256: Some(sha('a')),
                description: Some(format!("{n} does one thing")),
                read_only_hint: Some(true),
                destructive_hint: None,
                input_schema: None,
            })
            .collect();
        *self.answer.lock().unwrap() = Some(Outcome::Tools(tools));
    }

    /// Fails the next check only.
    pub fn fails_once(&self, reason: &str) {
        *self.first.lock().unwrap() = Some(Outcome::Failed(reason.to_owned()));
    }

    pub fn fails(&self, reason: &str) {
        *self.answer.lock().unwrap() = Some(Outcome::Failed(reason.to_owned()));
    }
}

impl McpCheck for FakeCheck {
    fn run(&self, org_id: Uuid, check_id: Uuid) -> CheckFuture<'_> {
        self.ran.lock().unwrap().push((org_id, check_id));
        if let Some(first) = self.first.lock().unwrap().take() {
            return Box::pin(async move { Ok(first) });
        }
        let answer = self
            .answer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(Outcome::Tools(Vec::new()));
        Box::pin(async move { Ok(answer) })
    }
}

pub async fn world() -> World {
    world_checked(Arc::new(FakeCheck::default())).await
}

/// The test world in a build that knows who a user reports to.
pub async fn world_managed(managed: Arc<ManagedAccess>) -> World {
    World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(managed)
            .with_mcp_check(Arc::new(FakeCheck::default()))
    })
    .await
}

/// The test world with the gateway's check the test drives.
pub async fn world_checked(check: Arc<FakeCheck>) -> World {
    World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(Arc::new(RowAccess))
            .with_mcp_check(check)
    })
    .await
}

/// A workspace olga owns, with a project, an environment and three secrets. It is on the Enterprise plan, so its
/// rules may wait for a person to approve each call (`mcp_approvals`); [`without_approvals`] takes it off.
pub struct Org {
    pub id: Uuid,
    pub secrets: [Uuid; 3],
}

pub async fn workspace(w: &World, name: &str) -> Org {
    w.person("olga").await;
    let r = w
        .as_("olga")
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let id = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    let mut c = w.pg.admin().await;
    sql::query("INSERT INTO org_plans (org_id, plan_id) VALUES ($1, 'enterprise')")
        .bind(id)
        .execute(&mut c)
        .await
        .unwrap();
    let mut m = w.pg.make(id).await;
    let env = m.place("p", "e").await.env;
    let secrets = [
        m.secret(env, "one").await,
        m.secret(env, "two").await,
        m.secret(env, "three").await,
    ];
    Org { id, secrets }
}

/// Ends the workspace's Enterprise plan: it is on Free, which approves no call one by one.
pub async fn without_approvals(w: &World, org: Uuid) {
    w.exec(
        "UPDATE org_plans SET ends_at = now() - interval '1 second' WHERE org_id = $1",
        &[org],
    )
    .await;
}

/// A member of `org` with `role`.
pub async fn member(w: &World, org: Uuid, subject: &str, role: &str) -> Uuid {
    let p = w.person(subject).await;
    w.plant(org, p.id, role).await;
    p.id
}

/// An agent, connected by `person` when given (a user agent), else an agent identity.
pub async fn agent(w: &World, org: Uuid, name: &str, person: Option<Uuid>) -> Uuid {
    let mut m = w.pg.make(org).await;
    let id = match person {
        Some(p) => m.user_agent(name, p).await,
        None => m.agent(name).await,
    };
    // Its secret, as an enrolled agent has.
    w.exec("SELECT agent_new_secret($1, '$argon2id$stub', NULL)", &[id])
        .await;
    id
}

pub async fn project(w: &World, org: Uuid, name: &str) -> Uuid {
    w.pg.make(org).await.project(name).await
}

pub async fn group_of(w: &World, org: Uuid, name: &str, members: &[Uuid]) -> Uuid {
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

pub fn custom(slug: &str, secret: Uuid) -> Value {
    json!({
        "slug": slug, "display_name": slug, "url": format!("https://mcp.example.com/{slug}"),
        "credential": { "auth": "secret_header", "secret_id": secret },
    })
}

pub fn open_server(slug: &str) -> Value {
    json!({
        "slug": slug, "display_name": slug, "url": format!("https://mcp.example.com/{slug}"),
        "credential": { "auth": "none" },
    })
}

/// A person's call in the org.
pub fn as_in<'w>(w: &'w World, who: &str, org: Uuid) -> Call<'w> {
    w.as_(who).org(org)
}

/// Olga connects a server and gets its uuid.
pub async fn connect(w: &World, org: Uuid, body: Value) -> Uuid {
    let r = as_in(w, "olga", org).post(SERVERS, body).await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

pub fn rules_uri(server: Uuid) -> String {
    format!("{SERVERS}/{server}/rules")
}

pub async fn add_rule(w: &World, who: &str, org: Uuid, server: Uuid, rule: Value) -> Reply {
    as_in(w, who, org).post(&rules_uri(server), rule).await
}

/// Olga adds a rule and gets its uuid.
pub async fn rule(w: &World, org: Uuid, server: Uuid, body: Value) -> Uuid {
    let r = add_rule(w, "olga", org, server, body).await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

#[track_caller]
pub fn problem(r: &Reply, status: StatusCode, kind: &str) {
    assert_eq!(r.status, status, "{}", r.body);
    assert_eq!(
        r.body["type"],
        format!("urn:locksmith:problem:{kind}"),
        "{}",
        r.body
    );
}

/// The gateway's call: the service token and the org it names.
pub fn gateway(w: &World, org: Uuid) -> Call<'_> {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header(ORG, &org.to_string())
}

pub fn sha(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

pub fn seen(name: &str, hash: char) -> Value {
    json!({ "name": name, "description_sha256": sha(hash) })
}

pub async fn decisions(w: &World, org: Uuid, server: Uuid, agent: Uuid, tools: Value) -> Value {
    let r = gateway(w, org)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": agent, "tools": tools }),
        )
        .await;
    r.expect(StatusCode::OK).body
}

/// `name -> (decision, reason)` of an answer's tools.
pub fn by_tool(answer: &Value) -> BTreeMap<String, (String, Option<String>)> {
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

pub fn d(decision: &str) -> (String, Option<String>) {
    (decision.to_owned(), None)
}

pub fn hidden(reason: &str) -> (String, Option<String>) {
    ("hide".to_owned(), Some(reason.to_owned()))
}

pub async fn review(w: &World, org: Uuid, server: Uuid, tool: &str, risk: &str) {
    as_in(w, "olga", org)
        .put(
            &format!("{SERVERS}/{server}/tools/{tool}/risk"),
            json!({ "risk": risk }),
        )
        .await
        .expect(StatusCode::OK);
}

/// The org's `mcp.*` events in order, without the connection checks (asserted on their own).
pub async fn kinds(w: &World, org: Uuid) -> Vec<String> {
    w.ledger(org)
        .await
        .into_iter()
        .map(|e| e.0)
        .filter(|k| k.starts_with("mcp.") && k != "mcp.server_checked")
        .collect()
}

/// A workspace that opens to nobody once `0` is set, whatever their address.
#[derive(Default)]
pub struct Closed(pub std::sync::atomic::AtomicBool);

impl ls_control_plane::sign_in_policy::SignInPolicy for Closed {
    fn network_allowed<'a>(
        &'a self,
        _db: &'a ls_control_plane::db::Database,
        _org_id: Uuid,
        _user_id: Uuid,
        _ip: Option<std::net::IpAddr>,
    ) -> ls_control_plane::sign_in_policy::PolicyFuture<'a, bool> {
        let open = !self.0.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { Ok(open) })
    }
}

/// The notifications of one kind that `who` has in a workspace.
pub async fn told(w: &World, who: &str, org: Uuid, kind: &str) -> Vec<Value> {
    let page = as_in(w, who, org)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == kind)
        .cloned()
        .collect()
}
