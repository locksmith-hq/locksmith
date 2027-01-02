//! Grants for people and groups, and restricted secrets (PK-1 to PK-7): a key given to a member
//! adds to their role and reaches every agent they connected; a restricted secret is reached only
//! by those who manage the project and those granted it; only they give and change grants.

mod common;

use common::people::{World, id, sorted};
use std::sync::Arc;

use axum::http::StatusCode;
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::project_access::{AccessFuture, Caller, ProjectAccessSource, ProjectScope};
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "access_grants/lists.rs"]
mod lists;
#[path = "access_grants/passed_on.rs"]
mod passed_on;

const CONSOLE: &str = "https://console.example.test";
const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// [`common::mcp::RowAccess`] in a build whose invites give project access.
struct RowAccess;

impl ProjectAccessSource for RowAccess {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        common::mcp::RowAccess.scope(c, caller)
    }

    fn applies_invite_access(&self) -> bool {
        true
    }
}

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5c; 32])).unwrap();
    s.with_agent_signer(signer)
        .with_agent_oauth(AgentOAuth::new(CONSOLE, None))
        .with_service_token(ServiceToken::new(secrecy::SecretString::from(
            SERVICE_TOKEN,
        )))
        .with_mcp_check(Arc::new(common::mcp::FakeCheck::default()))
}

/// A workspace olga owns with bob as a member, one project with its default environments, and
/// two development secrets and one production secret.
struct Team {
    w: World,
    org: Uuid,
    bob: Uuid,
    /// Bob's user public id.
    bob_p: String,
    project: Uuid,
    dev_env: Uuid,
    prod_env: Uuid,
    api_key: Uuid,
    db_url: Uuid,
    prod_key: Uuid,
}

impl Team {
    async fn new(paid: bool) -> Self {
        let w = World::start_with(|s| {
            let s = configure(s);
            if paid {
                s.with_project_access(Arc::new(RowAccess))
            } else {
                s
            }
        })
        .await;
        w.person("olga").await;
        let bob = w.person("bob").await.id;
        let r = w
            .as_("olga")
            .post("/v1/orgs", json!({ "name": "grants" }))
            .await
            .expect(StatusCode::CREATED);
        let org = w.internal_id(r.body["id"].as_str().unwrap()).await;
        w.plant(org, bob, "member").await;
        let bob_p = w.user_public(bob).await;
        let project = id(&w
            .as_("olga")
            .org(org)
            .post("/v1/projects", json!({ "name": "payments" }))
            .await
            .expect(StatusCode::CREATED)
            .body);
        let envs = w
            .as_("olga")
            .org(org)
            .get(&format!("/v1/projects/{project}/environments"))
            .await
            .expect(StatusCode::OK)
            .body;
        let envs = envs["items"].as_array().unwrap();
        let env = |production: bool, name: &str| -> Uuid {
            id(envs
                .iter()
                .find(|e| e["production"] == production && e["name"] == name)
                .unwrap())
        };
        let dev_env = env(false, "development");
        let prod_env = env(true, "production");
        let mut t = Self {
            w,
            org,
            bob,
            bob_p,
            project,
            dev_env,
            prod_env,
            api_key: Uuid::nil(),
            db_url: Uuid::nil(),
            prod_key: Uuid::nil(),
        };
        t.api_key = id(&t
            .secret("olga", dev_env, "API_KEY")
            .await
            .expect(StatusCode::CREATED)
            .body);
        t.db_url = id(&t
            .secret("olga", dev_env, "DB_URL")
            .await
            .expect(StatusCode::CREATED)
            .body);
        t.prod_key = id(&t
            .secret("olga", prod_env, "PROD_KEY")
            .await
            .expect(StatusCode::CREATED)
            .body);
        t
    }

    fn secret_uri(&self, env: Uuid, secret: Uuid) -> String {
        format!(
            "/v1/projects/{}/environments/{env}/secrets/{secret}",
            self.project
        )
    }

    async fn secret(&self, who: &str, env: Uuid, name: &str) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .post(
                &format!("/v1/projects/{}/environments/{env}/secrets", self.project),
                json!({ "name": name }),
            )
            .await
    }

    /// Rename a secret: a write that needs no seal key.
    async fn rename(
        &self,
        who: &str,
        env: Uuid,
        secret: Uuid,
        name: &str,
    ) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .patch(&self.secret_uri(env, secret), json!({ "name": name }))
            .await
    }

    async fn restrict(
        &self,
        who: &str,
        env: Uuid,
        secret: Uuid,
        on: bool,
    ) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .put(
                &format!("{}/restricted", self.secret_uri(env, secret)),
                json!({ "restricted": on }),
            )
            .await
    }

    async fn give(&self, who: &str, body: Value) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .post("/v1/access-grants", body)
            .await
    }

    /// Connect an MCP client as `who` (sign in + Allow) and return its agent.
    async fn connect(&self, who: &str) -> Uuid {
        self.w.connect(who, self.org).await
    }

    /// The secrets an agent holds grants for, brought up to date with its person first.
    async fn grants(&self, agent: Uuid) -> Vec<Uuid> {
        let r = self
            .w
            .as_("olga")
            .org(self.org)
            .get(&format!("/v1/agents/{agent}/grants"))
            .await
            .expect(StatusCode::OK);
        sorted(
            r.body["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g["secret_id"].as_str().unwrap().parse().unwrap())
                .collect(),
        )
    }

    async fn names(&self, who: &str, env: Uuid) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .get(&format!(
                "/v1/projects/{}/environments/{env}/secrets",
                self.project
            ))
            .await
    }
}

impl Team {
    /// An agent identity olga registers.
    async fn agent_identity(&self, name: &str) -> Uuid {
        let r = self
            .w
            .as_("olga")
            .org(self.org)
            .post("/v1/agents", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
        id(&r.body["agent"])
    }

    async fn give_many(&self, who: &str, body: Value) -> common::people::Reply {
        self.w.as_(who).org(self.org).post("/v1/grants", body).await
    }

    /// The secrets the gateway is told the agent may use now.
    async fn gateway_sees(&self, agent: Uuid) -> Vec<Uuid> {
        let told = self.w.gateway_told(SERVICE_TOKEN, self.org, agent).await;
        let ids: Vec<Uuid> = told
            .iter()
            .map(|g| g["secret_id"].as_str().unwrap().parse().unwrap())
            .collect();
        let n = ids.len();
        let ids = sorted(ids);
        let mut unique = ids.clone();
        unique.dedup();
        assert_eq!(unique.len(), n, "each secret once: {told:?}");
        ids
    }

    async fn project_role(&self, user: Uuid, role: &str) {
        let mut c = self.w.pg.admin().await;
        sql::query(
            "INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, $4)",
        )
        .bind(self.org)
        .bind(self.project)
        .bind(user)
        .bind(role)
        .execute(&mut c)
        .await
        .unwrap();
    }
}

fn item_ids(body: &Value) -> Vec<Uuid> {
    sorted(body["items"].as_array().unwrap().iter().map(id).collect())
}

#[tokio::test]
async fn a_restricted_secret_is_reached_only_by_managers_and_grant_holders() {
    let t = Team::new(false).await;
    let agent = t.connect("bob").await;
    assert_eq!(t.grants(agent).await, sorted(vec![t.api_key, t.db_url]));

    // A member cannot restrict; the owner can. Bob still sees the name, with the flag.
    let r = t
        .restrict("bob", t.dev_env, t.api_key, true)
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    t.restrict("olga", t.dev_env, t.api_key, true)
        .await
        .expect(StatusCode::OK);
    let names = t.names("bob", t.dev_env).await.expect(StatusCode::OK);
    assert_eq!(item_ids(&names.body), sorted(vec![t.api_key, t.db_url]));
    let restricted: Vec<bool> = names.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| id(s) == t.api_key)
        .map(|s| s["restricted"].as_bool().unwrap())
        .collect();
    assert_eq!(restricted, [true]);

    // Bob's agent loses it, and bob cannot write it or give it to an agent identity.
    assert_eq!(t.grants(agent).await, [t.db_url]);
    let r = t
        .rename("bob", t.dev_env, t.api_key, "API_KEY_2")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert!(r.body["detail"].as_str().unwrap().contains("restricted"));

    // A member cannot give a key to a person.
    let grant = json!({
        "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env,
        "secret_id": t.api_key,
    });
    t.give("bob", grant.clone())
        .await
        .expect(StatusCode::FORBIDDEN);

    // The owner gives bob the key to use: his agent has it again; writing still needs "change".
    let given = t
        .give("olga", grant.clone())
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(given.body["can_write"], false);
    assert_eq!(given.body["active"], true);
    assert_eq!(t.grants(agent).await, sorted(vec![t.api_key, t.db_url]));
    t.rename("bob", t.dev_env, t.api_key, "API_KEY_2")
        .await
        .expect(StatusCode::FORBIDDEN);
    let grant_id = id(&given.body);
    t.w.as_("olga")
        .org(t.org)
        .patch(
            &format!("/v1/access-grants/{grant_id}"),
            json!({ "can_write": true }),
        )
        .await
        .expect(StatusCode::OK);
    t.rename("bob", t.dev_env, t.api_key, "API_KEY_2")
        .await
        .expect(StatusCode::OK);

    // Bob sees his own grant, without managing it; he can drop it himself.
    let mine =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/access-grants")
            .await
            .expect(StatusCode::OK);
    assert_eq!(item_ids(&mine.body), [grant_id]);
    assert_eq!(mine.body["items"][0]["can_manage"], false);
    t.w.as_("bob")
        .org(t.org)
        .patch(
            &format!("/v1/access-grants/{grant_id}"),
            json!({ "expires_at": null }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/access-grants/{grant_id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.grants(agent).await, [t.db_url]);

    // Opened again: the project's developers reach it as before.
    t.restrict("olga", t.dev_env, t.api_key, false)
        .await
        .expect(StatusCode::OK);
    assert_eq!(t.grants(agent).await, sorted(vec![t.api_key, t.db_url]));

    let kinds: Vec<String> = t.w.ledger(t.org).await.into_iter().map(|e| e.0).collect();
    for k in [
        "restriction.changed",
        "access_grant.given",
        "access_grant.changed",
        "access_grant.removed",
    ] {
        assert!(kinds.iter().any(|x| x == k), "{k} in {kinds:?}");
    }
}

#[tokio::test]
async fn a_restricted_environment_needs_a_grant_and_a_production_key_can_be_given() {
    let t = Team::new(false).await;
    let agent = t.connect("bob").await;
    t.w.as_("olga")
        .org(t.org)
        .put(
            &format!(
                "/v1/projects/{}/environments/{}/restricted",
                t.project, t.dev_env
            ),
            json!({ "restricted": true }),
        )
        .await
        .expect(StatusCode::OK);
    assert!(t.grants(agent).await.is_empty());
    let r = t
        .secret("bob", t.dev_env, "NEW")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");

    // A key in production, given to bob by the owner: his agent uses it (GP-2 holds: only managers give it).
    t.give(
        "olga",
        json!({
            "user_id": t.bob_p, "project_id": t.project, "environment_id": t.prod_env,
            "secret_id": t.prod_key, "reason": "on call",
        }),
    )
    .await
    .expect(StatusCode::CREATED);
    assert_eq!(t.grants(agent).await, [t.prod_key]);

    // A whole environment, with change: bob adds secrets there, and new ones reach his agent.
    t.give(
        "olga",
        json!({
            "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env,
            "can_write": true,
        }),
    )
    .await
    .expect(StatusCode::CREATED);
    let new_key = id(&t
        .secret("bob", t.dev_env, "NEW")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert_eq!(
        t.grants(agent).await,
        sorted(vec![t.api_key, t.db_url, t.prod_key, new_key])
    );

    // An expired grant gives nothing.
    t.w.exec(
        "UPDATE access_grants SET expires_at = now() - interval '1 minute' \
         WHERE org_id = $1 AND user_id = $2",
        &[t.org, t.bob],
    )
    .await;
    assert!(t.grants(agent).await.is_empty());
    let all =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/access-grants")
            .await
            .expect(StatusCode::OK);
    let items = all.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .all(|g| g["active"] == false && g["can_manage"] == true)
    );
}

#[tokio::test]
async fn a_member_outside_the_project_sees_and_uses_only_what_was_given() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    // Bob has no role on the project: nothing is visible and his agent holds nothing.
    let projects =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/projects")
            .await
            .expect(StatusCode::OK);
    assert!(projects.body["items"].as_array().unwrap().is_empty());
    t.names("bob", t.dev_env)
        .await
        .expect(StatusCode::NOT_FOUND);
    assert!(t.grants(agent).await.is_empty());

    // One key given: the project, that environment and that key are visible, nothing else.
    t.give(
        "olga",
        json!({
            "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env,
            "secret_id": t.api_key,
        }),
    )
    .await
    .expect(StatusCode::CREATED);
    let projects =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/projects")
            .await
            .expect(StatusCode::OK);
    assert_eq!(item_ids(&projects.body), [t.project]);
    let envs =
        t.w.as_("bob")
            .org(t.org)
            .get(&format!("/v1/projects/{}/environments", t.project))
            .await
            .expect(StatusCode::OK);
    assert_eq!(item_ids(&envs.body), [t.dev_env]);
    // The members list names it for whoever may view members, and says nothing to bob.
    let listed = |who: &'static str| {
        let (w, org, bob_p) = (&t.w, t.org, &t.bob_p);
        async move {
            let r = w.as_(who).org(org).get("/v1/orgs/current/members").await;
            let r = r.expect(StatusCode::OK);
            let items = r.body["items"].as_array().unwrap();
            let bob = items.iter().find(|m| m["user_id"] == *bob_p).unwrap();
            bob.get("project_names").cloned()
        }
    };
    assert_eq!(listed("olga").await, Some(json!(["payments"])));
    assert_eq!(listed("bob").await, None);
    let names = t.names("bob", t.dev_env).await.expect(StatusCode::OK);
    assert_eq!(item_ids(&names.body), [t.api_key]);
    t.w.as_("bob")
        .org(t.org)
        .get(&t.secret_uri(t.dev_env, t.db_url))
        .await
        .expect(StatusCode::NOT_FOUND);
    t.w.as_("bob")
        .org(t.org)
        .get(&t.secret_uri(t.dev_env, t.api_key))
        .await
        .expect(StatusCode::OK);
    t.names("bob", t.prod_env)
        .await
        .expect(StatusCode::NOT_FOUND);
    assert_eq!(t.grants(agent).await, [t.api_key]);

    // Use only: no writes, no new secrets.
    t.rename("bob", t.dev_env, t.api_key, "X")
        .await
        .expect(StatusCode::FORBIDDEN);
    t.secret("bob", t.dev_env, "MINE")
        .await
        .expect(StatusCode::FORBIDDEN);
}

impl Team {
    async fn items(&self, who: &str, path: &str) -> Vec<Value> {
        let r = self.w.as_(who).org(self.org).get(path).await;
        let r = r.expect(StatusCode::OK);
        assert!(r.body.get("next").is_none(), "{path} is one page");
        let mut items = r.body["items"].as_array().unwrap().clone();
        for item in &mut items {
            // A key an agent has through its person has no row, and its time is that of the answer.
            if path.contains("grants") {
                item.as_object_mut().unwrap().remove("created_at");
            }
        }
        items
    }

    /// The numbers of environments, secrets and agent grants `who` sees, checked against the single lists.
    async fn compare_lists(&self, who: &str) -> (usize, usize, usize) {
        let (mut envs, mut secrets, mut grants) = (Vec::new(), Vec::new(), Vec::new());
        for p in self.items(who, "/v1/projects").await {
            let p = id(&p);
            for e in self
                .items(who, &format!("/v1/projects/{p}/environments"))
                .await
            {
                let of = format!("/v1/projects/{p}/environments/{}/secrets", id(&e));
                secrets.extend(self.items(who, &of).await);
                envs.push(e);
            }
        }
        for a in self.items(who, "/v1/agents").await {
            let of = format!("/v1/agents/{}/grants", id(&a));
            grants.extend(self.items(who, &of).await);
        }
        let order = |mut v: Vec<Value>| {
            v.sort_by_key(ToString::to_string);
            v
        };
        for (list, single) in [
            ("/v1/environments", &envs),
            ("/v1/secrets", &secrets),
            ("/v1/agent-grants", &grants),
        ] {
            let whole = order(self.items(who, list).await);
            assert_eq!(whole, order(single.clone()), "{list} as {who}");
        }
        (envs.len(), secrets.len(), grants.len())
    }
}

impl Team {
    async fn mark(&self, who: &str, env: Uuid, body: Value) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .patch(
                &format!(
                    "/v1/projects/{}/environments/{env}/comparison",
                    self.project
                ),
                body,
            )
            .await
    }

    async fn comparison(&self, who: &str) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .get(&format!("/v1/projects/{}/comparison", self.project))
            .await
    }

    /// What the comparison says of one environment: whether it is compared, and what it does without.
    async fn compared(&self, env: Uuid) -> (bool, Value) {
        let r = self.comparison("olga").await.expect(StatusCode::OK);
        let env = env.to_string();
        let mut all = r.body["environments"].as_array().unwrap().iter();
        let e = all.find(|e| e["environment_id"] == env.as_str()).unwrap();
        (e["compared"].as_bool().unwrap(), e["not_needed"].clone())
    }
}

#[tokio::test]
async fn an_environment_keeps_what_it_does_without_on_purpose() {
    let t = Team::new(false).await;
    assert_eq!(t.compared(t.prod_env).await, (true, json!([])));

    // A name no secret of the project has is not kept, and marking twice keeps one.
    let names = json!({ "not_needed": ["DB_URL", "API_KEY", "NOBODY"] });
    let r = t.mark("olga", t.prod_env, names).await;
    assert_eq!(
        r.expect(StatusCode::OK).body["not_needed"],
        json!(["API_KEY", "DB_URL"])
    );
    t.mark("olga", t.prod_env, json!({ "not_needed": ["DB_URL"] }))
        .await
        .expect(StatusCode::OK);
    t.mark("olga", t.prod_env, json!({ "needed": ["API_KEY"] }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(t.compared(t.prod_env).await, (true, json!(["DB_URL"])));
    assert_eq!(t.compared(t.dev_env).await, (true, json!([])));

    // Leaving the environment out keeps its names for when it is compared again.
    t.mark("olga", t.prod_env, json!({ "compared": false }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(t.compared(t.prod_env).await, (false, json!(["DB_URL"])));

    // A name goes with the last secret that had it, at the next change.
    t.rename("olga", t.dev_env, t.db_url, "DATABASE_URL")
        .await
        .expect(StatusCode::OK);
    let r = t
        .mark("olga", t.prod_env, json!({ "not_needed": ["API_KEY"] }))
        .await;
    assert_eq!(
        r.expect(StatusCode::OK).body["not_needed"],
        json!(["API_KEY"])
    );

    // The audit log says which environment changed, never a name.
    let row =
        t.w.row(
            "SELECT string_agg(attrs::text, ' ') AS said, count(*) AS n FROM audit_events \
             WHERE kind = 'environment.changed' AND org_id = $1::text::uuid",
            &t.org.to_string(),
        )
        .await;
    assert_eq!(sql::Row::get::<i64, _>(&row, "n"), 5);
    let said: String = sql::Row::get(&row, "said");
    assert!(said.contains("comparison") && !said.contains("API_KEY"));

    for bad in [
        json!({}),
        json!({ "needed": [] }),
        json!({ "needed": ["A"], "not_needed": ["A"] }),
        json!({ "needed": vec!["A"; 1001] }),
    ] {
        t.mark("olga", t.prod_env, bad)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    let elsewhere = Uuid::now_v7();
    for body in [
        json!({ "compared": true }),
        json!({ "not_needed": ["API_KEY"] }),
    ] {
        t.mark("olga", elsewhere, body)
            .await
            .expect(StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn who_may_add_a_secret_says_it_is_not_needed_and_grants_open_no_comparison() {
    let t = Team::new(true).await;
    let mark = || json!({ "not_needed": ["API_KEY"] });

    // Bob has no role here, only one secret: the comparison would tell him the names of the others.
    t.comparison("bob").await.expect(StatusCode::NOT_FOUND);
    t.give(
        "olga",
        json!({ "project_id": t.project, "environment_id": t.dev_env, "user_id": t.bob_p, "can_write": true }),
    )
    .await
    .expect(StatusCode::CREATED);
    t.names("bob", t.dev_env).await.expect(StatusCode::OK);
    t.comparison("bob").await.expect(StatusCode::NOT_FOUND);
    t.mark("bob", t.dev_env, mark())
        .await
        .expect(StatusCode::NOT_FOUND);

    t.project_role(t.bob, "viewer").await;
    t.comparison("bob").await.expect(StatusCode::OK);
    t.mark("bob", t.dev_env, mark())
        .await
        .expect(StatusCode::FORBIDDEN);

    // A developer decides where they may add a secret: not in production, and never whether to compare.
    let t = Team::new(true).await;
    t.project_role(t.bob, "developer").await;
    t.mark("bob", t.dev_env, json!({ "not_needed": ["PROD_KEY"] }))
        .await
        .expect(StatusCode::OK);
    t.mark("bob", t.prod_env, mark())
        .await
        .expect(StatusCode::FORBIDDEN);
    t.mark("bob", t.dev_env, json!({ "compared": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(t.compared(t.dev_env).await, (true, json!(["PROD_KEY"])));
}

impl Team {
    /// A row the yes to a request writes: bob's access on the dev environment (one key of it, or all), or that of one
    /// of his agents alone.
    async fn given_by_request(
        &self,
        secret: Option<Uuid>,
        agent: Option<Uuid>,
        ends: &str,
    ) -> Uuid {
        let mut c = self.w.pg.admin().await;
        sql::query_scalar(
            "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, agent_id, request_id, \
               expires_at) VALUES ($1, $2, $3, $4, $5, $6, gen_random_uuid(), now() + $7::interval) RETURNING id",
        )
        .bind(self.org)
        .bind(self.project)
        .bind(self.dev_env)
        .bind(secret)
        .bind(self.bob)
        .bind(agent)
        .bind(ends)
        .fetch_one(&mut c)
        .await
        .unwrap()
    }

    /// The yes of an agent's own user, or to an agent identity: a grant of the agent's own on one key.
    async fn agent_from_request(&self, agent: Uuid, secret: Uuid, ends: &str) -> Uuid {
        let mut c = self.w.pg.admin().await;
        sql::query_scalar(
            "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, request_id, \
               expires_at) VALUES ($1, $2, $3, $4, $5, 'relay', gen_random_uuid(), now() + $6::interval) RETURNING id",
        )
        .bind(self.org)
        .bind(agent)
        .bind(self.project)
        .bind(self.dev_env)
        .bind(secret)
        .bind(ends)
        .fetch_one(&mut c)
        .await
        .unwrap()
    }

    async fn end_now(&self, table: &'static str, grant: Uuid) {
        let mut c = self.w.pg.admin().await;
        sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "UPDATE {table} SET expires_at = now() - interval '1 second' WHERE id = $1"
        )))
        .bind(grant)
        .execute(&mut c)
        .await
        .unwrap();
    }

    async fn follows(&self, agent: Uuid) -> bool {
        let mut c = self.w.pg.admin().await;
        sql::query_scalar("SELECT follows_person FROM agent_profiles WHERE agent_id = $1")
            .bind(agent)
            .fetch_one(&mut c)
            .await
            .unwrap()
    }
}
