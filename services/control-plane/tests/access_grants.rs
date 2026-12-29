//! Grants for people and groups, and restricted secrets (PK-1 to PK-7): a key given to a member
//! adds to their role and reaches every agent they connected; a restricted secret is reached only
//! by those who manage the project and those granted it; only they give and change grants.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::people::World;
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::auth::{OrgRole, ServiceToken};
use ls_control_plane::db::sql;
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx_postgres::PgConnection;
use uuid::Uuid;
use zeroize::Zeroizing;

const CONSOLE: &str = "https://console.example.test";
const REDIRECT: &str = "http://localhost:53682/callback";
const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// Project roles from `project_members` rows given to a person directly, as the paid build reads
/// them (without groups); owners and admins are admins everywhere.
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

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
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
        let r = self
            .w
            .anonymous()
            .post(
                "/v1/oauth/register",
                json!({ "client_name": "Claude Code", "redirect_uris": [REDIRECT] }),
            )
            .await
            .expect(StatusCode::CREATED);
        let client_id = r.body["client_id"].as_str().unwrap().to_owned();
        let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let r = self
            .w
            .as_(who)
            .org(self.org)
            .post(
                "/v1/oauth/authorize",
                json!({
                    "client_id": client_id, "redirect_uri": REDIRECT,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                }),
            )
            .await
            .expect(StatusCode::OK);
        id(&r.body["agent"])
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

/// One call gives several users and agents keys, whole environments and whole projects. A whole environment or
/// project reaches secrets added later, the gateway sees each secret once, every grant is its own ledger event,
/// and giving it again changes nothing an agent already holds.
#[tokio::test]
async fn one_call_gives_many_users_and_agents_keys_environments_and_projects() {
    let t = Team::new(true).await;
    let carol = t.w.person("carol").await.id;
    t.w.plant(t.org, carol, "member").await;
    let carol_p = t.w.user_public(carol).await;
    let ci = t.agent_identity("ci").await;
    let deploy = t.agent_identity("deploy").await;

    let r = t
        .give_many(
            "olga",
            json!({
                "users": [t.bob_p, carol_p],
                "agents": [ci, deploy],
                "targets": [
                    { "project_id": t.project, "environment_id": t.dev_env },
                    { "project_id": t.project, "environment_id": t.prod_env, "secret_id": t.prod_key },
                ],
                "reason": "release week",
            }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.body["access_grants"].as_array().unwrap().len(), 4);
    assert_eq!(r.body["agent_grants"].as_array().unwrap().len(), 2);
    assert_eq!(r.body["scope_grants"].as_array().unwrap().len(), 2);
    assert_eq!(r.body["unchanged"], 0);
    // Agent identities' grants that name no end last six months (GP-7).
    assert!(r.body["scope_grants"][0]["expires_at"].is_string());

    let all = sorted(vec![t.api_key, t.db_url, t.prod_key]);
    assert_eq!(t.gateway_sees(ci).await, all);
    assert_eq!(t.gateway_sees(deploy).await, all);
    let names = t.names("bob", t.dev_env).await.expect(StatusCode::OK);
    assert_eq!(item_ids(&names.body), sorted(vec![t.api_key, t.db_url]));

    // A secret added later is covered by the environment grant, for the agents and the users.
    let later = id(&t
        .secret("olga", t.dev_env, "LATER")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert!(t.gateway_sees(ci).await.contains(&later));
    let names = t.names("carol", t.dev_env).await.expect(StatusCode::OK);
    assert!(item_ids(&names.body).contains(&later));

    // Giving the same again: agents keep their key grants, the rest is given again.
    let r = t
        .give_many(
            "olga",
            json!({
                "users": [t.bob_p], "agents": [ci],
                "targets": [{ "project_id": t.project, "environment_id": t.prod_env, "secret_id": t.prod_key }],
            }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.body["unchanged"], 1);
    assert!(r.body["agent_grants"].as_array().unwrap().is_empty());

    // A whole project: every environment, the ones added later too, for a user and an agent.
    let qa = t.agent_identity("qa").await;
    let dave = t.w.person("dave").await.id;
    t.w.plant(t.org, dave, "member").await;
    let dave_p = t.w.user_public(dave).await;
    t.give_many(
        "olga",
        json!({ "users": [dave_p], "agents": [qa], "targets": [{ "project_id": t.project }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    assert_eq!(
        t.gateway_sees(qa).await,
        sorted(vec![t.api_key, t.db_url, t.prod_key, later])
    );
    let staging = id(&t
        .w
        .as_("olga")
        .org(t.org)
        .post(
            &format!("/v1/projects/{}/environments", t.project),
            json!({ "name": "preview" }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body);
    let preview_key = id(&t
        .secret("olga", staging, "PREVIEW_KEY")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert!(t.gateway_sees(qa).await.contains(&preview_key));
    let names = t.names("dave", staging).await.expect(StatusCode::OK);
    assert_eq!(item_ids(&names.body), [preview_key]);
    let listed =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/access-grants")
            .await
            .expect(StatusCode::OK);
    assert!(
        listed.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["user_id"] == json!(dave_p) && g["environment_id"].is_null())
    );

    // Each grant is its own ledger event.
    let ledger = t.w.ledger(t.org).await;
    let count = |k: &str| ledger.iter().filter(|e| e.0 == k).count();
    assert_eq!(count("access_grant.given"), 4 + 1 + 1);
    assert_eq!(count("grant.created"), 2 + 2 + 1);

    // Revoking the project grant takes it away from the gateway; the listed grants say what each covers.
    let scopes =
        t.w.as_("olga")
            .org(t.org)
            .get(&format!("/v1/agent-scope-grants?agent_id={qa}"))
            .await
            .expect(StatusCode::OK);
    let items = scopes.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0]["environment_id"].is_null());
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!("/v1/agent-scope-grants/{}", id(&items[0])))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(t.gateway_sees(qa).await.is_empty());
    assert!(
        t.w.ledger(t.org)
            .await
            .iter()
            .any(|e| e.0 == "grant.revoked")
    );
}

/// Who writes values may not add a role of the company's cloud account: that takes a project admin.
#[tokio::test]
async fn only_a_project_admin_makes_a_cloud_role() {
    let t = Team::new(true).await;
    t.project_role(t.bob, "developer").await;
    let secrets = format!(
        "/v1/projects/{}/environments/{}/secrets",
        t.project, t.dev_env
    );
    let make = async |who: &str, name: &str, cloud_role: bool| {
        t.w.as_(who)
            .org(t.org)
            .post(&secrets, json!({ "name": name, "cloud_role": cloud_role }))
            .await
    };
    make("bob", "PLAIN", false)
        .await
        .expect(StatusCode::CREATED);
    make("bob", "ROLE", true)
        .await
        .expect(StatusCode::FORBIDDEN);
    make("olga", "ROLE", true).await.expect(StatusCode::CREATED);
}

/// The rules of one grant hold for each grant of a call, and a call with one refused grant gives nothing.
#[tokio::test]
async fn a_batch_follows_the_grant_rules_and_is_all_or_nothing() {
    let t = Team::new(true).await;
    let ci = t.agent_identity("ci").await;
    // Bob is a developer on the project: he may give his agents development, not production or the whole project.
    t.project_role(t.bob, "developer").await;
    t.give_many(
        "bob",
        json!({ "agents": [ci], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    for target in [
        json!({ "project_id": t.project }),
        json!({ "project_id": t.project, "environment_id": t.prod_env }),
    ] {
        let r = t
            .give_many("bob", json!({ "agents": [ci], "targets": [target] }))
            .await
            .expect(StatusCode::FORBIDDEN);
        assert!(
            r.body["type"].as_str().unwrap().ends_with("policy-denied"),
            "{}",
            r.body
        );
    }
    // Only those who manage the project give to users (PK-6).
    t.give_many(
        "bob",
        json!({ "users": [t.bob_p], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }] }),
    )
    .await
    .expect(StatusCode::FORBIDDEN);

    // A restricted key stays out of an environment grant a non-manager gave.
    t.restrict("olga", t.dev_env, t.db_url, true)
        .await
        .expect(StatusCode::OK);
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);

    // All or nothing: a production key among allowed ones refuses the whole call.
    let other = t.agent_identity("other").await;
    t.give_many(
        "bob",
        json!({
            "agents": [other],
            "targets": [
                { "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key },
                { "project_id": t.project, "environment_id": t.prod_env, "secret_id": t.prod_key },
            ],
        }),
    )
    .await
    .expect(StatusCode::FORBIDDEN);
    assert!(t.gateway_sees(other).await.is_empty());

    // A user's own agent follows the user: it takes keys, not environments.
    let mine = t.connect("bob").await;
    t.give_many(
        "olga",
        json!({ "agents": [mine], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }] }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    // Validation.
    for body in [
        json!({ "targets": [{ "project_id": t.project }] }),
        json!({ "agents": [ci], "targets": [] }),
        json!({ "agents": [ci], "targets": [{ "project_id": t.project, "secret_id": t.api_key }] }),
    ] {
        t.give_many("olga", body)
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    // Another project's secret, or an unknown agent: not found.
    t.give_many(
        "olga",
        json!({ "agents": [Uuid::now_v7()], "targets": [{ "project_id": t.project }] }),
    )
    .await
    .expect(StatusCode::NOT_FOUND);
}

/// Grants a member gave an agent identity outside production end when their environment becomes production, or when
/// protect_production is switched on (security review 2026-12-11, M1). A manager's grants stay.
#[tokio::test]
async fn production_tagged_later_ends_the_grants_only_managers_could_give() {
    let t = Team::new(false).await;
    let ci = t.agent_identity("ci").await;
    let lint = t.agent_identity("lint").await;
    let env = |e: Uuid| format!("/v1/projects/{}/environments/{e}", t.project);
    // Bob's own agent: person agents follow their person (sync_agent), so the tag revoke leaves them alone.
    let bobs = t.connect("bob").await;
    // Revokes by the policy service of agent-identity grants (sync_agent logs its person-agent revokes as policy too).
    let policy_revokes = || async {
        t.w.ledger(t.org)
            .await
            .into_iter()
            .filter(|e| {
                e.0 == "grant.revoked"
                    && e.1 == "service:policy"
                    && !e.3.contains(&bobs.to_string())
            })
            .count()
    };

    // Bob, a member, gives the agent one key and then the whole development environment; Olga, the owner, gives it
    // the same key again, which makes the key grant hers.
    t.give_many(
        "bob",
        json!({ "agents": [ci], "targets": [{ "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    t.give_many(
        "bob",
        json!({ "agents": [ci], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    t.give_many(
        "olga",
        json!({ "agents": [ci], "targets": [{ "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    // Bob also gives a second agent one key, which no manager gives again.
    t.give_many(
        "bob",
        json!({ "agents": [lint], "targets": [{ "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.db_url }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));
    assert_eq!(t.gateway_sees(lint).await, vec![t.db_url]);
    assert_eq!(
        t.gateway_sees(bobs).await,
        sorted(vec![t.api_key, t.db_url])
    );

    t.w.as_("olga")
        .org(t.org)
        .patch(&env(t.dev_env), json!({ "production": true }))
        .await
        .expect(StatusCode::OK);
    // Olga tags development production: Bob's environment grant and his key grant end, hers stays.
    assert_eq!(t.gateway_sees(ci).await, vec![t.api_key]);
    assert!(
        t.gateway_sees(lint).await.is_empty(),
        "a member's key grant ends too"
    );
    assert_eq!(
        policy_revokes().await,
        2,
        "each revoke is in Activity, by the policy service"
    );
    assert!(
        t.gateway_sees(bobs).await.is_empty(),
        "Bob's own agent loses production through its person, not this revoke"
    );

    // With protect_production off, Bob may give a production key; switching it back on ends that grant.
    let deploy = t.agent_identity("deploy").await;
    let policy = |on: bool| {
        let t = &t;
        async move {
            t.w.as_("olga")
                .org(t.org)
                .put("/v1/policies/protect_production", json!({ "enabled": on }))
                .await
                .expect(StatusCode::OK);
        }
    };
    policy(false).await;
    t.give_many(
        "bob",
        json!({ "agents": [deploy], "targets": [{ "project_id": t.project, "environment_id": t.prod_env, "secret_id": t.prod_key }] }),
    )
    .await
    .expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(deploy).await, vec![t.prod_key]);
    policy(true).await;
    assert!(t.gateway_sees(deploy).await.is_empty());
    assert_eq!(
        policy_revokes().await,
        3,
        "turning the policy on logs its revoke too"
    );
    assert_eq!(
        t.gateway_sees(ci).await,
        vec![t.api_key],
        "a manager's grant stays"
    );
}

/// Every grant and every agent's details are read, however many there are.
#[tokio::test]
async fn lists_longer_than_a_page_are_read_to_their_end() {
    let w = World::start().await;
    let olga = w.person("olga").await;
    let place = w.pg.make(olga.org).await.place("shop", "dev").await;
    let mut c = w.pg.admin().await;
    sql::query(
        "WITH made AS (INSERT INTO secrets (org_id, project_id, environment_id, name) \
           SELECT $1, $2, $3, 'KEY_' || i FROM generate_series(1, 1001) i RETURNING id) \
         INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id) \
         SELECT $1, $2, $3, id, $4 FROM made",
    )
    .bind(olga.org)
    .bind(place.project)
    .bind(place.env)
    .bind(olga.id)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query(
        "INSERT INTO agents (org_id, name) SELECT $1, 'bot-' || i FROM generate_series(1, 1001) i",
    )
    .bind(olga.org)
    .execute(&mut c)
    .await
    .unwrap();
    // Three agents hold every key, so one agent's grants run over the end of a page.
    sql::query(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode) \
         SELECT $1, a.id, s.project_id, s.environment_id, s.id, 'relay' \
         FROM (SELECT id FROM agents WHERE org_id = $1 ORDER BY id LIMIT 3) a, secrets s WHERE s.org_id = $1",
    )
    .bind(olga.org)
    .execute(&mut c)
    .await
    .unwrap();
    for (list, key, all) in [
        ("/v1/access-grants", "id", 1001),
        ("/v1/agent-profiles", "agent_id", 1001),
        ("/v1/secrets", "id", 1001),
        ("/v1/agent-grants", "id", 3003),
    ] {
        let mut seen = std::collections::HashSet::new();
        let mut path = list.to_owned();
        let mut most = 0;
        loop {
            let r = w.as_("olga").org(olga.org).get(&path).await;
            let r = r.expect(StatusCode::OK);
            let items = r.body["items"].as_array().unwrap();
            most = most.max(items.len());
            for item in items {
                assert!(seen.insert(item[key].as_str().unwrap().to_owned()));
            }
            let Some(next) = r.body["next"].as_str() else {
                break;
            };
            path = format!("{list}?cursor={next}");
        }
        assert_eq!(seen.len(), all, "{list}");
        assert!(most < all, "{list} is paged");
    }
}

/// The lists over the whole workspace show each caller what the lists of one project, environment or agent show them.
#[tokio::test]
async fn workspace_lists_show_what_the_single_lists_show() {
    let t = Team::new(true).await;
    let other = t.w.pg.make(t.org).await.place("other", "dev").await;
    let elsewhere =
        t.w.pg
            .make(t.org)
            .await
            .secret(other.env, "ELSEWHERE")
            .await;
    let bot = t.agent_identity("bot").await;
    let mut m = t.w.pg.make(t.org).await;
    m.grant(bot, t.api_key).await;
    m.grant(bot, elsewhere).await;
    t.connect("bob").await;

    // Bob has nothing yet.
    assert_eq!(t.compare_lists("bob").await, (0, 0, 0));
    // One key, then a whole environment, then a role on the project.
    let mut body = json!({
        "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key,
    });
    t.give("olga", body.clone())
        .await
        .expect(StatusCode::CREATED);
    let (envs, secrets, _) = t.compare_lists("bob").await;
    assert_eq!((envs, secrets), (1, 1));
    body.as_object_mut().unwrap().remove("secret_id");
    t.give("olga", body).await.expect(StatusCode::CREATED);
    let (envs, secrets, _) = t.compare_lists("bob").await;
    assert_eq!((envs, secrets), (1, 2));
    t.project_role(t.bob, "viewer").await;
    t.restrict("olga", t.dev_env, t.db_url, true)
        .await
        .expect(StatusCode::OK);
    let (envs, secrets, _) = t.compare_lists("bob").await;
    assert!(envs > 1);
    assert_eq!(secrets, 3);
    // An owner sees all of it, the other project's too.
    let (_, secrets, grants) = t.compare_lists("olga").await;
    assert_eq!(secrets, 4);
    assert!(grants >= 2);

    // Another workspace's owner sees none of it.
    let eve = t.w.person("eve").await;
    for list in ["/v1/environments", "/v1/secrets", "/v1/agent-grants"] {
        let r = t.w.as_("eve").org(eve.org).get(list).await;
        let r = r.expect(StatusCode::OK);
        assert_eq!(r.body["items"].as_array().unwrap().len(), 0, "{list}");
        t.w.as_("eve")
            .org(eve.org)
            .get(&format!("{list}?cursor=nonsense"))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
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

/// What a user passes on to an agent identity from a grant of their own ends with that grant; what someone gives by
/// their role stays.
#[tokio::test]
async fn what_was_passed_on_ends_with_the_access_it_came_from() {
    let t = Team::new(true).await;
    let ci = t.agent_identity("ci").await;
    let (project, env) = (t.project, t.dev_env);
    let to_bob = |target: Value| {
        let mut body = json!({ "user_id": t.bob_p, "project_id": project, "environment_id": env });
        body.as_object_mut()
            .unwrap()
            .extend(target.as_object().unwrap().clone());
        body
    };
    let key = |secret: Uuid| json!({ "agents": [ci], "targets": [{ "project_id": project, "environment_id": env, "secret_id": secret }] });
    let whole =
        json!({ "agents": [ci], "targets": [{ "project_id": project, "environment_id": env }] });
    let (w, org) = (&t.w, t.org);
    let withdraw = |grant: Uuid| {
        let path = format!("/v1/access-grants/{grant}");
        async move {
            w.as_("olga")
                .org(org)
                .delete(&path)
                .await
                .expect(StatusCode::NO_CONTENT);
        }
    };

    // One key: it ends when bob's grant is withdrawn, leaves the lists, and works again when bob gets it back.
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.api_key })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    t.give_many("bob", key(t.api_key))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    withdraw(given).await;
    assert!(t.gateway_sees(ci).await.is_empty());
    assert!(t.grants(ci).await.is_empty());
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.api_key })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);

    // An owner gives the same key: it no longer depends on bob.
    t.give_many("olga", key(t.api_key))
        .await
        .expect(StatusCode::CREATED);
    withdraw(given).await;
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);

    // A whole environment, for a while: it ends at that moment, and what the agent has of its own stays.
    let given = t.give("olga", to_bob(json!({}))).await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    t.give_many("bob", whole).await.expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));
    let mut c = t.w.pg.admin().await;
    sql::query("UPDATE access_grants SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(given)
        .execute(&mut c)
        .await
        .unwrap();
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    assert!(
        t.items("olga", "/v1/agent-scope-grants").await.is_empty(),
        "a grant that ended with its giver is not listed"
    );

    // One that ended does not stand in the way of giving the key again on the agent's own page.
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.db_url })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    let own = format!("/v1/agents/{ci}/grants");
    let body = json!({ "secret_id": t.db_url, "mode": "relay" });
    let bob = t.w.as_("bob").org(t.org).post(&own, body.clone()).await;
    bob.expect(StatusCode::CREATED);
    withdraw(given).await;
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    let olga = t.w.as_("olga").org(t.org).post(&own, body).await;
    olga.expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));

    // By role: bob joins the project as a developer, gives a key and leaves the workspace. The agent keeps it.
    let later = id(&t
        .secret("olga", env, "LATER")
        .await
        .expect(StatusCode::CREATED)
        .body);
    t.project_role(t.bob, "developer").await;
    t.give_many("bob", key(later))
        .await
        .expect(StatusCode::CREATED);
    let leave = format!("/v1/orgs/current/members/{}", t.bob_p);
    t.w.as_("olga")
        .org(t.org)
        .delete(&leave)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.gateway_sees(ci).await,
        sorted(vec![t.api_key, t.db_url, later])
    );
}

/// What ended with its giver opens nothing else either: the agent leaves the project for the MCP access rules. And a
/// user who only holds a grant cannot make an agent's lasting grant end with theirs.
#[tokio::test]
async fn an_environment_passed_on_ends_for_mcp_rules_too_and_never_replaces_one_that_lasts() {
    use common::mcp;
    let t = Team::new(true).await;
    let ci = t.agent_identity("ci").await;
    let server = mcp::connect(&t.w, t.org, mcp::open_server("repo")).await;
    mcp::rule(
        &t.w,
        t.org,
        server,
        json!({ "subject_kind": "project", "subject_id": t.project, "tools": "all", "effect": "allow" }),
    )
    .await;
    let target = json!({ "project_id": t.project, "environment_id": t.dev_env });
    let whole = json!({ "agents": [ci], "targets": [target] });
    let to_bob =
        json!({ "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env });
    // The agents of the project, and whether the project's rule opens the server to `ci`.
    let mcp_access = || async {
        let get = async |path: String| {
            let r = t.w.as_("olga").org(t.org).get(&path).await;
            r.expect(StatusCode::OK).body
        };
        let map = get(format!("/v1/mcp-access/map?project_id={}", t.project)).await;
        let own = get(format!("/v1/mcp-access/agents/{ci}")).await;
        (
            map["agents"].as_array().unwrap().len(),
            own["servers"][0]["reachable"].as_bool().unwrap(),
        )
    };
    let withdraw = async |grant: Uuid| {
        let path = format!("/v1/access-grants/{grant}");
        let r = t.w.as_("olga").org(t.org).delete(&path).await;
        r.expect(StatusCode::NO_CONTENT);
    };

    let before = mcp_access().await;
    assert_eq!(before.0, 0);
    let given = id(&t
        .give("olga", to_bob.clone())
        .await
        .expect(StatusCode::CREATED)
        .body);
    t.give_many("bob", whole.clone())
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(mcp_access().await, (1, true));
    withdraw(given).await;
    assert_eq!(mcp_access().await, before);

    // Olga gives the environment for good; bob, given it again, gives it on: hers stays as it is.
    t.give_many("olga", whole.clone())
        .await
        .expect(StatusCode::CREATED);
    let lasting = t.items("olga", "/v1/agent-scope-grants").await;
    assert_eq!(lasting.len(), 1);
    let given = id(&t
        .give("olga", to_bob)
        .await
        .expect(StatusCode::CREATED)
        .body);
    let again = t.give_many("bob", whole).await.expect(StatusCode::CREATED);
    assert_eq!(again.body["unchanged"], 1, "{}", again.body);
    withdraw(given).await;
    assert_eq!(t.items("olga", "/v1/agent-scope-grants").await, lasting);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));
    assert_eq!(mcp_access().await, (1, true));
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

#[tokio::test]
async fn access_given_to_one_agent_is_that_agents_alone() {
    let t = Team::new(true).await;
    let (asked, other) = (t.connect("bob").await, t.connect("bob").await);
    let grant = t
        .given_by_request(Some(t.api_key), Some(asked), "1 hour")
        .await;

    // The agent that asked uses the key, until the grant's end. Its user and their other agent get nothing.
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, asked).await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["secret_id"], json!(t.api_key));
    assert!(told[0]["expires_at"].is_string(), "{told:?}");
    assert_eq!(t.gateway_sees(other).await, Vec::<Uuid>::new());
    t.names("bob", t.dev_env)
        .await
        .expect(StatusCode::NOT_FOUND);
    let members =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/orgs/current/members")
            .await
            .expect(StatusCode::OK);
    assert!(
        !members.body.to_string().contains("payments"),
        "bob opens no project by it"
    );

    // Bob sees whose it is, and nobody changes it into something that lasts.
    let mine =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/access-grants")
            .await
            .expect(StatusCode::OK);
    assert_eq!(item_ids(&mine.body), [grant]);
    assert_eq!(mine.body["items"][0]["agent_id"], json!(asked));
    assert_eq!(mine.body["items"][0]["from_request"], true);
    t.w.as_("olga")
        .org(t.org)
        .patch(
            &format!("/v1/access-grants/{grant}"),
            json!({ "expires_at": null }),
        )
        .await
        .expect(StatusCode::CONFLICT);

    // The agent's page shows it, and bob ends it there. Nothing else of the agent changes.
    assert_eq!(t.grants(asked).await, [t.api_key]);
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{asked}/grants/{grant}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.gateway_sees(asked).await, Vec::<Uuid>::new());
    assert!(t.follows(asked).await);
    let removed = t.w.ledger(t.org).await.into_iter().map(|e| e.0);
    assert_eq!(removed.filter(|k| k == "access_grant.removed").count(), 1);

    // A whole environment, for one agent: each of its keys, a new one too, and none once it has ended.
    let grant = t.given_by_request(None, Some(asked), "1 hour").await;
    assert_eq!(
        t.gateway_sees(asked).await,
        sorted(vec![t.api_key, t.db_url])
    );
    assert_eq!(t.gateway_sees(other).await, Vec::<Uuid>::new());
    t.end_now("access_grants", grant).await;
    assert_eq!(t.gateway_sees(asked).await, Vec::<Uuid>::new());
}

#[tokio::test]
async fn an_agent_keeps_its_own_limits_and_end_on_a_key_it_was_given_alone() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    // A grant of its own that ends later than the request: useless while bob may not use the key.
    let own = t.agent_from_request(agent, t.api_key, "5 hours").await;
    assert_eq!(t.gateway_sees(agent).await, Vec::<Uuid>::new());
    t.given_by_request(Some(t.api_key), Some(agent), "1 hour")
        .await;
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, agent).await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["grant_id"], json!(own));
    let ends = time::OffsetDateTime::parse(
        told[0]["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(ends < time::OffsetDateTime::now_utc() + time::Duration::hours(2));
}

#[tokio::test]
async fn access_from_a_request_adds_to_what_lasts_and_takes_nothing_away_when_it_ends() {
    let t = Team::new(true).await;

    // A user: the lasting grant and the one from a request stand side by side.
    let lasting = json!({
        "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key,
    });
    let first = t.given_by_request(Some(t.api_key), None, "1 hour").await;
    let given = t.give("olga", lasting).await.expect(StatusCode::CREATED);
    assert_ne!(id(&given.body), first);
    assert_eq!(given.body["from_request"], false);
    let agent = t.connect("bob").await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    t.end_now("access_grants", first).await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);

    // An agent that follows its user: the end of what a request gave it does not keep the key away.
    let own = t.agent_from_request(agent, t.api_key, "1 hour").await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    t.end_now("agent_grants", own).await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    // The console says the same: the ended one, and the key it has through its user.
    assert_eq!(t.grants(agent).await, [t.api_key, t.api_key]);
    // Removed, it goes alone, live or ended.
    let live = t.agent_from_request(agent, t.api_key, "1 hour").await;
    for grant in [own, live] {
        t.w.as_("olga")
            .org(t.org)
            .delete(&format!("/v1/agents/{agent}/grants/{grant}"))
            .await
            .expect(StatusCode::NO_CONTENT);
        assert!(t.follows(agent).await);
        assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    }

    // An agent identity: one entry for the key while it holds two grants, by the one that lasts.
    let robot = t.agent_identity("robot").await;
    let asked = t.agent_from_request(robot, t.api_key, "1 hour").await;
    let standing =
        t.w.as_("olga")
            .org(t.org)
            .post(
                &format!("/v1/agents/{robot}/grants"),
                json!({ "secret_id": t.api_key }),
            )
            .await
            .expect(StatusCode::CREATED);
    let by = async || {
        let told = t.w.gateway_told(SERVICE_TOKEN, t.org, robot).await;
        assert!(told.len() < 2, "{told:?}");
        told.first()
            .map(|g| g["grant_id"].as_str().unwrap().parse::<Uuid>().unwrap())
    };
    assert_eq!(by().await, Some(id(&standing.body)));
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!("/v1/agents/{robot}/grants/{}", id(&standing.body)))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(by().await, Some(asked));
    t.end_now("agent_grants", asked).await;
    assert_eq!(by().await, None);
}

#[tokio::test]
async fn a_request_for_one_key_leaves_the_limits_of_a_lasting_grant_on_its_environment() {
    let t = Team::new(true).await;
    let robot = t.agent_identity("robot").await;
    let given = t
        .give_many(
            "olga",
            json!({
                "agents": [robot], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }],
            }),
        )
        .await
        .expect(StatusCode::CREATED);
    let whole = id(&given.body["scope_grants"][0]);
    t.w.exec(
        "UPDATE agent_grants SET limits = '{\"v\": 1, \"rules\": [{\"effect\": \"deny\", \"methods\": [\"DELETE\"]}]}' WHERE id = $1",
        &[whole],
    )
    .await;
    let limits = async || {
        let told = t.w.gateway_told(SERVICE_TOKEN, t.org, robot).await;
        assert_eq!(told.len(), 2, "each key once: {told:?}");
        let on_key = told.iter().find(|g| g["secret_id"] == json!(t.api_key));
        on_key.unwrap().clone()
    };
    let before = limits().await;
    assert_eq!(before["grant_id"], json!(whole));
    t.agent_from_request(robot, t.api_key, "1 hour").await;
    assert_eq!(limits().await, before);
}

#[tokio::test]
async fn access_given_to_one_agent_is_to_use_and_revives_no_other_grant() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    t.w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, scope) \
         SELECT org_id, $1, project_id, environment_id, id, 'delegate', '{\"actions\": [\"s3:GetObject\"], \"resources\": [\"*\"]}' \
         FROM secrets WHERE id = $2",
        &[agent, t.api_key],
    )
    .await;
    assert_eq!(t.gateway_sees(agent).await, Vec::<Uuid>::new());
    t.given_by_request(Some(t.api_key), Some(agent), "1 hour")
        .await;
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, agent).await;
    let modes: Vec<&Value> = told.iter().map(|g| &g["mode"]).collect();
    assert_eq!(modes, [&json!("relay")]);
}

#[tokio::test]
async fn a_request_never_leaves_access_without_an_end_or_an_agent_that_writes() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    let mut c = t.w.pg.admin().await;
    for (what, columns, values) in [
        ("no end", "request_id", "gen_random_uuid()"),
        (
            "an agent with no request",
            "agent_id, expires_at",
            "$4, now() + interval '1 hour'",
        ),
        (
            "an agent that writes",
            "agent_id, request_id, expires_at, can_write",
            "$4, gen_random_uuid(), now() + interval '1 hour', true",
        ),
    ] {
        let made = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "INSERT INTO access_grants (org_id, project_id, user_id, {columns}) \
             SELECT $1, $2, $3, {values} WHERE $4::uuid IS NOT NULL"
        )))
        .bind(t.org)
        .bind(t.project)
        .bind(t.bob)
        .bind(agent)
        .execute(&mut c)
        .await;
        assert!(made.is_err(), "{what}");
    }
}
