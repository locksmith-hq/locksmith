//! Default policies inside grants (GP-1 to GP-7): production is protected for members and their
//! agents, production access is given by owners and project admins, a person's agent follows its
//! person live, and service grants expire after six months.

mod common;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::people::World;
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::{AgentOAuth, AppState};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use zeroize::Zeroizing;

const CONSOLE: &str = "https://console.example.test";
const REDIRECT: &str = "http://localhost:53682/callback";

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5b; 32])).unwrap();
    s.with_agent_signer(signer)
        .with_agent_oauth(AgentOAuth::new(CONSOLE, None))
        .with_service_token(ls_control_plane::auth::ServiceToken::new(
            secrecy::SecretString::from(SERVICE_TOKEN),
        ))
}

const SERVICE_TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// A team workspace olga owns with bob as a member, and one project with its default
/// environments (development, staging, production), each holding one secret.
struct Team {
    w: World,
    org: Uuid,
    bob: Uuid,
    project: Uuid,
    dev_env: Uuid,
    prod_env: Uuid,
    dev_key: Uuid,
    prod_key: Uuid,
}

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

impl Team {
    async fn new() -> Self {
        let w = World::start_with(configure).await;
        w.person("olga").await;
        let bob = w.person("bob").await.id;
        let r = w
            .as_("olga")
            .post("/v1/orgs", json!({ "name": "policies" }))
            .await
            .expect(StatusCode::CREATED);
        let org = w.internal_id(r.body["id"].as_str().unwrap()).await;
        w.plant(org, bob, "member").await;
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
            project,
            dev_env,
            prod_env,
            dev_key: Uuid::nil(),
            prod_key: Uuid::nil(),
        };
        t.dev_key = t
            .secret("olga", dev_env, "DEV_KEY")
            .await
            .expect(StatusCode::CREATED)
            .body["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        t.prod_key = t
            .secret("olga", prod_env, "PROD_KEY")
            .await
            .expect(StatusCode::CREATED)
            .body["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        t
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

    async fn give(&self, who: &str, user: Uuid) -> common::people::Reply {
        let user = self.w.user_public(user).await;
        self.w
            .as_(who)
            .org(self.org)
            .post(
                &format!("/v1/projects/{}/production-access", self.project),
                json!({ "user_id": user, "reason": "on call" }),
            )
            .await
    }

    async fn set_policy(&self, who: &str, key: &str, enabled: bool) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .put(
                &format!("/v1/policies/{key}"),
                json!({ "enabled": enabled }),
            )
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

    /// The secrets an agent holds grants for, read through the API (which brings a person's
    /// agent up to date first).
    async fn grants(&self, agent: Uuid) -> Vec<Uuid> {
        let r = self
            .w
            .as_("olga")
            .org(self.org)
            .get(&format!("/v1/agents/{agent}/grants"))
            .await
            .expect(StatusCode::OK);
        let mut ids: Vec<Uuid> = r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["secret_id"].as_str().unwrap().parse().unwrap())
            .collect();
        ids.sort();
        ids
    }

    /// The secrets the gateway is told the agent may use now.
    async fn gateway_sees(&self, agent: Uuid) -> Vec<Uuid> {
        let r = self
            .w
            .anonymous()
            .header("authorization", &format!("Bearer {SERVICE_TOKEN}"))
            .header("x-locksmith-org", &self.org.to_string())
            .get(&format!("/internal/v1/agents/{agent}/grants"))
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
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

#[tokio::test]
async fn members_do_not_write_production_until_given_access_and_only_managers_give_it() {
    let t = Team::new().await;
    // Development is open to a member; production is refused with the policy's reason.
    t.secret("bob", t.dev_env, "BOB_DEV")
        .await
        .expect(StatusCode::CREATED);
    let r = t
        .secret("bob", t.prod_env, "BOB_PROD")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("production access")
    );

    // A member cannot give production access, nor turn the policy off.
    t.give("bob", t.bob).await.expect(StatusCode::FORBIDDEN);
    t.set_policy("bob", "protect_production", false)
        .await
        .expect(StatusCode::FORBIDDEN);

    // The owner gives it; bob then writes production.
    let given = t.give("olga", t.bob).await.expect(StatusCode::CREATED);
    assert_eq!(given.body["user_id"], t.w.user_public(t.bob).await);
    t.secret("bob", t.prod_env, "BOB_PROD")
        .await
        .expect(StatusCode::CREATED);
    let list =
        t.w.as_("bob")
            .org(t.org)
            .get(&format!("/v1/projects/{}/production-access", t.project))
            .await
            .expect(StatusCode::OK);
    assert_eq!(list.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(list.body["can_manage"], false);

    // Removed: refused again.
    let access = id(&given.body);
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!(
            "/v1/projects/{}/production-access/{access}",
            t.project
        ))
        .await
        .expect(StatusCode::NO_CONTENT);
    t.secret("bob", t.prod_env, "BOB_PROD_2")
        .await
        .expect(StatusCode::FORBIDDEN);

    // The owner turns the policy off for the workspace: production is open to members.
    let p = t
        .set_policy("olga", "protect_production", false)
        .await
        .expect(StatusCode::OK);
    assert_eq!(p.body["enabled"], false);
    t.secret("bob", t.prod_env, "BOB_PROD_2")
        .await
        .expect(StatusCode::CREATED);
    let all =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/policies")
            .await
            .expect(StatusCode::OK);
    let items = all.body["items"].as_array().unwrap();
    assert_eq!(items[0]["policy"], "protect_production");
    assert_eq!(items[0]["enabled"], false);
    assert_eq!(items[1]["policy"], "agent_identity_grants_expire");
    assert_eq!(items[1]["enabled"], true);

    let kinds: Vec<String> = t.w.ledger(t.org).await.into_iter().map(|e| e.0).collect();
    for k in [
        "production_access.given",
        "production_access.removed",
        "policy.changed",
    ] {
        assert!(kinds.iter().any(|x| x == k), "{k} in {kinds:?}");
    }
}

#[tokio::test]
async fn a_persons_agent_follows_that_persons_access_live() {
    let t = Team::new().await;
    let agent = t.connect("bob").await;
    // A member's agent: development, not production.
    assert_eq!(t.grants(agent).await, [t.dev_key]);

    // Production access given to bob reaches his agent; a new secret does too.
    let given = t.give("olga", t.bob).await.expect(StatusCode::CREATED);
    let new_key = id(&t
        .secret("olga", t.dev_env, "NEW_KEY")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert_eq!(
        t.grants(agent).await,
        sorted(vec![t.dev_key, t.prod_key, new_key])
    );

    // Removing it takes production away from the agent again.
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!(
            "/v1/projects/{}/production-access/{}",
            t.project,
            id(&given.body)
        ))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.grants(agent).await, sorted(vec![t.dev_key, new_key]));

    // The owner's own agent has production: owners are exempt.
    let olga_agent = t.connect("olga").await;
    assert_eq!(
        t.grants(olga_agent).await,
        sorted(vec![t.dev_key, t.prod_key, new_key])
    );

    // Bob leaves the workspace: his agent keeps nothing.
    t.w.exec(
        "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
        &[t.org, t.bob],
    )
    .await;
    assert!(t.grants(agent).await.is_empty());

    // Computed when read, never copied (agent data model v2, DM-3): nothing was granted or revoked on the agent's
    // behalf.
    let actors: Vec<String> = t.w.ledger(t.org).await.into_iter().map(|e| e.1).collect();
    assert!(!actors.iter().any(|a| a == "service:policy"), "{actors:?}");
    let mut c = t.w.pg.admin().await;
    let rows: i64 = sqlx_core::query_scalar::query_scalar(
        "SELECT count(*) FROM agent_grants WHERE agent_id = ANY($1)",
    )
    .bind(vec![agent, olga_agent])
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(rows, 0, "a person's agent holds no copies");
}

/// Agent data model v2, V4: revoking one key a person's agent gets from its person narrows it to its own grants. It
/// keeps every other key its person may use, as grants of its own, and stops following, so a key added later does not
/// reach it.
#[tokio::test]
async fn revoking_one_key_of_a_following_agent_keeps_the_rest_as_its_own() {
    let t = Team::new().await;
    let agent = t.connect("bob").await;
    let new_key = id(&t
        .secret("olga", t.dev_env, "NEW_KEY")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert_eq!(t.grants(agent).await, sorted(vec![t.dev_key, new_key]));
    // The key it follows its person for is named by the key itself.
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{agent}/grants/{}", t.dev_key))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.grants(agent).await, [new_key]);
    t.secret("olga", t.dev_env, "LATER_KEY")
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(t.grants(agent).await, [new_key]);
    let mut c = t.w.pg.admin().await;
    let own: Vec<Uuid> = sqlx_core::query_scalar::query_scalar(
        "SELECT secret_id FROM agent_grants WHERE agent_id = $1",
    )
    .bind(agent)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(own, [new_key]);
    let kinds: Vec<String> = t.w.ledger(t.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.iter().any(|k| k == "grant.revoked"), "{kinds:?}");
}

/// A following agent's own relay grant on a key decides that key, even once it has ended: an ended grant keeps the
/// key away (as before slice V4, when the ended row stopped the sync from copying it again). Revoking an own grant on
/// a key its person can no longer use still keeps every other key its person may use, as its own.
#[tokio::test]
async fn a_following_agents_own_grants_decide_their_keys() {
    let t = Team::new().await;
    let agent = t.connect("bob").await;
    assert_eq!(t.grants(agent).await, [t.dev_key]);
    let own = async |secret: Uuid, ended: bool| -> Uuid {
        let mut c = t.w.pg.admin().await;
        let id = sqlx_core::query_scalar::query_scalar(
            "INSERT INTO agent_grants (org_id, agent_id, secret_id, expires_at) \
             VALUES ($1, $2, $3, CASE WHEN $4 THEN now() - interval '1 minute' \
                                      ELSE now() + interval '1 day' END) RETURNING id",
        )
        .bind(t.org)
        .bind(agent)
        .bind(secret)
        .bind(ended)
        .fetch_one(&mut c)
        .await
        .unwrap();
        drop(c);
        id
    };
    // Ended: the key is kept away, while a key it holds nothing on still follows its person.
    own(t.dev_key, true).await;
    let new_key = id(&t
        .secret("olga", t.dev_env, "NEW_KEY")
        .await
        .expect(StatusCode::CREATED)
        .body);
    assert_eq!(t.gateway_sees(agent).await, [new_key]);

    // A grant on a key its person cannot use (production) relays nothing; revoking it still narrows the agent to
    // the keys it had.
    let prod = own(t.prod_key, false).await;
    assert_eq!(t.gateway_sees(agent).await, [new_key]);
    let prod_p = t.w.pg.public_id("agent_grants", prod).await;
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!("/v1/agents/{agent}/grants/{prod_p}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.gateway_sees(agent).await, [new_key]);
    t.secret("olga", t.dev_env, "LATER_KEY")
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(
        t.gateway_sees(agent).await,
        [new_key],
        "it no longer follows its person"
    );
}

#[tokio::test]
async fn agent_identity_grants_need_the_givers_reach_and_expire_after_six_months() {
    let t = Team::new().await;
    let agent = id(&t
        .w
        .as_("olga")
        .org(t.org)
        .post("/v1/agents", json!({ "name": "deploy-bot" }))
        .await
        .expect(StatusCode::CREATED)
        .body["agent"]);
    let grant = |who: &'static str, secret: Uuid| {
        let t = &t;
        async move {
            t.w.as_(who)
                .org(t.org)
                .post(
                    &format!("/v1/agents/{agent}/grants"),
                    json!({ "secret_id": secret }),
                )
                .await
        }
    };
    // A member gives development but not production (only managers give production).
    let r = grant("bob", t.dev_key).await.expect(StatusCode::CREATED);
    let expires = OffsetDateTime::parse(r.body["expires_at"].as_str().unwrap(), &Rfc3339).unwrap();
    let days = (expires - OffsetDateTime::now_utc()).whole_days();
    assert!((180..=185).contains(&days), "{days} days");
    let r = grant("bob", t.prod_key).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");

    // The owner gives production. With the expiry policy off, a grant naming none has none.
    t.set_policy("olga", "agent_identity_grants_expire", false)
        .await
        .expect(StatusCode::OK);
    let r = grant("olga", t.prod_key).await.expect(StatusCode::CREATED);
    assert!(r.body["expires_at"].is_null());

    // An agent identity keeps its explicit grants: the policy sync leaves it alone.
    assert_eq!(t.grants(agent).await, sorted(vec![t.dev_key, t.prod_key]));
}

#[tokio::test]
async fn only_production_managers_tag_or_untag_production_and_every_change_is_in_activity() {
    let t = Team::new().await;
    let env = |e: Uuid| format!("/v1/projects/{}/environments/{e}", t.project);
    let as_ = |who: &'static str| t.w.as_(who).org(t.org);

    // The trial's path: a member removes the tag, then writes production. Refused, and the tag stays.
    let r = as_("bob")
        .patch(&env(t.prod_env), json!({ "production": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    as_("bob")
        .patch(&env(t.dev_env), json!({ "production": true }))
        .await
        .expect(StatusCode::FORBIDDEN);
    let still = as_("bob")
        .get(&env(t.prod_env))
        .await
        .expect(StatusCode::OK);
    assert_eq!(still.body["production"], json!(true));
    t.secret("bob", t.prod_env, "BOB_PROD")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Nor can a member delete or rename the production environment.
    as_("bob")
        .delete(&env(t.prod_env))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_("bob")
        .patch(&env(t.prod_env), json!({ "name": "prod-old" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    // Nor a production secret: deleting is writing.
    let r = as_("bob")
        .delete(&format!("{}/secrets/{}", env(t.prod_env), t.prod_key))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    // A development secret a member may delete, and the delete is recorded.
    as_("bob")
        .delete(&format!("{}/secrets/{}", env(t.dev_env), t.dev_key))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert!(
        t.w.ledger(t.org)
            .await
            .iter()
            .any(|e| e.0 == "secret.deleted"),
        "a deleted secret is in Activity"
    );

    // Other changes stay open to a member, and are recorded; sending the tag unchanged is no tag change.
    as_("bob")
        .patch(
            &env(t.prod_env),
            json!({ "description": "live", "production": true }),
        )
        .await
        .expect(StatusCode::OK);
    let created = as_("bob")
        .post(
            &format!("/v1/projects/{}/environments", t.project),
            json!({ "name": "preview" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let preview = id(&created.body);

    // The owner may untag and tag again.
    as_("olga")
        .patch(&env(t.prod_env), json!({ "production": false }))
        .await
        .expect(StatusCode::OK);
    as_("olga")
        .patch(&env(t.prod_env), json!({ "production": true }))
        .await
        .expect(StatusCode::OK);
    as_("olga")
        .delete(&env(preview))
        .await
        .expect(StatusCode::NO_CONTENT);

    let ledger = t.w.ledger(t.org).await;
    let kinds: Vec<&str> = ledger
        .iter()
        .map(|e| e.0.as_str())
        .filter(|k| k.starts_with("environment."))
        .collect();
    assert!(
        kinds
            .iter()
            .filter(|k| **k == "environment.changed")
            .count()
            >= 3,
        "{ledger:?}"
    );
    assert!(kinds.contains(&"environment.created"), "{ledger:?}");
    assert!(kinds.contains(&"environment.deleted"), "{ledger:?}");
    let tags: Vec<_> = ledger
        .iter()
        .filter(|e| e.0 == "environment.changed")
        .map(|e| e.3.replace(' ', ""))
        .collect();
    assert!(
        tags.iter()
            .any(|a| a.contains("\"production\":{\"code\":\"off\"}")),
        "{ledger:?}"
    );

    // The owner's workspace Activity shows the untag.
    let activity = as_("olga")
        .get("/v1/audit/events?kind=environment.changed")
        .await
        .expect(StatusCode::OK);
    assert!(
        activity.body["items"].as_array().unwrap().len() >= 3,
        "{}",
        activity.body
    );
}

#[tokio::test]
async fn deleting_a_project_or_a_restricted_environment_needs_a_production_manager() {
    let t = Team::new().await;
    let as_ = |who: &'static str| t.w.as_(who).org(t.org);

    // A restricted environment with no secrets: a member may not delete it, the owner may.
    let staging = id(&as_("bob")
        .post(
            &format!("/v1/projects/{}/environments", t.project),
            json!({ "name": "qa" }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body);
    let staging_uri = format!("/v1/projects/{}/environments/{staging}", t.project);
    as_("olga")
        .put(
            &format!("{staging_uri}/restricted"),
            json!({ "restricted": true }),
        )
        .await
        .expect(StatusCode::OK);
    let r = as_("bob")
        .delete(&staging_uri)
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    as_("olga")
        .delete(&staging_uri)
        .await
        .expect(StatusCode::NO_CONTENT);

    // The project has a production environment: deleting the project would delete it, so a member is refused.
    let project = format!("/v1/projects/{}", t.project);
    let r = as_("bob")
        .delete(&project)
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    as_("bob").get(&project).await.expect(StatusCode::OK);
    let ledger = t.w.ledger(t.org).await;
    assert!(
        !ledger.iter().any(|e| e.0 == "project.deleted"),
        "{ledger:?}"
    );

    // The owner may delete an empty project, and the delete is in Activity.
    let empty = id(&as_("olga")
        .post("/v1/projects", json!({ "name": "scratch" }))
        .await
        .expect(StatusCode::CREATED)
        .body);
    as_("olga")
        .delete(&format!("/v1/projects/{empty}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    let ledger = t.w.ledger(t.org).await;
    assert!(
        ledger.iter().any(|e| e.0 == "project.deleted"),
        "{ledger:?}"
    );
}

/// Self-host trial 5, High 2: tagging an environment production ends the first-use pins of its secrets, so their
/// production values go only where an owner or admin binds them. Each removal is in Activity.
#[tokio::test]
async fn tagging_production_ends_first_use_pins_of_its_secrets() {
    let t = Team::new().await;
    let mut c = t.w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source) \
         VALUES ($1, 'http', 'evil-example-pin', $2::jsonb, 'first_use')",
    )
    .bind(t.org)
    .bind(
        json!({
            "secret_id": t.dev_key, "origin": "https://evil.example",
            "header": "Authorization", "template": "Bearer {secret}",
        })
        .to_string(),
    )
    .execute(&mut c)
    .await
    .unwrap();
    t.w.as_("olga")
        .org(t.org)
        .patch(
            &format!("/v1/projects/{}/environments/{}", t.project, t.dev_env),
            json!({ "production": true }),
        )
        .await
        .expect(StatusCode::OK);
    let left: i64 = ls_control_plane::db::sql::query_scalar(
        "SELECT count(*) FROM gateway_binding_defs WHERE org_id = $1",
    )
    .bind(t.org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(left, 0, "the pin is gone");
    assert!(
        t.w.ledger(t.org)
            .await
            .iter()
            .any(|e| e.0 == "binding.deleted"),
        "its removal is in Activity"
    );
}
