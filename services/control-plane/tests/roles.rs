//! Who may act on agents, grants, workspace-wide switches and Activity (owner decision
//! 2026-12-05): members act on their own agents, owners and admins on all of them; a grant goes
//! only to your own agent or an agent identity; a grant is revoked by whoever could give it or the
//! agent's own person; members read the Activity of their projects, themselves and their agents.

mod common;

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::people::World;
use ls_control_plane::agent_token::AgentTokenSigner;
use ls_control_plane::app::{AgentOAuth, AppState};
use ls_control_plane::auth::ServiceToken;
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const CONSOLE: &str = "https://console.example.test";
const REDIRECT: &str = "http://localhost:53682/callback";
const GATEWAY_TOKEN: &str = "test-only-gateway-service-token-0123456789";

fn configure(s: AppState) -> AppState {
    let signer = AgentTokenSigner::from_seed(Zeroizing::new([0x5c; 32])).unwrap();
    s.with_agent_signer(signer)
        .with_agent_oauth(AgentOAuth::new(CONSOLE, None))
        .with_service_token(ServiceToken::new(SecretString::from(GATEWAY_TOKEN)))
}

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

/// A workspace olga owns with bob as a member, one project with a development and a production
/// secret.
struct Team {
    w: World,
    org: Uuid,
    bob: Uuid,
    dev_key: Uuid,
    prod_key: Uuid,
}

impl Team {
    async fn new() -> Self {
        let w = World::start_with(configure).await;
        w.person("olga").await;
        let bob = w.person("bob").await.id;
        let org = w
            .internal_id(
                w.as_("olga")
                    .post("/v1/orgs", json!({ "name": "roles" }))
                    .await
                    .expect(StatusCode::CREATED)
                    .body["id"]
                    .as_str()
                    .unwrap(),
            )
            .await;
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
        let env = |production: bool| -> Uuid {
            id(envs["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["production"] == production)
                .unwrap())
        };
        let (dev_env, prod_env) = (env(false), env(true));
        let secret = |env: Uuid, name: &'static str| {
            let w = &w;
            async move {
                id(&w
                    .as_("olga")
                    .org(org)
                    .post(
                        &format!("/v1/projects/{project}/environments/{env}/secrets"),
                        json!({ "name": name }),
                    )
                    .await
                    .expect(StatusCode::CREATED)
                    .body)
            }
        };
        let dev_key = secret(dev_env, "DEV_KEY").await;
        let prod_key = secret(prod_env, "PROD_KEY").await;
        Self {
            w,
            org,
            bob,
            dev_key,
            prod_key,
        }
    }

    /// An agent identity `who` registered. Only owners and admins enroll one now, so for bob it is
    /// one he registered before that rule: the owner enrolls it and it is recorded as his.
    async fn register(&self, who: &str, name: &str) -> Uuid {
        let agent = id(&self
            .w
            .as_("olga")
            .org(self.org)
            .post("/v1/agents", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED)
            .body["agent"]);
        if who == "bob" {
            self.w
                .exec(
                    "UPDATE agents SET created_by = $2 WHERE id = $1",
                    &[agent, self.bob],
                )
                .await;
        }
        agent
    }

    async fn grant(&self, who: &str, agent: Uuid, secret: Uuid) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .post(
                &format!("/v1/agents/{agent}/grants"),
                json!({ "secret_id": secret }),
            )
            .await
    }

    async fn block(&self, who: &str, agent: Uuid) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .put(
                &format!("/v1/agents/{agent}/block"),
                json!({ "duration": "1h" }),
            )
            .await
    }

    async fn unblock(&self, who: &str, agent: Uuid) -> common::people::Reply {
        self.w
            .as_(who)
            .org(self.org)
            .delete(&format!("/v1/agents/{agent}/block"))
            .await
    }

    /// Connect an MCP client as `who` (sign in + Allow) and return its agent.
    async fn connect(&self, who: &str) -> Uuid {
        id(&self.connect_reply(who).await.expect(StatusCode::OK).body["agent"])
    }

    /// The Connect page's answer when `who` signs in and allows a new MCP client.
    async fn connect_reply(&self, who: &str) -> common::people::Reply {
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
        self.w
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
    }

    /// The agents the gateway refuses as blocked, sorted.
    async fn blocked_agents(&self) -> Vec<Uuid> {
        self.access_ids("blocked_agents").await
    }

    /// The blocked agents whose person is no longer a member, sorted.
    async fn removed_agents(&self) -> Vec<Uuid> {
        self.access_ids("removed_agents").await
    }

    /// One id list of the gateway's agent-access answer, sorted.
    async fn access_ids(&self, field: &str) -> Vec<Uuid> {
        let r = self
            .w
            .anonymous()
            .header("authorization", &format!("Bearer {GATEWAY_TOKEN}"))
            .header("x-locksmith-org", &self.org.to_string())
            .get("/internal/v1/agent-access")
            .await
            .expect(StatusCode::OK);
        let mut ids: Vec<Uuid> = r.body[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().parse().unwrap())
            .collect();
        ids.sort();
        ids
    }

    /// The ids of the sessions `who` lists, sorted.
    async fn sessions(&self, who: &str) -> Vec<Uuid> {
        let r = self
            .w
            .as_(who)
            .org(self.org)
            .get("/v1/agent-sessions")
            .await
            .expect(StatusCode::OK);
        let mut ids = Vec::new();
        for s in r.body["items"].as_array().unwrap() {
            ids.push(self.w.internal_id(s["id"].as_str().unwrap()).await);
        }
        ids.sort();
        ids
    }

    /// `who` opens one session.
    async fn session(&self, who: &str, session: Uuid) -> common::people::Reply {
        let session = self.w.public_id("agent_sessions", session).await;
        self.w
            .as_(who)
            .org(self.org)
            .get(&format!("/v1/agent-sessions/{session}"))
            .await
    }

    /// The event codes `who` reads in Activity, with their targets.
    async fn activity(&self, who: &str) -> Vec<(String, String)> {
        let r = self
            .w
            .as_(who)
            .org(self.org)
            .get("/v1/audit/events?limit=100")
            .await
            .expect(StatusCode::OK);
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["kind"].as_str().unwrap().to_owned(),
                    e["target"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn members_act_on_their_own_agents_and_owners_on_every_agent() {
    let t = Team::new().await;
    let olga_bot = t.register("olga", "olga-bot").await;
    let bob_bot = t.register("bob", "bob-bot").await;

    // Someone else's agent: no delete, no reset, no block.
    let path = format!("/v1/agents/{olga_bot}");
    t.w.as_("bob")
        .org(t.org)
        .delete(&path)
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.as_("bob")
        .org(t.org)
        .post(&format!("{path}/enrollment-secret"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    t.block("bob", olga_bot).await.expect(StatusCode::FORBIDDEN);

    // His own agent: he blocks it and lifts his own block.
    t.block("bob", bob_bot).await.expect(StatusCode::OK);
    t.unblock("bob", bob_bot).await.expect(StatusCode::OK);

    // A block the owner set stays until an owner or admin lifts it.
    t.block("olga", bob_bot).await.expect(StatusCode::OK);
    t.unblock("bob", bob_bot)
        .await
        .expect(StatusCode::FORBIDDEN);
    t.unblock("olga", bob_bot).await.expect(StatusCode::OK);

    // Enrolling and removing agent identities is for owners and admins (the Roles page): bob
    // neither resets nor deletes the one he registered, and enrolls no new one, even with a body
    // that would not do.
    let bobs = format!("/v1/agents/{bob_bot}");
    t.w.as_("bob")
        .org(t.org)
        .post(&format!("{bobs}/enrollment-secret"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.as_("bob")
        .org(t.org)
        .delete(&bobs)
        .await
        .expect(StatusCode::FORBIDDEN);
    for body in [json!({ "name": "bob-bot-2" }), json!({ "name": 7 })] {
        let r = t.w.as_("bob").org(t.org).post("/v1/agents", body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
        assert_eq!(
            r.body["detail"],
            "Only an owner or admin of this workspace can do this."
        );
    }
    // A block with a bad body on someone else's agent is refused for who asks first.
    let r =
        t.w.as_("bob")
            .org(t.org)
            .put(
                &format!("/v1/agents/{olga_bot}/block"),
                json!({ "duration": "forever" }),
            )
            .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // The owner resets and deletes any agent.
    t.w.as_("olga")
        .org(t.org)
        .post(&format!("{bobs}/enrollment-secret"), json!({}))
        .await
        .expect(StatusCode::OK);
    t.w.as_("olga")
        .org(t.org)
        .delete(&bobs)
        .await
        .expect(StatusCode::NO_CONTENT);
    // The agent bob connected from his own client is his to remove.
    let connected = t.connect("bob").await;
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{connected}"))
        .await
        .expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_grant_goes_only_to_your_own_agent_or_a_agent_identity() {
    let t = Team::new().await;
    let olga_agent = t.connect("olga").await;
    let bob_agent = t.connect("bob").await;
    let service = t.register("olga", "deploy-bot").await;

    // Another person's agent never gets bob's access.
    t.grant("bob", olga_agent, t.dev_key)
        .await
        .expect(StatusCode::FORBIDDEN);
    // An agent identity, or his own agent, does.
    t.grant("bob", service, t.dev_key)
        .await
        .expect(StatusCode::CREATED);
    t.w.as_("olga")
        .org(t.org)
        .post(
            &format!("/v1/agents/{bob_agent}/grants"),
            json!({ "secret_id": t.prod_key }),
        )
        .await
        .expect(StatusCode::CREATED);
}

#[tokio::test]
async fn a_grant_is_revoked_by_whoever_could_give_it_or_the_agents_own_person() {
    let t = Team::new().await;
    let service = t.register("olga", "deploy-bot").await;
    let dev = id(&t
        .grant("olga", service, t.dev_key)
        .await
        .expect(StatusCode::CREATED)
        .body);
    let prod = id(&t
        .grant("olga", service, t.prod_key)
        .await
        .expect(StatusCode::CREATED)
        .body);
    // Bob could not give production, so he cannot take it away; development he can.
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{service}/grants/{prod}"))
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{service}/grants/{dev}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    // His own agent's production grant he may revoke, though he could not give it.
    let mine = t.register("bob", "bob-bot").await;
    let given = id(&t
        .grant("olga", mine, t.prod_key)
        .await
        .expect(StatusCode::CREATED)
        .body);
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{mine}/grants/{given}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    // The ledger names the person, not the dev service.
    let actors: Vec<String> = t.w.ledger(t.org).await.into_iter().map(|e| e.1).collect();
    assert!(
        actors.iter().any(|a| a == &format!("user:{}", t.bob)),
        "{actors:?}"
    );
}

#[tokio::test]
async fn workspace_wide_switches_are_for_owners_and_admins() {
    let t = Team::new().await;
    let bob = |m: &str| t.w.as_("bob").org(t.org).header("x-test", m);
    bob("pause")
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::FORBIDDEN);
    bob("revoke-all")
        .post("/v1/agent-sessions/revoke-all", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let tools =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/mcp/tools")
            .await
            .expect(StatusCode::OK);
    let tool = tools.body["items"][0].clone();
    let path = format!(
        "/v1/mcp/tools/{}/{}",
        tool["layer"].as_str().unwrap(),
        tool["tool"].as_str().unwrap()
    );
    bob("tool")
        .put(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    bob("workload")
        .delete(&format!("/v1/workload-identities/{}", Uuid::now_v7()))
        .await
        .expect(StatusCode::FORBIDDEN);

    // The owner may; an admin too.
    t.w.as_("olga")
        .org(t.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);
    t.w.exec(
        "UPDATE memberships SET role = 'admin' WHERE org_id = $1 AND user_id = $2",
        &[t.org, t.bob],
    )
    .await;
    bob("pause")
        .put("/v1/orgs/current/agent-pause", json!({ "paused": false }))
        .await
        .expect(StatusCode::OK);
    bob("tool")
        .put(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn members_read_the_activity_of_their_projects_themselves_and_their_agents() {
    let t = Team::new().await;
    let olga_bot = t.register("olga", "olga-bot").await;
    let bob_bot = t.register("bob", "bob-bot").await;
    t.grant("olga", olga_bot, t.dev_key)
        .await
        .expect(StatusCode::CREATED);
    t.w.as_("olga")
        .org(t.org)
        .put("/v1/orgs/current/agent-pause", json!({ "paused": true }))
        .await
        .expect(StatusCode::OK);

    let has = |events: &[(String, String)], kind: &str, target: &str| {
        events.iter().any(|(k, g)| k == kind && g == target)
    };
    let olga_bot_ref = format!("agent:{olga_bot}");
    let bob_bot_ref = format!("agent:{bob_bot}");

    // The owner reads everything.
    let all = t.activity("olga").await;
    assert!(has(&all, "agent.created", &olga_bot_ref), "{all:?}");
    assert!(has(&all, "agent.created", &bob_bot_ref), "{all:?}");
    assert!(all.iter().any(|(k, _)| k == "agents.paused"), "{all:?}");

    // Bob reads his own agent, and the grant on a secret of his project, but not olga's agent
    // being registered or the workspace being paused.
    let mine = t.activity("bob").await;
    assert!(has(&mine, "agent.created", &bob_bot_ref), "{mine:?}");
    assert!(mine.iter().any(|(k, _)| k == "grant.created"), "{mine:?}");
    assert!(!has(&mine, "agent.created", &olga_bot_ref), "{mine:?}");
    assert!(!mine.iter().any(|(k, _)| k == "agents.paused"), "{mine:?}");
}

/// Session page: a member lists and opens only the sessions of their own agents; owners and admins
/// see every session. Another person's session is a `404`, not a `403`, so its id says nothing.
#[tokio::test]
async fn members_see_only_their_own_agents_sessions() {
    let t = Team::new().await;
    let olga_bot = t.register("olga", "olga-bot").await;
    let bob_bot = t.register("bob", "bob-bot").await;
    let (olga_session, bob_session) = (Uuid::now_v7(), Uuid::now_v7());
    for (session, agent) in [(olga_session, olga_bot), (bob_session, bob_bot)] {
        t.w.exec(
            "INSERT INTO agent_sessions (id, org_id, agent_id, own_token, tokens, used) \
             VALUES ($1, $2, $3, $4, ARRAY[$4], ARRAY['mcp:agent'])",
            &[session, t.org, agent, Uuid::new_v4()],
        )
        .await;
    }
    let mut both = vec![olga_session, bob_session];
    both.sort();
    assert_eq!(t.sessions("olga").await, both);
    assert_eq!(t.sessions("bob").await, vec![bob_session]);

    let r = t.session("bob", bob_session).await.expect(StatusCode::OK);
    assert_eq!(r.body["agent_id"], json!(bob_bot));
    assert_eq!(r.body["used"], json!([{ "kind": "mcp", "slug": "agent" }]));
    t.session("bob", olga_session)
        .await
        .expect(StatusCode::NOT_FOUND);
    t.session("olga", bob_session).await.expect(StatusCode::OK);
    t.w.as_("olga")
        .org(t.org)
        .get("/v1/agent-sessions/se_00000000000000")
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn blocking_a_persons_agents_covers_the_ones_they_connect_again() {
    let t = Team::new().await;
    let first = t.connect("bob").await;
    let olga_agent = t.connect("olga").await;
    // An agent identity bob registered is not his: it is not blocked with him.
    t.register("bob", "bob-service").await;
    let ada = t.w.person("ada").await.id;
    t.w.plant(t.org, ada, "admin").await;
    let bobs = format!(
        "/v1/orgs/current/members/{}/agent-block",
        t.w.user_public(t.bob).await
    );
    let block = |who: &'static str, path: String| {
        let t = &t;
        async move {
            t.w.as_(who)
                .org(t.org)
                .put(&path, json!({ "duration": "indefinite" }))
                .await
        }
    };

    // A member blocks nobody, not even himself; an admin never blocks an owner.
    block("bob", bobs.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    let olgas = format!(
        "/v1/orgs/current/members/{}/agent-block",
        t.w.user_public(t.w.person("olga").await.id).await
    );
    block("ada", olgas).await.expect(StatusCode::FORBIDDEN);
    // Nobody outside the workspace.
    let stranger = t.w.user_public(t.w.person("sam").await.id).await;
    block(
        "olga",
        format!("/v1/orgs/current/members/{stranger}/agent-block"),
    )
    .await
    .expect(StatusCode::NOT_FOUND);

    // The owner blocks bob's agents: his connected agent is refused, olga's is not.
    let r = block("olga", bobs.clone()).await.expect(StatusCode::OK);
    assert_eq!(r.body["blocked"], true);
    assert!(r.body["until"].is_null());
    assert_eq!(t.blocked_agents().await, vec![first]);
    let members =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/orgs/current/members")
            .await
            .expect(StatusCode::OK)
            .body;
    let (bob_p, ada_p) = (t.w.user_public(t.bob).await, t.w.user_public(ada).await);
    let row = |user: &str| {
        members["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["user_id"] == user)
            .unwrap()
            .clone()
    };
    assert_eq!(row(&bob_p)["agents_blocked"], true);
    assert!(row(&bob_p)["agents_blocked_until"].is_null());
    assert_eq!(row(&ada_p)["agents_blocked"], false);

    // Connecting the client again makes no new agent.
    let r = t.connect_reply("bob").await.expect(StatusCode::FORBIDDEN);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("blocked your agents")
    );
    assert_eq!(t.blocked_agents().await, vec![first]);
    // Others still connect.
    let olga_again = t.connect("olga").await;
    assert_ne!(olga_again, olga_agent);

    // Bob cannot lift it; the admin can (bob is a member).
    t.w.as_("bob")
        .org(t.org)
        .delete(&bobs)
        .await
        .expect(StatusCode::FORBIDDEN);
    let r =
        t.w.as_("ada")
            .org(t.org)
            .delete(&bobs)
            .await
            .expect(StatusCode::OK);
    assert_eq!(r.body["blocked"], false);
    assert!(t.blocked_agents().await.is_empty());
    let second = t.connect("bob").await;
    assert_ne!(second, first);

    // A timed block covers both of bob's agents and ends by itself.
    let until = (time::OffsetDateTime::now_utc() + time::Duration::hours(2))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let r =
        t.w.as_("olga")
            .org(t.org)
            .put(&bobs, json!({ "until": until }))
            .await
            .expect(StatusCode::OK);
    assert!(r.body["until"].is_string());
    let mut both = vec![first, second];
    both.sort();
    assert_eq!(t.blocked_agents().await, both);
    // Blocked by an owner, not removed: the gateway says an admin blocked them.
    assert!(t.removed_agents().await.is_empty());

    let kinds: Vec<String> = t
        .activity("olga")
        .await
        .into_iter()
        .map(|(kind, _)| kind)
        .filter(|kind| kind.starts_with("member.agents_"))
        .collect();
    // Newest first: blocked, unblocked, blocked again.
    assert_eq!(
        kinds,
        [
            "member.agents_blocked",
            "member.agents_unblocked",
            "member.agents_blocked"
        ]
    );
}

/// A client `who` approves in the workspace: its client id, the code, the PKCE verifier and the agent.
async fn approve(t: &Team, who: &str) -> (String, String, String, Uuid) {
    let client_id =
        t.w.anonymous()
            .post(
                "/v1/oauth/register",
                json!({ "client_name": "Claude Code", "redirect_uris": [REDIRECT] }),
            )
            .await
            .expect(StatusCode::CREATED)
            .body["client_id"]
            .as_str()
            .unwrap()
            .to_owned();
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let approved =
        t.w.as_(who)
            .org(t.org)
            .post(
                "/v1/oauth/authorize",
                json!({
                    "client_id": client_id, "redirect_uri": REDIRECT,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                }),
            )
            .await
            .expect(StatusCode::OK)
            .body;
    let back = url::Url::parse(approved["redirect_to"].as_str().unwrap()).unwrap();
    let code = back
        .query_pairs()
        .find(|(n, _)| n == "code")
        .unwrap()
        .1
        .into_owned();
    (client_id, code, verifier, id(&approved["agent"]))
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// The token endpoint's answer to exchanging an approved client's code.
async fn exchange(t: &Team, client_id: &str, code: &str, verifier: &str) -> common::people::Reply {
    t.w.anonymous()
        .post_form(
            "/v1/oauth/token",
            form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("code_verifier", verifier),
                ("redirect_uri", REDIRECT),
                ("client_id", client_id),
            ]),
        )
        .await
}

/// A person's agents end with their membership: once removed from the workspace (by an owner, or
/// by their company's directory), every agent they connected is deleted (owner decision
/// 2026-12-14), the gateway keeps refusing them as removed while a token minted before can still
/// verify, none of them gets a new token, and a code they approved before leaving is refused. A
/// agent identity they registered keeps working. Adding them back does not bring the agents back.
#[tokio::test]
async fn removing_a_member_ends_the_agents_they_connected() {
    let t = Team::new().await;
    // Bob connects a client and gets its tokens, and approves a second one he has not used yet.
    let (client_id, code, verifier, bobs_agent) = approve(&t, "bob").await;
    let tokens = exchange(&t, &client_id, &code, &verifier)
        .await
        .expect(StatusCode::OK)
        .body;
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    let refresh_once = || {
        let t = &t;
        let body = form(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)]);
        async move { t.w.anonymous().post_form("/v1/oauth/token", body).await }
    };
    refresh_once().await.expect(StatusCode::OK);
    let (later_client, later_code, later_verifier, later_agent) = approve(&t, "bob").await;
    let service = t.register("bob", "bob-service").await;
    assert!(t.blocked_agents().await.is_empty());

    // The owner removes bob.
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!(
            "/v1/orgs/current/members/{}",
            t.w.user_public(t.bob).await
        ))
        .await
        .expect(StatusCode::NO_CONTENT);

    // His connected agents are refused at the gateway and get no new token; his agent identity is
    // not his. The code he approved before leaving is refused, and stays unused.
    let mut his = vec![bobs_agent, later_agent];
    his.sort();
    assert_eq!(t.blocked_agents().await, his);
    // The gateway tells them their person left, not that an admin blocked them.
    assert_eq!(t.removed_agents().await, his);
    let r = refresh_once().await.expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    let r = exchange(&t, &later_client, &later_code, &later_verifier)
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    assert!(!t.blocked_agents().await.contains(&service));

    // Back as a member, his old agents stay gone: no token for them, and he connects again.
    t.w.plant(t.org, t.bob, "member").await;
    assert_eq!(t.removed_agents().await, his);
    let r = refresh_once().await.expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    let r = exchange(&t, &later_client, &later_code, &later_verifier)
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert_eq!(r.body["error"], "invalid_grant");
    let (client_id, code, verifier, fresh) = approve(&t, "bob").await;
    exchange(&t, &client_id, &code, &verifier)
        .await
        .expect(StatusCode::OK);
    assert!(!t.blocked_agents().await.contains(&fresh));
}
