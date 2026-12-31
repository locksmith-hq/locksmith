//! Asking for access (migration 0198): who may answer, what a yes gives and to whom, and how it ends.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::{FakeCheck, ManagedAccess};
use common::people::{Reply, World};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::authz::Permission;
use ls_control_plane::authz::roles::RoleSource;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::notify::fanout;
use ls_control_plane::project_access::AccessFuture;
use serde_json::{Value, json};
use uuid::Uuid;

const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const REQUESTS: &str = "/v1/access-requests";

/// Olga owns the workspace and Pat administers the project. Dana is a developer there, Vic sees names only, and Nora is
/// a member with no role on it.
struct Shop {
    w: World,
    org: Uuid,
    dana: Uuid,
    project: Uuid,
    dev: Uuid,
    prod: Uuid,
    dev_key: Uuid,
    prod_key: Uuid,
    /// Dana's agent, which follows her access, and another one of hers.
    laptop: Uuid,
    other: Uuid,
    robot: Uuid,
    /// Who reports to whom: nobody to anybody until a test says so.
    managed: Arc<ManagedAccess>,
}

/// Every extra role lets its user stop agents, and nothing else.
struct MayStopAgents;

impl RoleSource for MayStopAgents {
    fn keys<'a>(&'a self, _: &'a mut PgConnection, _: Uuid) -> AccessFuture<'a, Vec<String>> {
        Box::pin(async { Ok(vec![Permission::AgentsStop.key().to_owned()]) })
    }
}

async fn shop() -> Shop {
    let managed = Arc::new(ManagedAccess::default());
    let source = managed.clone();
    let w = World::start_with(|s| {
        s.with_project_access(source)
            .with_role_source(Arc::new(MayStopAgents))
            .with_service_token(ServiceToken::new(secrecy::SecretString::from(TOKEN)))
            .with_mcp_check(Arc::new(FakeCheck::default()))
    })
    .await;
    let org = w.person("olga").await.org;
    let mut c = w.pg.admin().await;
    let mut m = w.pg.make(org).await;
    let project = m.project("orders").await;
    let mut dana = Uuid::nil();
    for (who, role) in [
        ("pat", Some("admin")),
        ("dana", Some("developer")),
        ("vic", Some("viewer")),
        ("nora", None),
    ] {
        let id = w.person(who).await.id;
        w.plant(org, id, "member").await;
        if who == "dana" {
            dana = id;
        }
        if let Some(role) = role {
            sql::query(
                "INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, $4)",
            )
            .bind(org)
            .bind(project)
            .bind(id)
            .bind(role)
            .execute(&mut c)
            .await
            .unwrap();
        }
    }
    let dev = m.environment(project, "dev").await;
    let prod = m.production(project, "live").await;
    let dev_key = m.secret(dev, "DEV_KEY").await;
    let prod_key = m.secret(prod, "PROD_KEY").await;
    let laptop = m.user_agent("laptop", dana).await;
    let other = m.user_agent("other", dana).await;
    let robot = m.agent("robot").await;
    Shop {
        w,
        org,
        dana,
        project,
        dev,
        prod,
        dev_key,
        prod_key,
        laptop,
        other,
        robot,
        managed,
    }
}

impl Shop {
    fn call(&self, who: &str) -> common::people::Call<'_> {
        self.w.as_(who).org(self.org)
    }

    /// `user` reports to `manager` from now on.
    async fn reports(&self, user: &str, manager: &str) {
        let (user, manager) = (
            self.w.person(user).await.id,
            self.w.person(manager).await.id,
        );
        self.managed.reports(user, manager);
    }

    fn for_key(&self, env: Uuid, key: Uuid, minutes: i32) -> Value {
        json!({
            "project_id": self.project, "environment_id": env, "secret_ids": [key], "minutes": minutes,
            "reason": "tonight's migration",
        })
    }

    async fn ask(&self, who: &str, body: Value) -> Reply {
        self.call(who).post(REQUESTS, body).await
    }

    /// Its secrets are named by the uuid here, and asked for by their public id, as an agent does.
    async fn agent_asks(&self, agent: Uuid, mut body: Value) -> Reply {
        body["agent_id"] = json!(agent);
        let ids = body.get_mut("secret_ids").and_then(Value::as_array_mut);
        for id in ids.into_iter().flatten() {
            let uuid: Uuid = id.as_str().unwrap().parse().unwrap();
            let filter = format!("id = '{uuid}'");
            *id = if self.w.count("secrets", self.org, &filter).await == 1 {
                json!(self.w.public_id("secrets", uuid).await)
            } else {
                json!("sec_00000000000000")
            };
        }
        self.w
            .anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &self.org.to_string())
            .post("/internal/v1/gateway/access-requests", body)
            .await
    }

    /// An agent's request for the production key, as its user finds it.
    async fn asked_by(&self, agent: Uuid, key: Uuid) -> Uuid {
        let r = self
            .agent_asks(
                agent,
                json!({ "secret_ids": [key], "minutes": 60, "reason": "run it" }),
            )
            .await
            .expect(StatusCode::OK);
        self.w
            .internal_id(r.body["request_id"].as_str().unwrap())
            .await
    }

    async fn act(&self, who: &str, request: Uuid, what: &str, body: Value) -> Reply {
        self.call(who)
            .post(&format!("{REQUESTS}/{request}/{what}"), body)
            .await
    }

    async fn approve(&self, who: &str, request: Uuid) -> Reply {
        self.act(who, request, "decision", json!({ "decision": "approve" }))
            .await
    }

    async fn get(&self, who: &str, request: Uuid) -> Reply {
        self.call(who).get(&format!("{REQUESTS}/{request}")).await
    }

    async fn list(&self, who: &str, query: &str) -> Vec<Uuid> {
        let r = self.call(who).get(&format!("{REQUESTS}{query}")).await;
        r.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(id)
            .collect()
    }

    /// The secrets the gateway is told the agent may use now.
    async fn sees(&self, agent: Uuid) -> Vec<Uuid> {
        let told = self.w.gateway_told(TOKEN, self.org, agent).await;
        let mut ids: Vec<Uuid> = told
            .iter()
            .map(|g| g["secret_id"].as_str().unwrap().parse().unwrap())
            .collect();
        ids.sort();
        ids
    }

    async fn kinds(&self) -> Vec<String> {
        let ledger = self.w.ledger(self.org).await;
        ledger.into_iter().map(|e| e.0).collect()
    }

    /// The kinds of the notifications `who` has, and their words.
    async fn told(&self, who: &str) -> Vec<(String, String)> {
        let db = self.w.pg.app_db(Default::default());
        fanout::run_org(&db, self.org, true).await;
        let r = self.call(who).get("/v1/notifications").await;
        r.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"].as_str().unwrap().starts_with("access_request."))
            .map(|i| (i["kind"].as_str().unwrap().to_owned(), i.to_string()))
            .collect()
    }
}

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

fn detail(r: &Reply) -> &str {
    r.body["detail"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn a_user_asks_a_project_admin_answers_and_the_access_ends() {
    let s = shop().await;
    let r = s
        .ask("dana", s.for_key(s.prod, s.prod_key, 120))
        .await
        .expect(StatusCode::CREATED);
    let request = id(&r.body);
    for (field, value) in [
        ("state", json!("open")),
        ("production", json!(true)),
        ("environment_name", json!("live")),
        ("can_approve", json!(false)),
        ("can_withdraw", json!(true)),
        ("reason", json!("tonight's migration")),
    ] {
        assert_eq!(r.body[field], value, "{field}");
    }
    assert_eq!(r.body["items"][0]["name"], "PROD_KEY");

    // Asking again for what waits is the same request.
    let again = s.ask("dana", s.for_key(s.prod, s.prod_key, 30)).await;
    assert_eq!(id(&again.expect(StatusCode::OK).body), request);

    // Those who may give it by hand are told, and it waits for them; nobody else sees it.
    for who in ["olga", "pat"] {
        assert_eq!(s.list(who, "?for=approval").await, [request], "{who}");
        let told = s.told(who).await;
        assert_eq!(told.len(), 1, "{who}: {told:?}");
        assert_eq!(told[0].0, "access_request.sent");
        assert!(told[0].1.contains("live / PROD_KEY"), "{told:?}");
        assert!(told[0].1.contains(&format!("/approvals/{request}")));
    }
    assert_eq!(s.list("dana", "?for=me").await, [request]);
    assert_eq!(s.list("dana", "?for=approval").await, Vec::<Uuid>::new());
    assert!(s.told("dana").await.is_empty());
    s.get("vic", request).await.expect(StatusCode::NOT_FOUND);
    s.approve("vic", request)
        .await
        .expect(StatusCode::NOT_FOUND);

    // Nobody approves their own.
    let r = s.approve("dana", request).await;
    assert!(detail(&r.expect(StatusCode::FORBIDDEN)).contains("their own request"));

    // The yes may give less time, never more.
    let longer = json!({ "decision": "approve", "minutes": 121 });
    s.act("pat", request, "decision", longer)
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert_eq!(s.sees(s.laptop).await, [s.dev_key]);
    let shorter = json!({ "decision": "approve", "minutes": 60, "note": "Only tonight" });
    let r = s
        .act("pat", request, "decision", shorter)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["state"], "active");
    assert_eq!(r.body["basis"], "project_admin");
    assert_eq!(r.body["can_end"], true);
    s.approve("olga", request)
        .await
        .expect(StatusCode::CONFLICT);

    // It is hers, and so each of her agents'; she hears it.
    let mut both = vec![s.dev_key, s.prod_key];
    both.sort();
    assert_eq!(s.sees(s.laptop).await, both);
    assert_eq!(s.sees(s.other).await, both);
    let told = s.told("dana").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0]
            .1
            .contains("approved your request for live / PROD_KEY")
    );
    assert!(s.get("dana", request).await.body["note"] == "Only tonight");
    let r = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    assert!(detail(&r.expect(StatusCode::CONFLICT)).contains("already"));

    // Over at its time, with nothing having to run for it.
    s.w.exec(
        "UPDATE access_grants SET expires_at = now() - interval '1 second' WHERE org_id = $1",
        &[s.org],
    )
    .await;
    s.w.exec(
        "UPDATE access_requests SET ends_at = now() - interval '1 second' WHERE org_id = $1",
        &[s.org],
    )
    .await;
    assert_eq!(s.sees(s.laptop).await, [s.dev_key]);
    assert_eq!(s.get("dana", request).await.body["state"], "ended");
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    let kinds = s.kinds().await;
    for k in [
        "access_request.opened",
        "access_request.sent",
        "access_request.decided",
        "access_grant.given",
    ] {
        assert_eq!(kinds.iter().filter(|x| *x == k).count(), 1, "{k}");
    }
}

#[tokio::test]
async fn an_agents_request_waits_for_its_user_who_sends_it_on_and_only_that_agent_gets_it() {
    let s = shop().await;
    let request = s.asked_by(s.laptop, s.prod_key).await;

    // Its user hears it, and nobody else sees it before they send it.
    let told = s.told("dana").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, "access_request.opened");
    assert!(
        told[0]
            .1
            .contains("laptop asks for access to live / PROD_KEY")
    );
    assert!(s.told("olga").await.is_empty());
    assert_eq!(s.list("olga", "").await, Vec::<Uuid>::new());
    s.get("olga", request).await.expect(StatusCode::NOT_FOUND);
    s.approve("pat", request)
        .await
        .expect(StatusCode::NOT_FOUND);
    assert_eq!(s.list("dana", "?for=approval").await, [request]);
    let r = s.get("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "draft");
    assert_eq!(
        (&r.body["can_send"], &r.body["can_approve"]),
        (&json!(true), &json!(false))
    );

    // Dana does not reach production, so she cannot say yes, only send it on.
    let r = s.approve("dana", request).await;
    assert!(detail(&r.expect(StatusCode::FORBIDDEN)).contains("Send the request on"));
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::OK);
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(s.told("pat").await.len(), 1);
    let r = s.approve("pat", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["agent_name"], "laptop");

    let mut both = vec![s.dev_key, s.prod_key];
    both.sort();
    assert_eq!(s.sees(s.laptop).await, both);
    assert_eq!(s.sees(s.other).await, [s.dev_key]);
    let own = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    own.expect(StatusCode::CREATED);
    let r = s
        .agent_asks(
            s.laptop,
            json!({ "secret_ids": [s.prod_key], "minutes": 60, "reason": "again" }),
        )
        .await;
    assert!(detail(&r.expect(StatusCode::CONFLICT)).contains("already"));

    // Dana ends it early.
    let r = s.act("dana", request, "end", json!({})).await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "ended");
    assert_eq!(s.sees(s.laptop).await, [s.dev_key]);
    assert!(s.kinds().await.contains(&"access_request.ended".to_owned()));
}

#[tokio::test]
async fn a_user_who_has_the_access_says_yes_to_their_own_agent_and_it_never_gets_more() {
    let s = shop().await;
    // The agent keeps to keys of its own and has none.
    s.w.exec(
        "UPDATE agent_profiles SET follows_person = false WHERE agent_id = $1",
        &[s.laptop],
    )
    .await;
    assert_eq!(s.sees(s.laptop).await, Vec::<Uuid>::new());
    let request = s.asked_by(s.laptop, s.dev_key).await;
    let r = s.act("dana", request, "send", json!({})).await;
    assert!(detail(&r.expect(StatusCode::CONFLICT)).contains("approve it for your agent"));
    let r = s.approve("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "own_agent");
    assert_eq!(s.sees(s.laptop).await, [s.dev_key]);
    // Nobody else was asked.
    assert!(s.told("olga").await.is_empty());

    // Dana loses the project, and her agent the key with it.
    s.w.exec("DELETE FROM project_members WHERE user_id = $1", &[s.dana])
        .await;
    assert_eq!(s.sees(s.laptop).await, Vec::<Uuid>::new());
}

#[tokio::test]
async fn an_agent_with_no_user_asks_those_who_may_give_it() {
    let s = shop().await;
    let env = s.w.public_id("environments", s.dev).await;
    let r = s
        .agent_asks(
            s.robot,
            json!({ "environment_id": env, "minutes": 60, "reason": "the nightly job" }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["state"], "open");
    let request =
        s.w.internal_id(r.body["request_id"].as_str().unwrap())
            .await;
    let told = s.told("pat").await;
    assert!(
        told[0].1.contains("robot asks for access to all of dev"),
        "{told:?}"
    );
    let r = s.approve("olga", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "owner");
    assert_eq!(s.sees(s.robot).await, [s.dev_key]);
    // Another ask for the same, and one with nothing named.
    let again = json!({ "environment_id": env, "minutes": 60, "reason": "again" });
    s.agent_asks(s.robot, again)
        .await
        .expect(StatusCode::CONFLICT);
    s.agent_asks(s.robot, json!({ "minutes": 60, "reason": "x" }))
        .await
        .expect(StatusCode::BAD_REQUEST);

    // Its last grant is removed where grants are: the request says that it is over.
    let grants = s
        .call("olga")
        .get(&format!("/v1/agent-scope-grants?agent_id={}", s.robot))
        .await
        .expect(StatusCode::OK);
    let grant = id(&grants.body["items"][0]);
    s.call("olga")
        .delete(&format!("/v1/agent-scope-grants/{grant}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(s.get("olga", request).await.body["state"], "ended");
}

#[tokio::test]
async fn whoever_may_stop_agents_ends_an_agents_access_and_sees_no_other_request() {
    let s = shop().await;
    let nora = s.w.person("nora").await.id;
    s.w.exec(
        "INSERT INTO member_roles (org_id, user_id, role_id) VALUES ($1, $2, $1)",
        &[s.org, nora],
    )
    .await;
    let request = s.asked_by(s.robot, s.dev_key).await;
    s.get("nora", request).await.expect(StatusCode::NOT_FOUND);
    s.approve("pat", request).await.expect(StatusCode::OK);
    let r = s.get("nora", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["can_end"], true);
    assert_eq!(r.body["can_approve"], false);
    s.act("nora", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.sees(s.robot).await, Vec::<Uuid>::new());

    // A user's access is not hers to see.
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let theirs = id(&r.expect(StatusCode::CREATED).body);
    s.approve("pat", theirs).await.expect(StatusCode::OK);
    s.get("nora", theirs).await.expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_whole_environment_is_not_had_while_one_of_its_secrets_is_restricted() {
    let s = shop().await;
    let mut m = s.w.pg.make(s.org).await;
    let root = m.secret(s.dev, "ROOT_KEY").await;
    s.w.exec(
        "UPDATE secrets SET restricted = true WHERE id = $1",
        &[root],
    )
    .await;
    let whole = json!({
        "project_id": s.project, "environment_id": s.dev, "minutes": 60, "reason": "the move",
    });
    let r = s.ask("dana", whole.clone()).await;
    let request = id(&r.expect(StatusCode::CREATED).body);
    s.approve("pat", request).await.expect(StatusCode::OK);
    // Now she has all of it.
    s.ask("dana", whole).await.expect(StatusCode::CONFLICT);
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);

    // Her agent's request is not hers to approve, and goes on to those who may.
    let env = s.w.public_id("environments", s.dev).await;
    let r = s
        .agent_asks(
            s.laptop,
            json!({ "environment_id": env, "minutes": 60, "reason": "the move" }),
        )
        .await
        .expect(StatusCode::OK);
    let request =
        s.w.internal_id(r.body["request_id"].as_str().unwrap())
            .await;
    let r = s.get("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["can_approve"], false);
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::OK);
    s.approve("pat", request).await.expect(StatusCode::OK);
    let mut both = [s.dev_key, root];
    both.sort();
    assert_eq!(s.sees(s.laptop).await, both);
}

#[tokio::test]
async fn an_agent_asks_by_name_and_hears_how_its_request_stands() {
    let s = shop().await;
    let ask = |project: &str, names: Value| json!({ "project": project, "environment": "live", "secret_names": names, "minutes": 60, "reason": "run it" });
    let stands = async |agent: Uuid, request: &str| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &s.org.to_string())
            .post(
                "/internal/v1/gateway/relay-approvals/status",
                json!({ "agent_id": agent, "approval_id": request }),
            )
            .await
    };
    let r = s
        .agent_asks(s.laptop, ask("orders", json!(["PROD_KEY"])))
        .await
        .expect(StatusCode::OK);
    let asked = r.body["request_id"].as_str().unwrap().to_owned();
    let request = s.w.internal_id(&asked).await;
    let r = s.get("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["items"][0]["name"], "PROD_KEY");
    // A wrong project, environment or secret is one answer, and so is a name with nowhere to look for it.
    for (project, names) in [
        ("payments", json!(["PROD_KEY"])),
        ("orders", json!(["DEV_KEY"])),
        ("orders", json!(["PROD_KEY", "NOPE"])),
    ] {
        s.agent_asks(s.laptop, ask(project, names))
            .await
            .expect(StatusCode::NOT_FOUND);
    }
    s.agent_asks(
        s.laptop,
        json!({ "secret_names": ["PROD_KEY"], "minutes": 60, "reason": "x" }),
    )
    .await
    .expect(StatusCode::BAD_REQUEST);

    let state = async || {
        let r = stands(s.laptop, &asked).await;
        r.expect(StatusCode::OK).body["state"].clone()
    };
    assert_eq!(state().await, "waiting");
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(state().await, "waiting");
    s.approve("pat", request).await.expect(StatusCode::OK);
    assert_eq!(state().await, "approved");
    s.act("pat", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(state().await, "expired");
    // Another agent of the same user hears nothing of it.
    stands(s.other, &asked).await.expect(StatusCode::NOT_FOUND);

    // An agent that acts for no user names a project only once it was given something there.
    s.agent_asks(s.robot, ask("orders", json!(["PROD_KEY"])))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode) \
         SELECT org_id, $1, project_id, environment_id, id, 'relay' FROM secrets WHERE id = $2",
        &[s.robot, s.dev_key],
    )
    .await;
    s.agent_asks(s.robot, ask("orders", json!(["PROD_KEY"])))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn what_the_asker_does_not_see_is_the_same_as_what_is_not_there() {
    let s = shop().await;
    let missing = Uuid::now_v7();
    for (who, body) in [
        ("nora", s.for_key(s.dev, s.dev_key, 60)),
        ("dana", s.for_key(s.dev, missing, 60)),
        // A secret of another environment.
        ("dana", s.for_key(s.dev, s.prod_key, 60)),
    ] {
        let r = s.ask(who, body).await.expect(StatusCode::NOT_FOUND);
        assert_eq!(detail(&r), "", "{who}");
    }
    // An agent asks with what its user sees.
    let noras = s.w.person("nora").await.id;
    let agent = s.w.pg.make(s.org).await.user_agent("noras", noras).await;
    for key in [s.dev_key, missing] {
        let ask = json!({ "secret_ids": [key], "minutes": 60, "reason": "x" });
        let r = s.agent_asks(agent, ask).await.expect(StatusCode::NOT_FOUND);
        // In words, which an API without this path does not give.
        assert!(detail(&r).starts_with("Nothing like that"));
    }
}

#[tokio::test]
async fn a_request_is_checked_before_it_is_kept() {
    let s = shop().await;
    let with = |key: &str, value: Value| {
        let mut body = s.for_key(s.prod, s.prod_key, 60);
        body[key] = value;
        body
    };
    for body in [
        with("reason", json!("  ")),
        with("reason", json!("x".repeat(501))),
        with("minutes", json!(4)),
        // More than a day in production.
        with("minutes", json!(1441)),
        with(
            "secret_ids",
            json!((0..11).map(|_| Uuid::now_v7()).collect::<Vec<_>>()),
        ),
    ] {
        s.ask("dana", body.clone())
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    // The owner has everything, and Dana may use the dev key; changing it is hers too, as a developer.
    for (who, change) in [("olga", false), ("dana", false), ("dana", true)] {
        let mut body = s.for_key(s.dev, s.dev_key, 60);
        body["can_change"] = json!(change);
        s.ask(who, body).await.expect(StatusCode::CONFLICT);
    }
    // A viewer sees the name, and may ask to change the value.
    let mut body = s.for_key(s.dev, s.dev_key, 43200);
    body["can_change"] = json!(true);
    let r = s.ask("vic", body).await.expect(StatusCode::CREATED);
    s.approve("pat", id(&r.body)).await.expect(StatusCode::OK);
    s.call("vic")
        .patch(
            &format!(
                "/v1/projects/{}/environments/{}/secrets/{}",
                s.project, s.dev, s.dev_key
            ),
            json!({ "name": "RENAMED" }),
        )
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_no_stands_for_an_hour_and_what_nobody_answers_closes() {
    let s = shop().await;
    let ask = || s.for_key(s.prod, s.prod_key, 60);
    let request = id(&s.ask("dana", ask()).await.expect(StatusCode::CREATED).body);
    let no = json!({ "decision": "deny", "note": "Use the replica" });
    let r = s.act("pat", request, "decision", no).await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "denied");
    assert!(s.told("dana").await[0].1.contains("denied your request"));
    let r = s.ask("dana", ask()).await;
    assert!(detail(&r.expect(StatusCode::CONFLICT)).contains("less than an hour ago"));
    s.w.exec(
        "UPDATE access_requests SET decided_at = now() - interval '61 minutes' WHERE id = $1",
        &[request],
    )
    .await;

    let request = id(&s.ask("dana", ask()).await.expect(StatusCode::CREATED).body);
    s.w.exec(
        "UPDATE access_requests SET closes_at = now() - interval '1 second' WHERE id = $1",
        &[request],
    )
    .await;
    // Closed from that moment, and told by the next pass.
    assert_eq!(s.get("dana", request).await.body["state"], "expired");
    assert_eq!(s.list("pat", "?for=approval").await, Vec::<Uuid>::new());
    s.approve("pat", request).await.expect(StatusCode::CONFLICT);
    let told = s.told("dana").await;
    assert!(told.iter().any(|t| t.1.contains("in time")), "{told:?}");

    // Taken back by whoever asked, and nobody else.
    let request = id(&s.ask("dana", ask()).await.expect(StatusCode::CREATED).body);
    s.act("pat", request, "withdraw", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = s.act("dana", request, "withdraw", json!({})).await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "withdrawn");
    assert_eq!(s.list("dana", "?for=me&waiting=true").await.len(), 0);
    assert_eq!(s.list("dana", "?for=me&waiting=false").await.len(), 3);
}

#[tokio::test]
async fn more_time_is_a_request_of_its_own() {
    let s = shop().await;
    let request = s.asked_by(s.laptop, s.prod_key).await;
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::OK);
    s.approve("pat", request).await.expect(StatusCode::OK);
    let more = json!({ "minutes": 30, "reason": "it is slow" });
    s.act("pat", request, "extend", more.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = s
        .act("dana", request, "extend", more)
        .await
        .expect(StatusCode::CREATED);
    let next = id(&r.body);
    // Dana asked, so it does not wait for her again.
    assert_eq!(r.body["state"], "open");
    assert_eq!(r.body["extends_id"], json!(request));
    assert_eq!(r.body["agent_id"], json!(s.laptop));
    s.approve("pat", next).await.expect(StatusCode::OK);
    // The first ends, the second goes on.
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
    let mut both = vec![s.dev_key, s.prod_key];
    both.sort();
    assert_eq!(s.sees(s.laptop).await, both);
    assert_eq!(s.get("dana", next).await.body["state"], "active");
}

#[tokio::test]
async fn an_asker_has_a_limited_number_of_requests_waiting() {
    let s = shop().await;
    let mut m = s.w.pg.make(s.org).await;
    for n in 0..21 {
        let key = m.secret(s.prod, &format!("KEY_{n}")).await;
        if n < 6 {
            let ask = json!({ "secret_ids": [key], "minutes": 60, "reason": "x" });
            let r = s.agent_asks(s.laptop, ask).await;
            r.expect(if n < 5 {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            });
        }
        let r = s.ask("dana", s.for_key(s.prod, key, 60)).await;
        r.expect(if n < 20 {
            StatusCode::CREATED
        } else {
            StatusCode::TOO_MANY_REQUESTS
        });
    }
}

#[tokio::test]
async fn what_changed_since_it_was_asked_counts() {
    let s = shop().await;
    // The environment became production: the length it was asked for is too long now.
    let mut body = s.for_key(s.dev, s.dev_key, 43200);
    body["can_change"] = json!(true);
    let request = id(&s.ask("vic", body).await.expect(StatusCode::CREATED).body);
    s.w.exec(
        "UPDATE environments SET production = true WHERE id = $1",
        &[s.dev],
    )
    .await;
    let long = json!({ "decision": "approve", "minutes": 43200 });
    s.act("pat", request, "decision", long)
        .await
        .expect(StatusCode::BAD_REQUEST);
    assert_eq!(
        s.get("pat", request).await.body["longest_minutes"],
        json!(1440)
    );

    // Pat is no project admin any more.
    s.w.exec(
        "UPDATE project_members SET role = 'developer' WHERE project_id = $1 AND role = 'admin'",
        &[s.project],
    )
    .await;
    s.approve("pat", request)
        .await
        .expect(StatusCode::NOT_FOUND);

    // The secret is gone.
    s.w.exec("DELETE FROM secrets WHERE id = $1", &[s.dev_key])
        .await;
    let r = s.approve("olga", request).await;
    assert!(detail(&r.expect(StatusCode::CONFLICT)).contains("deleted"));
    assert_eq!(
        s.get("olga", request).await.body["items"][0]["name"],
        "DEV_KEY"
    );

    // An agent that is gone gets nothing, and its user's request does not become the user's own.
    let of_agent = s.asked_by(s.laptop, s.prod_key).await;
    s.act("dana", of_agent, "send", json!({}))
        .await
        .expect(StatusCode::OK);
    s.w.exec("DELETE FROM agents WHERE id = $1", &[s.laptop])
        .await;
    s.approve("olga", of_agent)
        .await
        .expect(StatusCode::CONFLICT);

    // Whoever leaves takes their waiting requests along.
    s.ask("dana", s.for_key(s.prod, s.prod_key, 60))
        .await
        .expect(StatusCode::CREATED);
    let dana = s.w.user_public(s.dana).await;
    s.call("olga")
        .delete(&format!("/v1/orgs/current/members/{dana}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.w.count("access_requests", s.org, "state = 'withdrawn'")
            .await,
        2
    );
}

#[tokio::test]
async fn the_database_refuses_a_request_approved_by_the_user_it_is_for() {
    let s = shop().await;
    let r = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    let request = id(&r.expect(StatusCode::CREATED).body);
    let mut c = s.w.pg.admin().await;
    for basis in ["owner", "own_agent"] {
        let done = sql::query(
            "UPDATE access_requests SET state = 'approved', basis = $2, decided_by = user_id, decided_at = now(), \
               ends_at = now() + interval '1 hour' WHERE id = $1",
        )
        .bind(request)
        .bind(basis)
        .execute(&mut c)
        .await;
        assert!(done.is_err(), "{basis}");
    }
}

#[tokio::test]
async fn a_yes_in_production_takes_a_fresh_code_from_whoever_uses_one() {
    let s = shop().await;
    let pat = s.w.person("pat").await.id;
    s.w.exec(
        "UPDATE users SET email_code_on = true WHERE id = $1",
        &[pat],
    )
    .await;
    let r = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    let request = id(&r.expect(StatusCode::CREATED).body);
    let r = s.approve("pat", request).await;
    assert!(
        matches!(r.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{}",
        r.text
    );
    assert_eq!(s.get("olga", request).await.body["state"], "open");
    // Olga has no two-factor authentication, so nothing is asked of her.
    s.approve("olga", request).await.expect(StatusCode::OK);
}

/// Vic sees names only and Dana, a developer, may use the development key: what she may use she may give to Vic.
#[tokio::test]
async fn a_request_goes_to_the_users_manager_before_anyone_else() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 120)).await;
    let r = r.expect(StatusCode::CREATED);
    let request = id(&r.body);
    let dana = s.w.user_public(s.dana).await;
    assert_eq!(r.body["asked_first"], json!(dana));
    assert!(r.body["asked_first_name"].is_string());
    assert!(r.body["others_asked_at"].is_string());

    let told = s.told("dana").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, "access_request.sent");
    assert_eq!(s.list("dana", "?for=approval").await, [request]);
    assert_eq!(s.list("dana", "?waiting=true").await, [request]);
    // The others may answer all the same, and are not told yet.
    for who in ["pat", "olga"] {
        assert!(s.told(who).await.is_empty(), "{who}");
        assert_eq!(s.list(who, "?for=approval").await, [request], "{who}");
    }
    s.get("nora", request).await.expect(StatusCode::NOT_FOUND);

    // She may give less time, never more.
    let longer = json!({ "decision": "approve", "minutes": 121 });
    s.act("dana", request, "decision", longer)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let r = s.approve("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "active");
    assert_eq!(r.body["basis"], "manager");
    assert_eq!(
        r.body["asked_first"],
        Value::Null,
        "nobody is asked any more"
    );
    // She sees and ends what she gave, and it is no longer hers to answer.
    s.get("dana", request).await.expect(StatusCode::OK);
    assert_eq!(s.list("dana", "?for=approval").await, Vec::<Uuid>::new());
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_manager_gives_only_what_they_may_use_for_good_and_never_production() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let nobody = |r: &Reply| {
        assert_eq!(r.body["asked_first"], Value::Null, "{}", r.body);
        assert_eq!(r.body["others_asked_at"], Value::Null);
    };
    // Production: Dana may not give it, so those who may are asked at once and she does not see it.
    let r = s.ask("vic", s.for_key(s.prod, s.prod_key, 60)).await;
    let r = r.expect(StatusCode::CREATED);
    nobody(&r);
    let prod = id(&r.body);
    assert!(s.told("dana").await.is_empty());
    assert_eq!(s.told("pat").await.len(), 1);
    s.get("dana", prod).await.expect(StatusCode::NOT_FOUND);
    s.approve("dana", prod).await.expect(StatusCode::NOT_FOUND);
    // Even while she has it for a while herself.
    let r = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    s.approve("pat", id(&r.expect(StatusCode::CREATED).body))
        .await
        .expect(StatusCode::OK);
    s.approve("dana", prod).await.expect(StatusCode::NOT_FOUND);

    // A manager who is an admin of the project gives production too, as that.
    s.act("vic", prod, "withdraw", json!({}))
        .await
        .expect(StatusCode::OK);
    s.reports("vic", "pat").await;
    let r = s.ask("vic", s.for_key(s.prod, s.prod_key, 30)).await;
    let r = r.expect(StatusCode::CREATED);
    assert!(r.body["asked_first"].is_string());
    let r = s.approve("pat", id(&r.body)).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "project_admin");

    // A restricted secret takes whoever may give it to anyone.
    s.reports("vic", "dana").await;
    s.w.exec(
        "UPDATE secrets SET restricted = true WHERE org_id = $1 AND id = $2",
        &[s.org, s.dev_key],
    )
    .await;
    let whole = json!({ "project_id": s.project, "environment_id": s.dev, "minutes": 60, "reason": "set it up" });
    for body in [s.for_key(s.dev, s.dev_key, 60), whole] {
        nobody(&s.ask("vic", body).await.expect(StatusCode::CREATED));
    }
}

/// Nora has no role on the project. What she was given for a while, on a request or by an admin, is not hers to pass on;
/// a grant with no end is.
#[tokio::test]
async fn access_that_ends_is_not_passed_on() {
    let s = shop().await;
    s.reports("vic", "nora").await;
    let nora = s.w.person("nora").await.id;
    let grant = "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, request_id, expires_at) \
                 SELECT $1, $2, $3, $4, $5, CASE WHEN $6 <> $1 THEN $6 END, now() + interval '1 hour'";
    let endless = "UPDATE access_grants SET expires_at = NULL WHERE org_id = $1 AND user_id = $2 AND request_id IS NULL";
    let request = Uuid::now_v7();
    s.w.exec(grant, &[s.org, s.project, s.dev, s.dev_key, nora, request])
        .await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let r = r.expect(StatusCode::CREATED);
    assert_eq!(r.body["asked_first"], Value::Null);
    s.approve("nora", id(&r.body))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.exec(grant, &[s.org, s.project, s.dev, s.dev_key, nora, s.org])
        .await;
    s.approve("nora", id(&r.body))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.exec(endless, &[s.org, nora]).await;
    let r = s.approve("nora", id(&r.body)).await;
    assert_eq!(r.expect(StatusCode::OK).body["basis"], "manager");
}

#[tokio::test]
async fn the_others_are_asked_when_the_manager_does_not_answer_or_leaves() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let first = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let first = id(&first.expect(StatusCode::CREATED).body);
    assert_eq!(s.told("dana").await.len(), 1);
    assert!(s.told("pat").await.is_empty());
    s.w.exec(
        "UPDATE access_requests SET ask_others_at = now() - interval '1 second' WHERE org_id = $1",
        &[s.org],
    )
    .await;
    let told = s.told("pat").await;
    assert_eq!(told.len(), 1, "{told:?}");
    // The user still asks, not Locksmith, and what is asked for is in the words.
    assert!(
        told[0].1.contains("asks for access to dev / DEV_KEY"),
        "{told:?}"
    );
    assert!(!told[0].1.contains("Locksmith asks"), "{told:?}");
    assert_eq!(s.told("olga").await.len(), 1);
    assert_eq!(s.told("dana").await.len(), 1, "she is not told again");
    assert_eq!(s.told("pat").await.len(), 1, "once");
    let r = s.get("vic", first).await;
    assert!(r.body["asked_first"].is_string());
    assert_eq!(r.body["others_asked_at"], Value::Null);
    // She may still be the one who answers.
    assert_eq!(s.list("dana", "?for=approval").await, [first]);
    let r = s
        .act("dana", first, "decision", json!({ "decision": "deny" }))
        .await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "denied");

    // Leaving hands on what waits at once.
    let whole = json!({ "project_id": s.project, "environment_id": s.dev, "minutes": 60, "reason": "set it up" });
    let r = s.ask("vic", whole).await.expect(StatusCode::CREATED);
    assert!(r.body["asked_first"].is_string());
    assert_eq!(s.told("pat").await.len(), 1);
    let dana = s.w.user_public(s.dana).await;
    s.call("olga")
        .delete(&format!("/v1/orgs/current/members/{dana}"))
        .await;
    assert_eq!(s.told("pat").await.len(), 2);
}

#[tokio::test]
async fn only_the_manager_of_now_may_answer() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let request = id(&r.expect(StatusCode::CREATED).body);
    s.reports("vic", "nora").await;
    s.get("dana", request).await.expect(StatusCode::NOT_FOUND);
    s.approve("dana", request)
        .await
        .expect(StatusCode::NOT_FOUND);
    // Reporting to somebody gives that somebody nothing: Nora may not use it herself.
    s.approve("nora", request)
        .await
        .expect(StatusCode::NOT_FOUND);
    // Nobody is their own manager, and nobody approves their own.
    s.reports("vic", "vic").await;
    s.approve("vic", request)
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_agents_request_reaches_its_users_manager_once_it_is_sent_on() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let vic = s.w.person("vic").await.id;
    let bot = s.w.pg.make(s.org).await.user_agent("vic-bot", vic).await;
    let body = json!({ "secret_ids": [s.dev_key], "minutes": 60, "reason": "run it" });
    let r = s.agent_asks(bot, body).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "draft");
    let request =
        s.w.internal_id(r.body["request_id"].as_str().unwrap())
            .await;
    assert!(s.told("dana").await.is_empty());
    s.get("dana", request).await.expect(StatusCode::NOT_FOUND);
    let r = s.act("vic", request, "send", json!({})).await;
    assert!(r.expect(StatusCode::OK).body["asked_first"].is_string());
    assert_eq!(s.told("dana").await.len(), 1);
    assert!(s.told("pat").await.is_empty());
    let r = s.approve("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "manager");
    assert_eq!(s.sees(bot).await, [s.dev_key]);
}
