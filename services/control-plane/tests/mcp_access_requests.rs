//! Asking for an MCP server (migration 0199): who answers, which tools a yes opens and to whom, and what never opens.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::{Reply, World};
use ls_control_plane::notify::fanout;
use serde_json::{Value, json};
use uuid::Uuid;

const REQUESTS: &str = "/v1/access-requests";

/// Olga owns the workspace, Sam stewards the `mail` server, Dana is a member with two agents, and Nora is a member.
/// `mail` is open to nobody. It reads (`list_inbox`), writes (`send_email`), deletes (`purge`), and `fresh` was never
/// reviewed.
struct Desk {
    w: World,
    org: Uuid,
    mail: Uuid,
    laptop: Uuid,
    other: Uuid,
    robot: Uuid,
}

const TOOLS: [&str; 4] = ["fresh", "list_inbox", "purge", "send_email"];

async fn desk(name: &str) -> Desk {
    desk_in(world().await, name).await
}

async fn desk_in(w: World, name: &str) -> Desk {
    let org = workspace(&w, name).await.id;
    let sam = member(&w, org, "sam", "member").await;
    let dana = member(&w, org, "dana", "member").await;
    member(&w, org, "nora", "member").await;
    let laptop = agent(&w, org, "laptop", Some(dana)).await;
    let other = agent(&w, org, "other", Some(dana)).await;
    let robot = agent(&w, org, "robot", None).await;
    let mail = connect(&w, org, open_server("mail")).await;
    let stewards = group_of(&w, org, "Mail team", &[sam]).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[mail, stewards],
    )
    .await;
    let s = Desk {
        w,
        org,
        mail,
        laptop,
        other,
        robot,
    };
    s.tools(s.laptop).await;
    for (tool, risk) in [
        ("list_inbox", "read"),
        ("send_email", "write"),
        ("purge", "destructive"),
    ] {
        review(&s.w, s.org, s.mail, tool, risk).await;
    }
    s
}

impl Desk {
    /// The tools the gateway lets the agent call on the server; `None` when the server is not there for it.
    async fn tools(&self, agent: Uuid) -> Option<Vec<String>> {
        let seen: Vec<Value> = TOOLS.iter().map(|t| seen(t, 'a')).collect();
        let answer = decisions(&self.w, self.org, self.mail, agent, json!(seen)).await;
        answer["reachable"].as_bool().unwrap().then(|| {
            by_tool(&answer)
                .into_iter()
                .filter(|(_, (decision, _))| decision != "hide")
                .map(|(name, _)| name)
                .collect()
        })
    }

    async fn agent_asks(&self, agent: Uuid, server: &str, risk: &str) -> Reply {
        gateway(&self.w, self.org)
            .post(
                "/internal/v1/gateway/access-requests",
                json!({ "agent_id": agent, "mcp_server": server, "risk_max": risk, "minutes": 60,
                        "reason": "answer the customer" }),
            )
            .await
    }

    /// How the request stands, as its agent hears it.
    async fn stands(&self, agent: Uuid, request: Uuid) -> Value {
        let public = self.w.public_id("access_requests", request).await;
        gateway(&self.w, self.org)
            .post(
                "/internal/v1/gateway/relay-approvals/status",
                json!({ "agent_id": agent, "approval_id": public }),
            )
            .await
            .expect(StatusCode::OK)
            .body
    }

    async fn asked_by(&self, agent: Uuid, risk: &str) -> Uuid {
        let r = self.agent_asks(agent, "mail", risk).await;
        let public = r.expect(StatusCode::OK).body["request_id"].clone();
        self.w.internal_id(public.as_str().unwrap()).await
    }

    async fn ask(&self, who: &str, risk: &str, minutes: i32) -> Reply {
        as_in(&self.w, who, self.org)
            .post(
                REQUESTS,
                json!({ "server_id": self.mail, "risk_max": risk, "minutes": minutes, "reason": "support week" }),
            )
            .await
    }

    async fn act(&self, who: &str, request: Uuid, what: &str, body: Value) -> Reply {
        as_in(&self.w, who, self.org)
            .post(&format!("{REQUESTS}/{request}/{what}"), body)
            .await
    }

    async fn approve(&self, who: &str, request: Uuid) -> Reply {
        self.act(who, request, "decision", json!({ "decision": "approve" }))
            .await
    }

    async fn get(&self, who: &str, request: Uuid) -> Reply {
        as_in(&self.w, who, self.org)
            .get(&format!("{REQUESTS}/{request}"))
            .await
    }

    async fn waiting_for(&self, who: &str) -> Vec<Uuid> {
        let uri = format!("{REQUESTS}?for=approval");
        let r = as_in(&self.w, who, self.org).get(&uri).await;
        let items = r.expect(StatusCode::OK).body["items"].clone();
        items.as_array().unwrap().iter().map(id).collect()
    }

    /// The titles of what `who` was told about requests.
    async fn told(&self, who: &str) -> Vec<String> {
        let db = self.w.pg.app_db(Default::default());
        fanout::run_org(&db, self.org, true).await;
        let r = as_in(&self.w, who, self.org).get("/v1/notifications").await;
        r.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"].as_str().unwrap().starts_with("access_request."))
            .map(|i| i["title"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn id(v: &Value) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

fn detail(r: &Reply) -> &str {
    r.body["detail"].as_str().unwrap_or_default()
}

fn names(tools: &[&str]) -> Option<Vec<String>> {
    Some(tools.iter().map(|t| (*t).to_owned()).collect())
}

#[tokio::test]
async fn an_agents_request_opens_tools_for_that_agent_alone_until_it_ends() {
    let s = desk("mcp-ask-agent").await;
    assert_eq!(s.tools(s.laptop).await, None);
    let request = s.asked_by(s.laptop, "write").await;

    // Its user sees what a yes opens, and sends it on: they have no say over the server.
    let r = s.get("dana", request).await.expect(StatusCode::OK).body;
    assert_eq!(r["state"], "draft");
    assert_eq!(r["project_id"], Value::Null);
    assert_eq!(r["needs_code"], false);
    assert_eq!(r["server"]["name"], "mail");
    assert_eq!(r["server"]["risk_max"], "write");
    assert_eq!(r["server"]["opens"], 2);
    assert_eq!(r["server"]["stays_closed"], 2);
    assert_eq!(
        (&r["can_send"], &r["can_approve"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(
        s.told("dana").await,
        ["laptop asks for access to mail (queries and mutations)"]
    );
    s.approve("dana", request)
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(s.waiting_for("sam").await, [] as [Uuid; 0]);
    s.get("sam", request).await.expect(StatusCode::NOT_FOUND);
    s.act("dana", request, "send", json!({}))
        .await
        .expect(StatusCode::OK);

    let waits = json!({ "state": "waiting" });
    assert_eq!(s.stands(s.laptop, request).await, waits);

    // The server's stewards and the owners are asked, and nobody else sees it.
    assert_eq!(s.waiting_for("sam").await, [request]);
    assert_eq!(s.waiting_for("olga").await, [request]);
    s.get("nora", request).await.expect(StatusCode::NOT_FOUND);
    for who in ["sam", "olga"] {
        let told = s.told(who).await;
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(
            told[0].contains("mail (queries and mutations) for laptop"),
            "{told:?}"
        );
    }
    let r = s.approve("sam", request).await.expect(StatusCode::OK).body;
    assert_eq!(
        (&r["state"], &r["basis"]),
        (&json!("active"), &json!("steward"))
    );

    assert_eq!(
        s.tools(s.laptop).await,
        names(&["list_inbox", "send_email"])
    );
    assert_eq!(
        s.tools(s.other).await,
        None,
        "another agent of the same user"
    );
    let stands = json!({ "state": "approved", "mcp_server": "mail" });
    assert_eq!(s.stands(s.laptop, request).await, stands);
    // The server's rules show it with its request, and it takes none of the places a rule has.
    let rules = as_in(&s.w, "olga", s.org)
        .get(&rules_uri(s.mail))
        .await
        .body;
    assert_eq!(rules["items"].as_array().unwrap().len(), 1);
    assert_eq!(rules["items"][0]["request_id"], json!(request));

    // Asking again is refused: it has that much.
    let again = s.agent_asks(s.laptop, "mail", "read").await;
    assert_eq!(
        detail(&again.expect(StatusCode::CONFLICT)),
        "This agent has this access already."
    );

    s.w.exec(
        "UPDATE mcp_access_rules SET expires_at = now() - interval '1 second' WHERE request_id = $1",
        &[request],
    )
    .await;
    assert_eq!(s.tools(s.laptop).await, None);
    for (who, uri) in [
        ("olga", rules_uri(s.mail)),
        ("dana", "/v1/mcp-rules?mine=true".to_owned()),
    ] {
        let rules = as_in(&s.w, who, s.org).get(&uri).await.body;
        assert_eq!(rules["items"], json!([]), "{uri}");
    }
}

#[tokio::test]
async fn an_agent_cannot_tell_a_server_it_does_not_reach_from_none() {
    let s = desk("mcp-ask-unknown").await;
    let shape = |r: Reply| {
        let mut body = r.expect(StatusCode::OK).body;
        for field in ["request_id", "closes_at"] {
            assert!(body[field].take().is_string());
        }
        body
    };
    // One tool level that would open nothing, one that would, and no such server: all the same.
    let there = shape(s.agent_asks(s.laptop, "MAIL", "read").await);
    let gone = s.agent_asks(s.laptop, "payroll", "read").await;
    let unknown = gone.body["request_id"].as_str().unwrap().to_owned();
    assert_eq!(shape(gone), there);
    // The same words again are the same request, whether or not it is there.
    let again = s.agent_asks(s.laptop, "Payroll", "read").await;
    assert_eq!(again.body["request_id"], json!(unknown));
    // One server under its two names is two requests, as two names of nothing are.
    s.w.exec(
        "UPDATE mcp_servers SET display_name = 'Team Mail' WHERE id = $1",
        &[s.mail],
    )
    .await;
    let mail = s.asked_by(s.laptop, "read").await;
    let r = s.agent_asks(s.laptop, "team mail", "read").await;
    let other = r.expect(StatusCode::OK).body["request_id"].clone();
    let other = s.w.internal_id(other.as_str().unwrap()).await;
    assert_ne!(other, mail);
    // Its user sees the server either way.
    let r = s.get("dana", other).await.expect(StatusCode::OK).body;
    assert_eq!(r["server"]["id"], json!(s.mail));
    assert_eq!(r["server"]["name"], "Team Mail");
    // A no to one name does not answer for the other.
    s.act("dana", other, "decision", json!({ "decision": "deny" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.asked_by(s.laptop, "read").await, mail);
    s.agent_asks(s.laptop, "Team Mail", "read")
        .await
        .expect(StatusCode::CONFLICT);
    // An agent with no user as well.
    let there = shape(s.agent_asks(s.robot, "mail", "read").await);
    assert_eq!(shape(s.agent_asks(s.robot, "payroll", "read").await), there);

    // Its user sees which it is, and can only say no.
    let request = s.w.internal_id(&unknown).await;
    let r = s.get("dana", request).await.expect(StatusCode::OK).body;
    assert_eq!(r["server"]["id"], Value::Null);
    assert_eq!(r["server"]["name"], "payroll");
    assert_eq!(
        (&r["can_send"], &r["can_approve"], &r["can_deny"]),
        (&json!(false), &json!(false), &json!(true))
    );
    let r = s.act("dana", request, "send", json!({})).await;
    assert!(
        detail(&r.expect(StatusCode::CONFLICT)).contains("no MCP server with that name"),
        "not that Dana has the access"
    );
    let r = s
        .act("dana", request, "decision", json!({ "decision": "deny" }))
        .await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "denied");
    // What nobody can approve waits for the owner all the same, who learns what the robot looks for.
    let waits = s.waiting_for("olga").await;
    assert_eq!(waits.len(), 2);
    let r = s
        .approve("olga", waits[0])
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        detail(&r).contains("no MCP server with that name"),
        "{}",
        r.text
    );
    assert_eq!(s.waiting_for("sam").await, waits[1..]);

    for (server, risk) in [("", "read"), ("a\nb", "read"), ("mail", "none")] {
        let r = s.agent_asks(s.laptop, server, risk).await;
        assert!(r.status.is_client_error(), "{server:?} {risk}: {}", r.text);
    }
}

#[tokio::test]
async fn a_user_asks_for_their_own_agents() {
    let s = desk("mcp-ask-user").await;
    let r = s.ask("dana", "read", 600).await.expect(StatusCode::CREATED);
    let request = id(&r.body);
    assert_eq!(r.body["state"], "open");
    assert_eq!(r.body["server"]["opens"], 1);
    assert_eq!(
        s.ask("dana", "read", 600).await.expect(StatusCode::OK).body["id"],
        json!(request)
    );
    s.approve("dana", request)
        .await
        .expect(StatusCode::FORBIDDEN);
    s.approve("olga", request).await.expect(StatusCode::OK);
    for agent in [s.laptop, s.other] {
        assert_eq!(s.tools(agent).await, names(&["list_inbox"]));
    }
    assert_eq!(s.tools(s.robot).await, None);
    let r = s
        .ask("dana", "read", 600)
        .await
        .expect(StatusCode::CONFLICT);
    assert_eq!(detail(&r), "You have this access already.");

    // More time counts what this request opens, though it is open now.
    let r = s
        .act(
            "dana",
            request,
            "extend",
            json!({ "minutes": 60, "reason": "not done" }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.body["server"]["opens"], 1);
    s.approve("sam", id(&r.body)).await.expect(StatusCode::OK);

    // Ended by its user, it is closed at once; the longer one goes on until it is ended as well.
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.tools(s.laptop).await, names(&["list_inbox"]));
    s.act("sam", id(&r.body), "end", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(s.tools(s.laptop).await, None);

    // Who sets the rules asks nobody.
    for who in ["olga", "sam"] {
        let r = s.ask(who, "read", 60).await.expect(StatusCode::CONFLICT);
        assert!(detail(&r).contains("yourself"), "{who}: {}", r.text);
    }
}

#[tokio::test]
async fn a_steward_says_yes_to_their_own_agent_and_never_to_their_own_request() {
    let s = desk("mcp-ask-own").await;
    let sam = s.w.person("sam").await.id;
    let own = agent(&s.w, s.org, "sams", Some(sam)).await;
    let request = s.asked_by(own, "read").await;
    let r = s.approve("sam", request).await.expect(StatusCode::OK).body;
    assert_eq!(r["basis"], "own_agent");
    assert_eq!(s.tools(own).await, names(&["list_inbox"]));
}

#[tokio::test]
async fn tools_that_delete_are_open_for_a_day_at_most_and_take_a_code() {
    let s = desk("mcp-ask-delete").await;
    s.ask("dana", "destructive", 24 * 60 + 1)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let r = s
        .ask("dana", "destructive", 60)
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(r.body["needs_code"], true);
    assert_eq!(r.body["production"], false);
    let request = id(&r.body);
    let sam = s.w.person("sam").await.id;
    s.w.exec(
        "UPDATE users SET email_code_on = true WHERE id = $1",
        &[sam],
    )
    .await;
    let r = s.approve("sam", request).await;
    assert!(
        matches!(r.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{}",
        r.text
    );
    s.approve("olga", request).await.expect(StatusCode::OK);
    assert_eq!(
        s.tools(s.laptop).await,
        names(&["list_inbox", "purge", "send_email"])
    );
}

#[tokio::test]
async fn a_yes_never_beats_a_deny_and_what_would_open_nothing_is_not_asked() {
    let s = desk("mcp-ask-deny").await;
    let deny = json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["send_email"],
                       "effect": "deny" });
    rule(&s.w, s.org, s.mail, deny.clone()).await;
    let request = id(&s
        .ask("dana", "write", 60)
        .await
        .expect(StatusCode::CREATED)
        .body);
    let r = s.get("sam", request).await.body;
    assert_eq!(
        (&r["server"]["opens"], &r["server"]["stays_closed"]),
        (&json!(1), &json!(3))
    );
    s.approve("sam", request).await.expect(StatusCode::OK);
    assert_eq!(s.tools(s.laptop).await, names(&["list_inbox"]));

    // A deny of everything: nothing is left to open, so a new ask is refused and one that waits has no yes.
    let nora = s.w.person("nora").await.id;
    let noras = agent(&s.w, s.org, "noras", Some(nora)).await;
    let waits = id(&s
        .ask("nora", "read", 60)
        .await
        .expect(StatusCode::CREATED)
        .body);
    let mut all = deny;
    all["tools"] = json!("all");
    all.as_object_mut().unwrap().remove("tool_names");
    rule(&s.w, s.org, s.mail, all).await;
    let r = s.approve("sam", waits).await.expect(StatusCode::CONFLICT);
    assert!(detail(&r).contains("open no more tools"), "{}", r.text);
    assert_eq!(s.get("sam", waits).await.body["can_deny"], true);
    let r = s.ask("dana", "read", 60).await.expect(StatusCode::CONFLICT);
    assert!(detail(&r).contains("open no more tools"), "{}", r.text);
    // The agent is not told so: that would say the server is there.
    s.agent_asks(noras, "mail", "write")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_requests_rule_does_not_count_towards_the_limit_and_removing_it_ends_the_request() {
    let s = desk("mcp-ask-limit").await;
    s.w.exec(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, tools, effect, guardrail) \
         SELECT org_id, id, 'agent_identities', 'all', 'deny', true FROM mcp_servers, generate_series(1, 500) \
         WHERE id = $1",
        &[s.mail],
    )
    .await;
    let request = id(&s
        .ask("dana", "read", 60)
        .await
        .expect(StatusCode::CREATED)
        .body);
    s.approve("olga", request).await.expect(StatusCode::OK);
    assert_eq!(s.tools(s.laptop).await, names(&["list_inbox"]));
    let rules = as_in(&s.w, "olga", s.org)
        .get(&rules_uri(s.mail))
        .await
        .body;
    let items = rules["items"].as_array().unwrap();
    assert_eq!(items.len(), 501);
    let given = items.iter().find(|r| r["request_id"].is_string()).unwrap();
    as_in(&s.w, "sam", s.org)
        .delete(&format!(
            "{}/{}",
            rules_uri(s.mail),
            given["id"].as_str().unwrap()
        ))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(s.get("dana", request).await.body["state"], "ended");
    assert_eq!(s.tools(s.laptop).await, None);
}

#[tokio::test]
async fn a_request_is_for_secrets_or_for_a_server() {
    let s = desk("mcp-ask-shape").await;
    let project = project(&s.w, s.org, "shop").await;
    let some = Uuid::now_v7();
    for body in [
        json!({ "server_id": s.mail }),
        json!({ "risk_max": "read" }),
        json!({ "project_id": project }),
        json!({ "server_id": s.mail, "risk_max": "read", "project_id": project }),
        json!({ "server_id": s.mail, "risk_max": "read", "can_change": true }),
        json!({ "server_id": s.mail, "risk_max": "read", "secret_ids": [some] }),
    ] {
        let mut body = body;
        body["minutes"] = json!(60);
        body["reason"] = json!("x");
        let r = as_in(&s.w, "dana", s.org)
            .post(REQUESTS, body.clone())
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.text);
    }
    let unknown = json!({ "server_id": some, "risk_max": "read", "minutes": 60, "reason": "x" });
    as_in(&s.w, "dana", s.org)
        .post(REQUESTS, unknown)
        .await
        .expect(StatusCode::NOT_FOUND);
    let both = json!({ "agent_id": s.laptop, "mcp_server": "mail", "risk_max": "read", "project": "shop",
                       "environment": "e", "minutes": 60, "reason": "x" });
    let r = gateway(&s.w, s.org)
        .post("/internal/v1/gateway/access-requests", both)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
}

/// Nora is Dana's manager. She may give what her own agents have on the server by its lasting rules.
#[tokio::test]
async fn a_manager_gives_what_their_own_agents_have_and_never_deletes() {
    let managed = Arc::new(ManagedAccess::default());
    let s = desk_in(world_managed(managed.clone()).await, "mcp-ask-manager").await;
    let [dana, nora] = [s.w.person("dana").await.id, s.w.person("nora").await.id];
    managed.reports(dana, nora);

    // Her agents have nothing there yet: the server's stewards and the owners are asked at once.
    let r = s.ask("dana", "read", 60).await.expect(StatusCode::CREATED);
    let request = id(&r.body);
    assert_eq!(r.body["asked_first"], Value::Null);
    assert_eq!(s.told("nora").await, [] as [String; 0]);
    assert_eq!(s.told("sam").await.len(), 1);
    s.get("nora", request).await.expect(StatusCode::NOT_FOUND);
    s.act("dana", request, "withdraw", json!({}))
        .await
        .expect(StatusCode::OK);

    let person = s.w.user_public(nora).await;
    let up_to = json!({ "subject_kind": "user", "subject_id": person, "tools": "risk", "risk_max": "read", "effect": "allow" });
    rule(&s.w, s.org, s.mail, up_to).await;
    let r = s.ask("dana", "read", 90).await.expect(StatusCode::CREATED);
    let request = id(&r.body);
    assert!(r.body["asked_first"].is_string(), "{}", r.body);
    assert_eq!(s.told("nora").await.len(), 1);
    assert_eq!(s.told("sam").await.len(), 1, "not told of this one yet");
    assert_eq!(s.waiting_for("nora").await, [request]);
    let r = s.approve("nora", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "manager");
    assert_eq!(s.tools(s.laptop).await, names(&["list_inbox"]));

    // Changes are more than she has, and deleting is never a manager's to give.
    for risk in ["write", "destructive"] {
        let r = s.ask("dana", risk, 60).await.expect(StatusCode::CREATED);
        assert_eq!(r.body["asked_first"], Value::Null, "{risk}");
        s.approve("nora", id(&r.body))
            .await
            .expect(StatusCode::NOT_FOUND);
    }
}

/// Nora's agents may write only while a rule lasts, or only with a person's yes to each call. Dana's would write freely.
#[tokio::test]
async fn a_manager_gives_no_more_freely_than_they_have() {
    let managed = Arc::new(ManagedAccess::default());
    let s = desk_in(world_managed(managed.clone()).await, "mcp-ask-freely").await;
    let [dana, nora] = [s.w.person("dana").await.id, s.w.person("nora").await.id];
    managed.reports(dana, nora);
    let person = s.w.user_public(nora).await;
    let up_to = |effect: &str| json!({ "subject_kind": "user", "subject_id": person, "tools": "risk", "risk_max": "write", "effect": effect });

    let mut ends = up_to("allow");
    ends["expires_at"] = json!("2099-01-01T00:00:00Z");
    let ends = rule(&s.w, s.org, s.mail, ends).await;
    let r = s.ask("dana", "write", 60).await.expect(StatusCode::CREATED);
    assert_eq!(r.body["asked_first"], Value::Null, "her rule ends");
    let request = id(&r.body);
    let refused = async || {
        s.approve("nora", request)
            .await
            .expect(StatusCode::NOT_FOUND);
    };
    refused().await;

    let remove = "DELETE FROM mcp_access_rules WHERE id = $1";
    s.w.exec(remove, &[ends]).await;
    let waits = rule(&s.w, s.org, s.mail, up_to("approve")).await;
    refused().await;

    s.w.exec(remove, &[waits]).await;
    rule(&s.w, s.org, s.mail, up_to("allow")).await;
    let r = s.approve("nora", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "manager");
}
