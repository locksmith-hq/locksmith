//! The MCP access views that span servers: one agent on every server (`/v1/mcp-access/agents/{id}`), agents by
//! servers (`/v1/mcp-access/map`), and the rules that name a project or the caller (`/v1/mcp-rules`). Each test
//! checks both what is shown and who is refused.

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use serde_json::{Value, json};
use uuid::Uuid;

/// Two servers with known tools: `mail` (send_email, list_inbox) and `repo` (delete_repo, list_repos), all reviewed.
async fn two_servers(w: &common::people::World, org: Uuid, any_agent: Uuid) -> (Uuid, Uuid) {
    let mail = connect(w, org, open_server("mail")).await;
    let repo = connect(w, org, open_server("repo")).await;
    decisions(
        w,
        org,
        mail,
        any_agent,
        json!([seen("send_email", 'a'), seen("list_inbox", 'a')]),
    )
    .await;
    decisions(
        w,
        org,
        repo,
        any_agent,
        json!([seen("delete_repo", 'a'), seen("list_repos", 'a')]),
    )
    .await;
    review(w, org, mail, "send_email", "write").await;
    review(w, org, mail, "list_inbox", "read").await;
    review(w, org, repo, "delete_repo", "destructive").await;
    review(w, org, repo, "list_repos", "read").await;
    (mail, repo)
}

async fn give_project(w: &common::people::World, project: Uuid, user: Uuid, role: &str) {
    let statement = match role {
        "viewer" => {
            "INSERT INTO project_members (org_id, project_id, user_id, role) \
             SELECT org_id, id, $2, 'viewer' FROM projects WHERE id = $1"
        }
        "developer" => {
            "INSERT INTO project_members (org_id, project_id, user_id, role) \
             SELECT org_id, id, $2, 'developer' FROM projects WHERE id = $1"
        }
        _ => unreachable!("{role}"),
    };
    w.exec(statement, &[project, user]).await;
}

/// `server slug -> tool -> decision` from an agent's answer.
type ServerDecisions = (String, bool, Vec<(String, String)>);

fn decisions_by_server(body: &Value) -> Vec<ServerDecisions> {
    body["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let tools = s["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| {
                    (
                        t["name"].as_str().unwrap().to_owned(),
                        t["decision"].as_str().unwrap().to_owned(),
                    )
                })
                .collect();
            (
                s["server"]["slug"].as_str().unwrap().to_owned(),
                s["reachable"].as_bool().unwrap(),
                tools,
            )
        })
        .collect()
}

fn pair(a: &str, b: &str) -> (String, String) {
    (a.to_owned(), b.to_owned())
}

#[tokio::test]
async fn one_agent_on_every_server_for_its_people_its_projects_and_admins_only() {
    let w = world().await;
    let x = workspace(&w, "agent-view").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let dave = member(&w, x.id, "dave", "member").await;
    member(&w, x.id, "erin", "member").await;
    let shop = project(&w, x.id, "shop").await;
    give_project(&w, shop, dave, "viewer").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    w.exec(
        "INSERT INTO agent_scope_grants (org_id, agent_id, project_id) \
         SELECT org_id, $2, id FROM projects WHERE id = $1",
        &[shop, ci],
    )
    .await;
    let (mail, repo) = two_servers(&w, x.id, carols).await;
    rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "user_agents", "tools": "all", "effect": "allow" }),
    )
    .await;
    // Carol's agent's own rule narrows send_email to approval (an agent's own rule never widens).
    rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "agent", "subject_id": carols, "tools": "named",
                                 "tool_names": ["send_email"], "effect": "approve" }),
    )
    .await;
    rule(
        &w,
        x.id,
        repo,
        json!({ "subject_kind": "project", "subject_id": shop, "tools": "all",
                                 "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        repo,
        json!({ "subject_kind": "everyone", "tools": "named",
                                 "tool_names": ["delete_repo"], "effect": "deny" }),
    )
    .await;

    let uri = |a: Uuid| format!("/v1/mcp-access/agents/{a}");
    // Carol's agent: list_inbox freely and send_email after approval; repo not at all.
    let got = as_in(&w, "olga", x.id)
        .get(&uri(carols))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        decisions_by_server(&got),
        [
            (
                "mail".to_owned(),
                true,
                vec![pair("list_inbox", "allow"), pair("send_email", "approve")]
            ),
            (
                "repo".to_owned(),
                false,
                vec![pair("delete_repo", "hide"), pair("list_repos", "hide")]
            ),
        ]
    );
    // The service agent works in the shop project: repo's list_repos, never delete_repo; no mail.
    let got = as_in(&w, "olga", x.id)
        .get(&uri(ci))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        decisions_by_server(&got),
        [
            (
                "mail".to_owned(),
                false,
                vec![pair("list_inbox", "hide"), pair("send_email", "hide")]
            ),
            (
                "repo".to_owned(),
                true,
                vec![pair("delete_repo", "hide"), pair("list_repos", "allow")]
            ),
        ]
    );
    // The same answers as the per-server check.
    let check = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{repo}/check?agent_id={ci}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(by_tool(&check)["list_repos"], d("allow"));
    assert_eq!(by_tool(&check)["delete_repo"], hidden("denied"));

    // Carol sees her own agent; Dave, a viewer of shop, sees the shop agent; Erin sees neither.
    as_in(&w, "carol", x.id)
        .get(&uri(carols))
        .await
        .expect(StatusCode::OK);
    as_in(&w, "carol", x.id)
        .get(&uri(ci))
        .await
        .expect(StatusCode::NOT_FOUND);
    as_in(&w, "dave", x.id)
        .get(&uri(ci))
        .await
        .expect(StatusCode::OK);
    as_in(&w, "dave", x.id)
        .get(&uri(carols))
        .await
        .expect(StatusCode::NOT_FOUND);
    as_in(&w, "erin", x.id)
        .get(&uri(ci))
        .await
        .expect(StatusCode::NOT_FOUND);
    // An unknown agent, or another org's, is not found.
    as_in(&w, "olga", x.id)
        .get(&uri(Uuid::now_v7()))
        .await
        .expect(StatusCode::NOT_FOUND);
    let y = workspace(&w, "agent-view-other").await;
    let theirs = agent(&w, y.id, "theirs", None).await;
    as_in(&w, "olga", x.id)
        .get(&uri(theirs))
        .await
        .expect(StatusCode::NOT_FOUND);
}

/// `agent name -> server slug -> (reachable, allow, approve, hidden)`.
type Cell = (String, String, bool, u64, u64, u64);

fn cells(body: &Value) -> Vec<Cell> {
    let names: std::collections::BTreeMap<&str, &str> = body["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["agent_id"].as_str().unwrap(), a["name"].as_str().unwrap()))
        .collect();
    let slugs: std::collections::BTreeMap<&str, &str> = body["servers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["server_id"].as_str().unwrap(),
                s["slug"].as_str().unwrap(),
            )
        })
        .collect();
    let mut out: Vec<_> = body["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                names[c["agent_id"].as_str().unwrap()].to_owned(),
                slugs[c["server_id"].as_str().unwrap()].to_owned(),
                c["reachable"].as_bool().unwrap(),
                c["allow"].as_u64().unwrap(),
                c["approve"].as_u64().unwrap(),
                c["hidden"].as_u64().unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

fn cell(agent: &str, slug: &str, reach: bool, allow: u64, approve: u64, hidden: u64) -> Cell {
    (
        agent.to_owned(),
        slug.to_owned(),
        reach,
        allow,
        approve,
        hidden,
    )
}

#[tokio::test]
async fn the_map_counts_each_agents_tools_and_shows_each_person_only_what_they_may_see() {
    let w = world().await;
    let x = workspace(&w, "map").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let dave = member(&w, x.id, "dave", "member").await;
    let shop = project(&w, x.id, "shop").await;
    let other = project(&w, x.id, "other").await;
    give_project(&w, shop, dave, "developer").await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let daves = agent(&w, x.id, "daves", Some(dave)).await;
    agent(&w, x.id, "ci", None).await;
    let (mail, repo) = two_servers(&w, x.id, carols).await;
    rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "user_agents", "tools": "all", "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["send_email"],
                                 "effect": "approve" }),
    )
    .await;
    rule(
        &w,
        x.id,
        repo,
        json!({ "subject_kind": "project", "subject_id": shop, "tools": "risk",
                                 "risk_max": "read", "effect": "allow" }),
    )
    .await;
    // The repo server is off: nobody reaches it, whatever the rules.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{repo}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);

    const MAP: &str = "/v1/mcp-access/map";
    let all = as_in(&w, "olga", x.id)
        .get(MAP)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(all["truncated"], false);
    assert_eq!(
        cells(&all),
        [
            // People's agents: their own level's allow is more specific than everyone's approve.
            cell("carols", "mail", true, 2, 0, 0),
            cell("carols", "repo", false, 0, 0, 2),
            cell("ci", "mail", true, 0, 1, 1),
            cell("ci", "repo", false, 0, 0, 2),
            cell("daves", "mail", true, 2, 0, 0),
            cell("daves", "repo", false, 0, 0, 2),
        ]
    );
    assert_eq!(all["servers"][1]["serving"], false);
    // Turned back on, Dave's agent (shop developer) gets list_repos through the project rule.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{repo}"), json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    let shop_map = as_in(&w, "dave", x.id)
        .get(&format!("{MAP}?project_id={shop}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        cells(&shop_map),
        [
            cell("daves", "mail", true, 2, 0, 0),
            cell("daves", "repo", true, 1, 0, 1)
        ]
    );

    // A member sees the whole map nowhere, their own agents always, and a project only with a role on it.
    let r = as_in(&w, "carol", x.id).get(MAP).await;
    problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let mine = as_in(&w, "carol", x.id)
        .get(&format!("{MAP}?mine=true"))
        .await
        .expect(StatusCode::OK)
        .body;
    let names: Vec<&str> = mine["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["carols"]);
    as_in(&w, "carol", x.id)
        .get(&format!("{MAP}?project_id={shop}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    as_in(&w, "dave", x.id)
        .get(&format!("{MAP}?project_id={other}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    let r = as_in(&w, "olga", x.id)
        .get(&format!("{MAP}?project_id={shop}&mine=true"))
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    let _ = daves;
}

async fn rule_ids(w: &common::people::World, body: &Value) -> Vec<Uuid> {
    let mut out = Vec::new();
    for r in body["items"].as_array().unwrap() {
        out.push(w.internal_id(r["id"].as_str().unwrap()).await);
    }
    out
}

#[tokio::test]
async fn rules_across_servers_name_a_project_or_the_caller_and_need_one_of_the_two() {
    let w = world().await;
    let x = workspace(&w, "rules-across").await;
    let carol = member(&w, x.id, "carol", "member").await;
    member(&w, x.id, "erin", "member").await;
    let shop = project(&w, x.id, "shop").await;
    give_project(&w, shop, carol, "viewer").await;
    let crew = group_of(&w, x.id, "crew", &[carol]).await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let (mail, repo) = two_servers(&w, x.id, carols).await;
    let on_shop_mail = rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "project", "subject_id": shop,
                                                   "tools": "all", "effect": "deny" }),
    )
    .await;
    let on_shop_repo = rule(&w, x.id, repo, json!({ "subject_kind": "project", "subject_id": shop,
                                                   "tools": "risk", "risk_max": "read", "effect": "allow" })).await;
    let on_carol = rule(
        &w,
        x.id,
        repo,
        json!({ "subject_kind": "user", "subject_id": carol,
                                               "tools": "all", "effect": "approve" }),
    )
    .await;
    let on_agent = rule(&w, x.id, mail, json!({ "subject_kind": "agent", "subject_id": carols,
                                               "tools": "named", "tool_names": ["list_inbox"], "effect": "allow" })).await;
    w.exec(
        "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, group_id, tools, effect) \
         SELECT org_id, id, 'group', $2, 'all', 'deny' FROM mcp_servers WHERE id = $1",
        &[repo, crew],
    )
    .await;
    rule(
        &w,
        x.id,
        mail,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny" }),
    )
    .await;

    let shop_rules = as_in(&w, "carol", x.id)
        .get(&format!("/v1/mcp-rules?project_id={shop}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        rule_ids(&w, &shop_rules).await,
        [on_shop_mail, on_shop_repo]
    );
    let mine = as_in(&w, "carol", x.id)
        .get("/v1/mcp-rules?mine=true")
        .await
        .expect(StatusCode::OK)
        .body;
    let mine_ids = rule_ids(&w, &mine).await;
    assert_eq!(mine_ids.len(), 3, "{mine}");
    assert_eq!(&mine_ids[..2], [on_carol, on_agent]);
    assert_eq!(mine["items"][2]["subject_kind"], "group");

    // Erin has no role on shop; nobody lists rules with neither filter.
    as_in(&w, "erin", x.id)
        .get(&format!("/v1/mcp-rules?project_id={shop}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    let erins = as_in(&w, "erin", x.id)
        .get("/v1/mcp-rules?mine=true")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(erins["items"], json!([]));
    let r = as_in(&w, "olga", x.id).get("/v1/mcp-rules").await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    // An owner reads a project's rules without a role on it.
    as_in(&w, "olga", x.id)
        .get(&format!("/v1/mcp-rules?project_id={shop}"))
        .await
        .expect(StatusCode::OK);
}
