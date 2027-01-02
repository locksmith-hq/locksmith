//! What the gateway is told of each tool.

use super::*;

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

    // Limits that deny the agent MCP servers close one its rules open; rules on HTTP calls alone (version 1) do too.
    let v2 = |rules: Value, mcp: &str| json!({ "v": 2, "rules": rules, "git": "allow", "databases": "allow", "cloud": "allow", "mcp": mcp });
    for (limits, reachable) in [
        (v2(json!([]), "deny"), false),
        (json!({ "v": 1, "rules": [{ "effect": "allow" }] }), false),
        (v2(json!([{ "effect": "deny" }]), "rules"), true),
        (Value::Null, true),
    ] {
        as_in(&w, "olga", x.id)
            .put(
                &format!("/v1/agents/{service}/limits"),
                json!({ "limits": limits }),
            )
            .await
            .expect(StatusCode::OK);
        let limited = decisions(&w, x.id, server, service, tools.clone()).await;
        assert_eq!(limited["reachable"], reachable, "{limits}");
    }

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
async fn a_tool_whose_description_changes_keeps_its_review_and_waits_under_a_risk_rule() {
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
    assert_eq!(by_tool(&changed)["t1"], d("approve"));
    let tools = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    let t1 = &tools["items"][0];
    assert_eq!(t1["risk"], "read");
    assert_ne!(t1["reviewed_at"], Value::Null);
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
        json!([{ "name": "t", "description": "two\nlines" }]),
        json!([{ "name": "t", "description": "x".repeat(2001) }]),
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

#[tokio::test]
async fn a_tool_keeps_the_description_the_gateway_last_saw() {
    let w = world().await;
    let x = workspace(&w, "descr").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let described = |hash: char, text: Option<&str>| {
        let mut t = seen("t1", hash);
        if let Some(text) = text {
            t["description"] = json!(text);
        }
        json!([t])
    };
    let tool = || async {
        as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/tools"))
            .await
            .expect(StatusCode::OK)
            .body["items"][0]
            .clone()
    };
    let read = || async { tool().await["description"].clone() };
    let before = || async { tool().await["previous_description"].clone() };
    decisions(
        &w,
        x.id,
        server,
        service,
        described('a', Some("Reads an issue.")),
    )
    .await;
    assert_eq!(read().await, "Reads an issue.");
    assert_eq!(before().await, Value::Null);
    // A gateway that predates descriptions sends none: the same digest keeps the stored text.
    decisions(&w, x.id, server, service, described('a', None)).await;
    assert_eq!(read().await, "Reads an issue.");
    assert_eq!(before().await, Value::Null);
    // A refresh with a new description replaces it.
    decisions(
        &w,
        x.id,
        server,
        service,
        described('b', Some("Reads and edits an issue.")),
    )
    .await;
    assert_eq!(read().await, "Reads and edits an issue.");
    // The text before the change is kept for the review, and stays when the tool is listed again unchanged.
    assert_eq!(before().await, "Reads an issue.");
    decisions(
        &w,
        x.id,
        server,
        service,
        described('b', Some("Reads and edits an issue.")),
    )
    .await;
    assert_eq!(before().await, "Reads an issue.");
    // A line separator is not a control character here or in the database: one such tool never fails the report.
    decisions(
        &w,
        x.id,
        server,
        service,
        described('d', Some("One.\u{2028}Two.")),
    )
    .await;
    assert_eq!(read().await, r"One.\u{2028}Two.");
    // A second change before any review keeps the text from before the first: no step slips past the review.
    assert_eq!(before().await, "Reads an issue.");
    // Once reviewed, the next change keeps the reviewed text.
    review(&w, x.id, server, "t1", "read").await;
    decisions(
        &w,
        x.id,
        server,
        service,
        described('e', Some("Deletes an issue.")),
    )
    .await;
    assert_eq!(before().await, r"One.\u{2028}Two.");
    decisions(
        &w,
        x.id,
        server,
        service,
        described('d', Some("One.\u{2028}Two.")),
    )
    .await;
    // A new digest with no text: the old text no longer describes the tool.
    decisions(&w, x.id, server, service, described('c', None)).await;
    assert_eq!(read().await, Value::Null);
    assert_eq!(before().await, r"One.\u{2028}Two.");
}

// ---------------------------------------------------------------------------------------------------------------
// Review findings: changed tools, the project ceiling at read time, and the decisions write path

#[tokio::test]
async fn a_tool_that_changed_waits_for_a_person_under_a_named_or_all_tools_allow_until_reviewed_again()
 {
    let w = world().await;
    let x = workspace(&w, "rug-pull").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("mail")).await;
    // What migration 0074 writes for an old binding: everyone gets all tools, and a tool table becomes named rules.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent_identities", "tools": "named", "tool_names": ["send_email"],
                "effect": "allow" }),
    )
    .await;
    let tools = json!([seen("send_email", 'a'), seen("list_inbox", 'a')]);
    // First seen and never reviewed: the old rules keep working.
    let first = decisions(&w, x.id, server, service, tools).await;
    assert_eq!(by_tool(&first)["send_email"], d("allow"));
    assert_eq!(by_tool(&first)["list_inbox"], d("allow"));

    // Both descriptions change upstream: neither runs without a person until someone looks again.
    let changed = json!([seen("send_email", 'b'), seen("list_inbox", 'b')]);
    let after = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&after)["send_email"], d("approve"));
    assert_eq!(by_tool(&after)["list_inbox"], d("approve"));
    // The check a person runs agrees.
    let check = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/check?agent_id={service}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(by_tool(&check)["send_email"], d("approve"));

    // Reviewed again, the rule covers it as before; the other stays waiting.
    review(&w, x.id, server, "send_email", "write").await;
    let reviewed = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&reviewed)["send_email"], d("allow"));
    assert_eq!(by_tool(&reviewed)["list_inbox"], d("approve"));
    // Marked unreviewed again by hand, it waits again.
    review(&w, x.id, server, "send_email", "unreviewed").await;
    let undone = decisions(&w, x.id, server, service, changed).await;
    assert_eq!(by_tool(&undone)["send_email"], d("approve"));
}

#[tokio::test]
async fn without_mcp_approvals_no_rule_approves_and_a_changed_tool_is_hidden() {
    let w = world().await;
    let x = workspace(&w, "free-approvals").await;
    without_approvals(&w, x.id).await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("mail")).await;
    // Approving each call is part of the Enterprise plan: the rule is refused and nothing is written.
    let r = add_rule(
        &w,
        "olga",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let first = decisions(&w, x.id, server, service, json!([seen("send_email", 'a')])).await;
    assert_eq!(by_tool(&first)["send_email"], d("allow"));
    // Its description changes: with nobody to approve the call, it is hidden until someone reviews it again.
    let changed = json!([seen("send_email", 'b')]);
    let after = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&after)["send_email"], hidden("denied"));
    let check = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/check?agent_id={service}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(by_tool(&check)["send_email"], hidden("denied"));
    review(&w, x.id, server, "send_email", "write").await;
    let reviewed = decisions(&w, x.id, server, service, changed).await;
    assert_eq!(by_tool(&reviewed)["send_email"], d("allow"));
}

#[tokio::test]
async fn a_project_admins_rule_follows_the_servers_ceiling_and_the_tools_review_after_it_was_written()
 {
    let w = world().await;
    let x = workspace(&w, "ceiling-later").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let mine = project(&w, x.id, "mine").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, id, $2, 'admin' FROM projects WHERE id = $1",
        &[mine, carol],
    )
    .await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = connect(&w, x.id, open_server("repo")).await;
    let tools = json!([seen("delete_repo", 'a'), seen("list_repos", 'a')]);
    decisions(&w, x.id, server, carols, tools.clone()).await;
    review(&w, x.id, server, "delete_repo", "read").await;
    review(&w, x.id, server, "list_repos", "read").await;
    // Carol, the project's admin, gives her project both tools while they are `read` under a `read` ceiling.
    add_rule(
        &w,
        "carol",
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": mine, "tools": "named",
                "tool_names": ["delete_repo", "list_repos"], "effect": "allow" }),
    )
    .await
    .expect(StatusCode::CREATED);
    let now = decisions(&w, x.id, server, carols, tools.clone()).await;
    assert_eq!(by_tool(&now)["delete_repo"], d("allow"));

    // An admin re-reviews `delete_repo` as destructive: carol's rule no longer covers it.
    review(&w, x.id, server, "delete_repo", "destructive").await;
    let rereviewed = decisions(&w, x.id, server, carols, tools.clone()).await;
    assert_eq!(by_tool(&rereviewed)["delete_repo"], hidden("no_rule"));
    assert_eq!(by_tool(&rereviewed)["list_repos"], d("allow"));

    // `list_repos` changes upstream: carol's rule still covers it, and its calls wait for a review.
    let drift = json!([seen("delete_repo", 'a'), seen("list_repos", 'b')]);
    let drifted = decisions(&w, x.id, server, carols, drift.clone()).await;
    assert_eq!(by_tool(&drifted)["list_repos"], d("approve"));
    review(&w, x.id, server, "list_repos", "read").await;
    assert_eq!(
        by_tool(&decisions(&w, x.id, server, carols, drift.clone()).await)["list_repos"],
        d("allow")
    );

    // An admin lowers the ceiling to none: the rule gives nothing, and the server is out of reach through it.
    as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "project_grant_max": "none" }),
        )
        .await
        .expect(StatusCode::OK);
    let lowered = decisions(&w, x.id, server, carols, drift.clone()).await;
    assert_eq!(by_tool(&lowered)["list_repos"], hidden("no_rule"));
    assert_eq!(lowered["reachable"], false);

    // The same rule written by an owner is not held to the ceiling.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": mine, "tools": "named",
                "tool_names": ["delete_repo"], "effect": "allow" }),
    )
    .await;
    let owners = decisions(&w, x.id, server, carols, drift).await;
    assert_eq!(by_tool(&owners)["delete_repo"], d("allow"));
    assert_eq!(owners["reachable"], true);
}

#[tokio::test]
async fn decisions_count_a_name_once_and_leave_unchanged_tools_unwritten() {
    let w = world().await;
    let x = workspace(&w, "write-load").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("dupes")).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
    )
    .await;
    decisions(&w, x.id, server, service, json!([seen("t", 'a')])).await;
    review(&w, x.id, server, "t", "read").await;
    // The upstream lists `t` twice with different descriptions: the first listing counts and the review stays.
    let twice = json!([seen("t", 'a'), seen("t", 'b')]);
    for _ in 0..3 {
        let answer = decisions(&w, x.id, server, service, twice.clone()).await;
        assert_eq!(answer["tools"].as_array().unwrap().len(), 1, "{answer}");
        assert_eq!(by_tool(&answer)["t"], d("allow"));
    }
    let mut c = w.pg.admin().await;
    let before = tool_row(&mut c, server).await;
    assert_eq!(before.get::<String, _>("risk"), "read");
    // Listed again unchanged within the minute: the row is not rewritten.
    decisions(
        &w,
        x.id,
        server,
        service,
        json!([seen("t", 'a'), seen("u", 'a')]),
    )
    .await;
    let after = tool_row(&mut c, server).await;
    assert_eq!(
        before.get::<String, _>("version"),
        after.get::<String, _>("version")
    );
    // A new tool in the same listing is recorded.
    let known: i64 =
        sql::query_scalar("SELECT count(*) FROM mcp_server_tools WHERE server_id = $1")
            .bind(server)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(known, 2);
    // A listing a minute after the last one refreshes `last_seen`.
    sql::query("UPDATE mcp_server_tools SET last_seen = now() - interval '2 minutes' WHERE name = 't' AND server_id = $1")
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
    decisions(&w, x.id, server, service, json!([seen("t", 'a')])).await;
    let refreshed: bool = sql::query_scalar(
        "SELECT last_seen > now() - interval '1 minute' FROM mcp_server_tools WHERE name = 't' AND server_id = $1",
    )
    .bind(server)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(refreshed);
}

#[tokio::test]
async fn defaults_decide_what_no_exception_covers_and_a_preview_shows_a_change_before_it_is_saved()
{
    let w = world().await;
    let x = workspace(&w, "defaults").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let bobs = agent(&w, x.id, "bobs", Some(bob)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("defaults")).await;
    let tools = json!([
        seen("read_x", 'a'),
        seen("write_y", 'b'),
        seen("new_z", 'c')
    ]);
    decisions(&w, x.id, server, bobs, tools.clone()).await;
    review(&w, x.id, server, "read_x", "read").await;
    review(&w, x.id, server, "write_y", "write").await;
    let path = format!("{SERVERS}/{server}");
    let shut = as_in(&w, "olga", x.id)
        .get(&path)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        shut["default_access"],
        json!({ "user_agents": { "read": "hide", "write": "hide", "destructive": "hide" },
                "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } })
    );

    // Before saving, the preview shows what opening reads for people's agents would do: bobs gains read_x.
    let open = json!({ "user_agents": { "read": "allow", "write": "hide", "destructive": "hide" },
                       "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } });
    let preview = as_in(&w, "olga", x.id)
        .post(
            &format!("{path}/access-preview"),
            json!({ "default_access": open }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(preview["agents_changed"], 1);
    assert_eq!(
        preview["changes"],
        json!([{ "agent_id": bobs, "agent_name": "bobs", "tool": "read_x", "before": "hide", "after": "allow" }])
    );
    // A member neither previews nor changes the defaults.
    as_in(&w, "bob", x.id)
        .post(&format!("{path}/access-preview"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_in(&w, "bob", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::FORBIDDEN);

    let saved = as_in(&w, "olga", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(saved["default_access"], open);
    let got = decisions(&w, x.id, server, bobs, tools.clone()).await;
    assert_eq!(got["reachable"], true);
    assert_eq!(
        by_tool(&got),
        BTreeMap::from([
            (
                "read_x".to_owned(),
                ("allow".to_owned(), Some("default".to_owned()))
            ),
            ("write_y".to_owned(), hidden("no_rule")),
            // Nobody reviewed it: no default opens it.
            ("new_z".to_owned(), hidden("no_rule")),
        ])
    );
    // Agent identities follow their own defaults.
    let svc = decisions(&w, x.id, server, ci, tools.clone()).await;
    assert_eq!(svc["reachable"], false);

    // An exception keeps its answer whatever the defaults say: a deny on read_x for bob's agents.
    let deny = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user", "subject_id": bob, "tools": "named", "tool_names": ["read_x"],
                "effect": "deny" }),
    )
    .await;
    let rules = as_in(&w, "olga", x.id)
        .get(&rules_uri(server))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(rules["items"][0]["guardrail"], true);
    for defaults in [
        open.clone(),
        json!({ "user_agents": { "read": "hide", "write": "hide", "destructive": "hide" },
                                            "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } }),
    ] {
        as_in(&w, "olga", x.id)
            .patch(&path, json!({ "default_access": defaults }))
            .await
            .expect(StatusCode::OK);
        let got = decisions(&w, x.id, server, bobs, tools.clone()).await;
        assert_eq!(by_tool(&got)["read_x"], hidden("denied"));
    }

    // An allow for everyone on read_x changes nothing while the defaults already allow it.
    as_in(&w, "olga", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::OK);
    let same = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user_agents", "tools": "named", "tool_names": ["read_x"], "effect": "allow" }),
    )
    .await;
    let preview = as_in(&w, "olga", x.id)
        .post(&format!("{path}/access-preview"), json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(preview["changes"], json!([]));
    assert_eq!(preview["unchanged_by"], json!([same]));
    let _ = deny;

    // Only owners, admins and stewards write a deny that a more specific allow can override, and only a deny is a
    // guardrail at all.
    let carve =
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny", "guardrail": false });
    let r = add_rule(
        &w,
        "bob",
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": bobs, "tools": "all",
                                                     "effect": "deny", "guardrail": false }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    let r = add_rule(
        &w,
        "olga",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all",
                                                       "effect": "allow", "guardrail": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    rule(&w, x.id, server, carve).await;
    // A more specific allow carves write_y out of that broad deny for the ci agent. The preview shows it first.
    let allow_ci = json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["write_y"],
                           "effect": "allow" });
    let preview = as_in(&w, "olga", x.id)
        .post(
            &format!("{path}/access-preview"),
            json!({ "add_rule": allow_ci }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        preview["changes"],
        json!([{ "agent_id": ci, "agent_name": "ci", "tool": "write_y", "before": "hide", "after": "allow" }])
    );
    rule(&w, x.id, server, allow_ci).await;
    let svc = decisions(&w, x.id, server, ci, tools).await;
    assert_eq!(by_tool(&svc)["write_y"], d("allow"));
    assert_eq!(by_tool(&svc)["read_x"], hidden("denied"));
}

async fn tool_row(c: &mut sqlx_postgres::PgConnection, server: Uuid) -> sqlx_postgres::PgRow {
    sql::query(
        "SELECT risk, xmin::text AS version FROM mcp_server_tools WHERE name = 't' AND server_id = $1",
    )
    .bind(server)
    .fetch_one(c)
    .await
    .unwrap()
}
