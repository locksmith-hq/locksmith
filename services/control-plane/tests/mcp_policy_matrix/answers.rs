//! What each agent gets, and what each user sees of the rules.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// Decisions end to end

/// `tool -> (decision, deciding rule, reason)`.
type Answers = BTreeMap<String, (String, Option<Uuid>, Option<String>)>;

fn answers(body: &Value) -> Answers {
    body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_owned(),
                (
                    t["decision"].as_str().unwrap().to_owned(),
                    t["rule_id"].as_str().map(|s| s.parse().unwrap()),
                    t["reason"].as_str().map(str::to_owned),
                ),
            )
        })
        .collect()
}

pub(super) fn allow(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("allow".into(), Some(rule), None)
}

pub(super) fn approve(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("approve".into(), Some(rule), None)
}

pub(super) fn denied(rule: Uuid) -> (String, Option<Uuid>, Option<String>) {
    ("hide".into(), Some(rule), Some("denied".into()))
}

fn hide(reason: &str) -> (String, Option<Uuid>, Option<String>) {
    ("hide".into(), None, Some(reason.into()))
}

const TOOLS: [&str; 4] = ["list_issues", "create_issue", "delete_repo", "new_tool"];

/// A realistic org: ana is in the eng group and works in project Web; ben is in neither; the CI agent has a scope
/// grant on project Data. Each of their agents asks the gateway's decisions endpoint about four tools.
#[tokio::test]
async fn each_agent_gets_exactly_its_answer_and_one_change_moves_exactly_what_it_should() {
    let w = world().await;
    let x = workspace(&w, "acme").await;
    let ana = member(&w, x.id, "ana", "member").await;
    let ben = member(&w, x.id, "ben", "member").await;
    let web = project(&w, x.id, "Web").await;
    let data = project(&w, x.id, "Data").await;
    project_member(&w, web, ana, "developer").await;
    let eng = group_of(&w, x.id, "eng", &[ana]).await;
    let anas = agent(&w, x.id, "ana-laptop", Some(ana)).await;
    let bens = agent(&w, x.id, "ben-laptop", Some(ben)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id) \
         SELECT org_id, $1, id FROM projects WHERE id = $2",
        &[ci, data],
    )
    .await;
    // A scope grant that has ended puts nobody in a project.
    let old = project(&w, x.id, "Old").await;
    w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, expires_at) \
         SELECT org_id, $1, id, now() - interval '1 minute' FROM projects WHERE id = $2",
        &[bens, old],
    )
    .await;
    let server = connect(&w, x.id, open_server("tracker")).await;
    let mut hashes: BTreeMap<&str, char> = TOOLS.iter().map(|t| (*t, 'a')).collect();
    let report = |hashes: &BTreeMap<&str, char>| {
        Value::Array(hashes.iter().map(|(t, h)| seen(t, *h)).collect())
    };
    decisions(&w, x.id, server, ci, report(&hashes)).await;
    for (tool, risk) in [
        ("list_issues", "read"),
        ("create_issue", "write"),
        ("delete_repo", "destructive"),
    ] {
        review(&w, x.id, server, tool, risk).await;
    }

    let read_for_all = rule(&w, x.id, server, json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" })).await;
    let web_writes = rule(&w, x.id, server, json!({ "subject_kind": "project", "subject_id": web, "tools": "risk", "risk_max": "write", "effect": "approve" })).await;
    let data_writes = rule(&w, x.id, server, json!({ "subject_kind": "project", "subject_id": data, "tools": "risk", "risk_max": "write", "effect": "allow" })).await;
    let no_deletes = rule(&w, x.id, server, json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["delete_repo"], "effect": "deny" })).await;
    let anas_narrow = rule(&w, x.id, server, json!({ "subject_kind": "agent", "subject_id": anas, "tools": "named", "tool_names": ["list_issues"], "effect": "approve" })).await;
    // ben's grant on Old has ended: this rule is not his.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": old, "tools": "all", "effect": "allow" }),
    )
    .await;
    let identity_new = rule(&w, x.id, server, json!({ "subject_kind": "agent_identities", "tools": "named", "tool_names": ["new_tool"], "effect": "approve" })).await;
    let eng_creates: Uuid = {
        let mut c = w.pg.admin().await;
        sql::query_scalar(
            "INSERT INTO mcp_access_rules (org_id, server_id, subject_kind, group_id, tools, tool_names, effect) \
             VALUES ($1, $2, 'group', $3, 'named', '{create_issue}', 'allow') RETURNING id",
        )
        .bind(x.id)
        .bind(server)
        .bind(eng)
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    // A rule for another org's agent never reaches into this one.
    let y = workspace(&w, "acme-other").await;
    let stranger_server = connect(&w, y.id, open_server("tracker")).await;
    rule(
        &w,
        y.id,
        stranger_server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;

    let ask = async |agent: Uuid, hashes: &BTreeMap<&str, char>| {
        let body = decisions(&w, x.id, server, agent, report(hashes)).await;
        (body["reachable"].as_bool().unwrap(), answers(&body))
    };
    let expect = |rows: [(String, Option<Uuid>, Option<String>); 4]| -> Answers {
        TOOLS.iter().map(|t| (*t).to_owned()).zip(rows).collect()
    };

    // ana: the eng group and project Web are one level, above everyone; her agent's own approve narrows nothing the
    // Web approve did not already. The person's rule is named.
    let mut ana_wants = expect([
        approve(web_writes),
        allow(eng_creates),
        denied(no_deletes),
        hide("no_rule"),
    ]);
    // ben: only what everyone gets.
    let mut ben_wants = expect([
        allow(read_for_all),
        hide("no_rule"),
        denied(no_deletes),
        hide("no_rule"),
    ]);
    // ci: project Data above everyone and agent identities; the unreviewed tool only by its name.
    let mut ci_wants = expect([
        allow(data_writes),
        allow(data_writes),
        denied(no_deletes),
        approve(identity_new),
    ]);
    let all_reach = |want_ana: &Answers, want_ben: &Answers, want_ci: &Answers| {
        [
            (anas, want_ana.clone()),
            (bens, want_ben.clone()),
            (ci, want_ci.clone()),
        ]
    };
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(ask(agent, &hashes).await, (true, want), "baseline {agent}");
        // The check a person runs agrees, rule for rule.
        let check = as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/check?agent_id={agent}"))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(check["reachable"], true);
        let mut got = Answers::new();
        for t in check["tools"].as_array().unwrap() {
            let rule = match t["rule_id"].as_str() {
                Some(public) => Some(w.internal_id(public).await),
                None => None,
            };
            got.insert(
                t["name"].as_str().unwrap().to_owned(),
                (
                    t["decision"].as_str().unwrap().to_owned(),
                    rule,
                    t["reason"].as_str().map(str::to_owned),
                ),
            );
        }
        assert_eq!(got, ask(agent, &hashes).await.1, "check for {agent}");
    }

    // 1. A deny for ci on create_issue: only that answer moves.
    let ci_no_create = rule(&w, x.id, server, json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["create_issue"], "effect": "deny" })).await;
    ci_wants.insert("create_issue".into(), denied(ci_no_create));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the deny, {agent}"
        );
    }

    // 2. The Web approve expires: ana's list_issues now comes from everyone's allow, which her agent's own approve
    //    narrows; her create_issue still comes from the group.
    w.exec(
        "UPDATE mcp_access_rules SET expires_at = now() - interval '1 second' WHERE id = $1",
        &[web_writes],
    )
    .await;
    ana_wants.insert("list_issues".into(), approve(anas_narrow));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the expiry, {agent}"
        );
    }

    // 3. list_issues changes its description: the same rules cover it, and its calls wait until it is reviewed again.
    hashes.insert("list_issues", 'f');
    ana_wants.insert("list_issues".into(), approve(read_for_all));
    ben_wants.insert("list_issues".into(), approve(read_for_all));
    ci_wants.insert("list_issues".into(), approve(data_writes));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the drift, {agent}"
        );
    }
    // Reviewed again, it is back.
    review(&w, x.id, server, "list_issues", "read").await;
    ana_wants.insert("list_issues".into(), approve(anas_narrow));
    ben_wants.insert("list_issues".into(), allow(read_for_all));
    ci_wants.insert("list_issues".into(), allow(data_writes));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after the review, {agent}"
        );
    }

    // 4. ben joins Data: his agent gets Data's writes, above everyone's.
    project_member(&w, data, ben, "viewer").await;
    ben_wants.insert("list_issues".into(), allow(data_writes));
    ben_wants.insert("create_issue".into(), allow(data_writes));
    for (agent, want) in all_reach(&ana_wants, &ben_wants, &ci_wants) {
        assert_eq!(
            ask(agent, &hashes).await,
            (true, want),
            "after ben joins Data, {agent}"
        );
    }

    // 5. Only the deny on delete_repo and everyone's read are left for ben once Data's rule is removed; removing
    //    everyone's read too leaves him reaching nothing (a deny alone reaches nothing).
    for gone in [data_writes, read_for_all] {
        as_in(&w, "olga", x.id)
            .delete(&format!("{}/{gone}", rules_uri(server)))
            .await
            .expect(StatusCode::NO_CONTENT);
    }
    let (reach, got) = ask(bens, &hashes).await;
    assert!(!reach);
    assert_eq!(
        got,
        expect([
            hide("no_rule"),
            hide("no_rule"),
            denied(no_deletes),
            hide("no_rule")
        ])
    );
    // ci still reaches it through the agent identities' approve.
    let (reach, got) = ask(ci, &hashes).await;
    assert!(reach);
    assert_eq!(
        got,
        expect([
            hide("no_rule"),
            denied(ci_no_create),
            denied(no_deletes),
            approve(identity_new)
        ])
    );

    // 6. The server turned off: nobody reaches it and every tool is hidden as `server_off`.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    for agent in [anas, bens, ci] {
        let (reach, got) = ask(agent, &hashes).await;
        assert!(!reach);
        assert!(
            got.values().all(|v| *v == hide("server_off")),
            "{agent}: {got:?}"
        );
    }
    // On again: the answers return.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": true }))
        .await
        .expect(StatusCode::OK);
    assert!(ask(ci, &hashes).await.0);
}

/// A server whose credential's secret was deleted serves nobody: it is off for the rules too.
#[tokio::test]
async fn a_server_that_lost_its_secret_hides_everything() {
    let w = world().await;
    let x = workspace(&w, "lost-secret").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, custom("linear", x.secrets[0])).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let on = decisions(&w, x.id, server, ci, json!([seen("t", 'a')])).await;
    assert_eq!(on["reachable"], true);
    w.exec(
        "UPDATE mcp_servers SET secret_id = NULL WHERE id = $1",
        &[server],
    )
    .await;
    let off = decisions(&w, x.id, server, ci, json!([seen("t", 'a')])).await;
    assert_eq!(off["reachable"], false);
    assert_eq!(off["tools"][0]["decision"], "hide");
    assert_eq!(off["tools"][0]["reason"], "server_off");
}

// ---------------------------------------------------------------------------------------------------------------
// What each person sees

/// Owners, admins and the server's stewards see every rule and how the credential is set up. Anyone else sees only
/// the rules that cover them (everyone's, every user's agents', their own, their groups', their projects' and their
/// agents') and no credential settings: the rest is the workspace's wiring, which they cannot change.
#[tokio::test]
async fn members_see_only_the_rules_that_cover_them_and_no_credential_settings() {
    let w = world().await;
    let x = cast(&w, "see-matrix").await;
    let server = connect(&w, x.org.id, custom("seen", x.org.secrets[0])).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, x.stewards],
    )
    .await;
    let mut by_id = BTreeMap::new();
    for subject in SUBJECTS {
        // Group rules are a Team plan feature: planted, as the paid build would add them.
        let id = if subject == Subj::Group {
            group_rule(&w, &x, server, "deny", Shape::All)
                .await
                .to_string()
        } else {
            let r = add_rule_as(
                &w,
                &x,
                Owner,
                server,
                rule_body(&x, subject, "deny", Shape::All),
            )
            .await;
            r.expect(StatusCode::CREATED).body["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        by_id.insert(id, subject);
    }
    use Subj::*;
    for actor in ACTORS {
        let full = matches!(actor, Owner | Admin | Dev | Steward);
        let mut want: Vec<Subj> = match actor {
            _ if full => SUBJECTS.to_vec(),
            AdminOfP | DeveloperOfP => vec![Everyone, UserAgents, ProjectP],
            AdminOfQ => vec![Everyone, UserAgents, ProjectQ],
            Connector => vec![Everyone, UserAgents, User, AgentDaves],
            Member => vec![Everyone, UserAgents, Group],
            _ => unreachable!(),
        };
        want.sort_by_key(|s| format!("{s:?}"));
        let r = call(&w, &x, actor)
            .get(&rules_uri(server))
            .await
            .expect(StatusCode::OK);
        let mut seen: Vec<Subj> = r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| {
                *by_id
                    .get(i["id"].as_str().unwrap())
                    .unwrap_or_else(|| panic!("{i} is not one of {by_id:?}"))
            })
            .collect();
        seen.sort_by_key(|s| format!("{s:?}"));
        assert_eq!(seen, want, "{actor:?} sees these rules");

        let one = call(&w, &x, actor)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK);
        let listed = call(&w, &x, actor)
            .get(SERVERS)
            .await
            .expect(StatusCode::OK);
        let listed = listed.body["items"][0].clone();
        for s in [&one.body, &listed] {
            assert_eq!(s["credential_hidden"], !full, "{actor:?}: {s}");
            assert_eq!(s["secret_id"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["header"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["template"].is_null(), !full, "{actor:?}: {s}");
            assert_eq!(s["status"], one.body["status"], "{actor:?} sees the status");
        }
    }
}

/// Check access through a project: once dave's agent works in P (a scope grant), P's admin and developer may check
/// it, Q's admin still may not; and an agent id that does not exist answers as a hidden agent, `404`, for anyone
/// but a manager.
#[tokio::test]
async fn a_projects_people_check_its_agents_and_a_missing_agent_looks_hidden() {
    let w = world().await;
    let x = cast(&w, "check-project").await;
    let server = server(&w, &x, "via-project").await;
    w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id) \
         SELECT org_id, $1, id FROM projects WHERE id = $2",
        &[x.daves, x.p],
    )
    .await;
    let path = format!("{SERVERS}/{server}/check?agent_id={}", x.daves);
    for (actor, want) in [
        (AdminOfP, Done),
        (DeveloperOfP, Done),
        (AdminOfQ, NotFound),
        (Member, NotFound),
    ] {
        let r = call(&w, &x, actor).get(&path).await;
        check(
            &r,
            want,
            StatusCode::OK,
            &format!("{actor:?} checks dave's agent in P"),
        );
    }
    let missing = format!("{SERVERS}/{server}/check?agent_id={}", Uuid::now_v7());
    for actor in [Member, Steward, AdminOfP] {
        let r = call(&w, &x, actor).get(&missing).await;
        check(
            &r,
            NotFound,
            StatusCode::OK,
            &format!("{actor:?} checks no agent"),
        );
    }
}
