//! The workspace's limits on connected apps.

use super::*;

#[tokio::test]
async fn the_workspaces_limits_hold_on_the_page_on_authorize_and_on_every_call() {
    let w = World::start_with(configure).await;
    let alice = w.person("alice").await;
    let a = place(&w, alice.org, "a").await;
    let b = place(&w, alice.org, "b").await;
    let client = register(&w).await;
    // As the paid build writes them: secrets at most view; projects at most view in production.
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO hub_access_limits (org_id, levels, production_levels) \
         VALUES ($1, '{\"secrets\": \"view\"}', '{\"projects\": \"view\", \"agent_access\": \"view\"}')",
    )
    .bind(alice.org)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE environments SET production = true WHERE id = $1")
        .bind(b.env)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);

    let limits = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/mcp/limits")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(limits["levels"]["secrets"], "view");
    assert_eq!(limits["production_levels"]["projects"], "view");

    let consent = w
        .as_("alice")
        .org(alice.org)
        .get(&format!(
            "/v1/oauth/consent?client_id={client}&resource={RESOURCE}"
        ))
        .await
        .expect(StatusCode::OK)
        .body;
    let secrets = consent["areas"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["area"] == "secrets")
        .unwrap();
    assert_eq!(secrets["levels"], json!(["none", "view"]));

    let (r, _) = authorize(
        &w,
        "alice",
        alice.org,
        &client,
        json!({"secrets": "change"}),
        &[&a],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);

    let (r, code) = authorize(
        &w,
        "alice",
        alice.org,
        &client,
        json!({"projects": "change"}),
        &[&a, &b],
    )
    .await;
    let connection = r.body["connection_id"].as_str().unwrap().to_owned();
    let (code, verifier) = code.unwrap();
    let t = exchange(&w, &client, &code, &verifier)
        .await
        .expect(StatusCode::OK)
        .body;
    let access = t["access_token"].as_str().unwrap().to_owned();
    let s = session(&w, &access).await;
    let rename = |p: &Place, name: &str| {
        call(
            "update_environment",
            json!({"project_id": p.project, "environment_id": p.env, "name": name}),
        )
    };
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&a, "dev2")).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    // Production is held to its own limit, whatever the person authorized; no step-up can lift it.
    let (st, challenge, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod2")).await;
    assert_eq!(st, StatusCode::OK);
    assert!(challenge.is_none());
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("production"), "{m}");
    // Making a production environment counts too.
    let (_, _, _, m) = mcp(
        &w,
        &access,
        Some(&s),
        call(
            "create_environment",
            json!({"project_id": a.project, "name": "live", "production": true}),
        ),
    )
    .await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    // So does a new project: it gets the default environments, production among them.
    let (_, _, _, m) = mcp(
        &w,
        &access,
        Some(&s),
        call("create_project", json!({"name": "fresh"})),
    )
    .await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("production"), "{m}");

    // The step-up never asks for a level the production limit would then refuse...
    let viewer = register(&w).await;
    let (_, code) = authorize(
        &w,
        "alice",
        alice.org,
        &viewer,
        json!({"projects": "view"}),
        &[&a, &b],
    )
    .await;
    let (code, verifier) = code.unwrap();
    let t = exchange(&w, &viewer, &code, &verifier)
        .await
        .expect(StatusCode::OK)
        .body;
    let viewing = t["access_token"].as_str().unwrap().to_owned();
    let vs = session(&w, &viewing).await;
    let (st, challenge, _, m) = mcp(&w, &viewing, Some(&vs), rename(&b, "prod3")).await;
    assert_eq!(st, StatusCode::OK, "{m}");
    assert!(challenge.is_none());
    assert_eq!(m["result"]["isError"], true, "{m}");
    // The refusal names the limit, not authorizing again (which would only loop).
    assert!(m.to_string().contains("production"), "{m}");
    assert!(!m.to_string().contains("authorize it again"), "{m}");
    // ...and still asks for it outside production.
    let (st, challenge, _, _) = mcp(&w, &viewing, Some(&vs), rename(&a, "dev3")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(challenge.is_some_and(|c| c.contains("projects:change")));

    // Revoking a grant in a production environment is held to the production limit too.
    let agent = w
        .as_("alice")
        .org(alice.org)
        .post("/v1/agents", json!({"name": "builder"}))
        .await
        .expect(StatusCode::CREATED)
        .body["agent"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut grants = Vec::new();
    for secret in [a.secret, b.secret] {
        let g = w
            .as_("alice")
            .org(alice.org)
            .post(
                &format!("/v1/agents/{agent}/grants"),
                json!({"secret_id": secret}),
            )
            .await
            .expect(StatusCode::CREATED)
            .body;
        grants.push(g["id"].as_str().unwrap().to_owned());
    }
    let granter = register(&w).await;
    let (_, code) = authorize(
        &w,
        "alice",
        alice.org,
        &granter,
        json!({"agent_access": "change"}),
        &[&a, &b],
    )
    .await;
    let (code, verifier) = code.unwrap();
    let t = exchange(&w, &granter, &code, &verifier)
        .await
        .expect(StatusCode::OK)
        .body;
    let granting = t["access_token"].as_str().unwrap().to_owned();
    let gs = session(&w, &granting).await;
    let (_, _, _, m) = mcp(
        &w,
        &granting,
        Some(&gs),
        call("revoke_grant", json!({"grant_id": grants[1]})),
    )
    .await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("production"), "{m}");
    let (_, _, _, m) = mcp(
        &w,
        &granting,
        Some(&gs),
        call("revoke_grant", json!({"grant_id": grants[0]})),
    )
    .await;
    assert_eq!(m["result"]["isError"], false, "{m}");

    // An owner lowers the limit below what the first app has: Change access can still narrow its places.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE hub_access_limits SET levels = '{\"secrets\": \"view\", \"projects\": \"view\"}' \
         WHERE org_id = $1",
    )
    .bind(alice.org)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    let r = w
        .as_("alice")
        .org(alice.org)
        .patch(
            &format!("/v1/mcp/connections/{connection}"),
            json!({"places": [{"project_id": a.project, "environment_id": a.env}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Raising an area above the limit is still refused.
    let r = w
        .as_("alice")
        .org(alice.org)
        .patch(
            &format!("/v1/mcp/connections/{connection}"),
            json!({"levels": {"projects": "change", "secrets": "change"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
}

#[tokio::test]
async fn changes_wait_for_a_persons_approval_when_the_workspace_asks() {
    let w = World::start_with(configure).await;
    let alice = w.person("alice").await;
    let a = place(&w, alice.org, "a").await;
    let b = place(&w, alice.org, "b").await;
    let client = register(&w).await;
    // As the paid build writes them (Enterprise): changes in production wait.
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO hub_access_limits (org_id, levels, production_levels, approve_production) \
         VALUES ($1, '{}', '{}', true)",
    )
    .bind(alice.org)
    .execute(&mut c)
    .await
    .unwrap();
    sql::query("UPDATE environments SET production = true WHERE id = $1")
        .bind(b.env)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);
    let limits = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/mcp/limits")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(limits["approve_production"], true);
    assert_eq!(limits["approve_areas"], json!([]));

    let (_, code) = authorize(
        &w,
        "alice",
        alice.org,
        &client,
        json!({"projects": "change"}),
        &[&a, &b],
    )
    .await;
    let (code, verifier) = code.unwrap();
    let t = exchange(&w, &client, &code, &verifier)
        .await
        .expect(StatusCode::OK)
        .body;
    let access = t["access_token"].as_str().unwrap().to_owned();
    let s = session(&w, &access).await;
    let rename = |p: &Place, name: &str| {
        call(
            "update_environment",
            json!({"project_id": p.project, "environment_id": p.env, "name": name}),
        )
    };
    let hap = |m: &Value| {
        let text = m.to_string();
        let at = text
            .find("hap_")
            .unwrap_or_else(|| panic!("names the approval: {text}"));
        text[at..at + 18].to_owned()
    };

    // Outside production nothing waits.
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&a, "dev2")).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    // In production the change waits, and the same call again joins the same approval.
    let (st, challenge, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod2")).await;
    assert_eq!(st, StatusCode::OK);
    assert!(challenge.is_none());
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("waits for approval"), "{m}");
    let first = hap(&m);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod2")).await;
    assert_eq!(hap(&m), first);
    // Two identical calls at once (in two sessions of the app) join one approval.
    let s2 = session(&w, &access).await;
    let ((_, _, _, m1), (_, _, _, m2)) = tokio::join!(
        mcp(&w, &access, Some(&s), rename(&b, "prod-race")),
        mcp(&w, &access, Some(&s2), rename(&b, "prod-race")),
    );
    assert_eq!(hap(&m1), hap(&m2));
    let race = hap(&m1);
    // Reading never waits.
    let (_, _, _, m) = mcp(&w, &access, Some(&s), call("list_projects", json!({}))).await;
    assert_eq!(m["result"]["isError"], false, "{m}");

    // Alice sees it, with the arguments' preview.
    let list = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/mcp/call-approvals")
        .await
        .expect(StatusCode::OK)
        .body;
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{list}");
    // Newest first: the race, then the first.
    let item = Uuid::try_parse(items[1]["id"].as_str().unwrap()).unwrap();
    assert_eq!(w.public_id("hub_call_approvals", item).await, first);
    let newest = Uuid::try_parse(items[0]["id"].as_str().unwrap()).unwrap();
    assert_eq!(w.public_id("hub_call_approvals", newest).await, race);
    assert_eq!(items[1]["state"], "open");
    assert_eq!(items[1]["production"], true);
    assert_eq!(items[1]["tool"], "update_environment");
    assert_eq!(items[1]["preview"]["name"], "prod2");

    // Approved (as the paid build records it): the same call runs once, then waits again.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE hub_call_approvals SET state = 'approved', decided_at = now(), decided_by = $2 WHERE public_id = $1",
    )
    .bind(&first)
    .bind(alice.id)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    // A different call is not covered by it.
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod3")).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    let other = hap(&m);
    assert_ne!(other, first);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod2")).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod2")).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert_ne!(hap(&m), first);

    // Denied: the same call is told so, and opens nothing new.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE hub_call_approvals SET state = 'denied', decided_at = now(), decided_by = $2 WHERE public_id = $1",
    )
    .bind(&other)
    .bind(alice.id)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "prod3")).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("denied"), "{m}");
    assert_eq!(hap(&m), other);

    // An approved call that fails keeps its approval: it can run again once the problem is fixed, then it is used up.
    let mut c = w.pg.admin().await;
    let sibling: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'taken') RETURNING id",
    )
    .bind(alice.org)
    .bind(b.project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    drop(c);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "taken")).await;
    assert!(m.to_string().contains("waits for approval"), "{m}");
    let clash = hap(&m);
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE hub_call_approvals SET state = 'approved', decided_at = now(), decided_by = $2 WHERE public_id = $1",
    )
    .bind(&clash)
    .bind(alice.id)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    for _ in 0..2 {
        let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "taken")).await;
        assert_eq!(m["result"]["isError"], true, "{m}");
        assert!(!m.to_string().contains("hap_"), "runs on the approval: {m}");
    }
    let mut c = w.pg.admin().await;
    sql::query("UPDATE environments SET name = 'freed' WHERE id = $1")
        .bind(sibling)
        .execute(&mut c)
        .await
        .unwrap();
    drop(c);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "taken")).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&b, "taken")).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert_ne!(hap(&m), clash);

    // Areas can wait anywhere too.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE hub_access_limits SET approve_production = false, approve_areas = '[\"projects\"]' WHERE org_id = $1",
    )
    .bind(alice.org)
    .execute(&mut c)
    .await
    .unwrap();
    drop(c);
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&a, "dev3")).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("waits for approval"), "{m}");
    let last = hap(&m);

    // Nobody answered in time: the next pass ends it, and the ledger says so. The others still wait.
    let state_of = async |id: &str| -> String {
        w.row(
            "SELECT state FROM hub_call_approvals WHERE public_id = $1",
            id,
        )
        .await
        .try_get("state")
        .unwrap()
    };
    let ended = async || {
        let ledger = w.ledger(alice.org).await;
        ledger.iter().filter(|e| e.0 == "mcp.call_expired").count()
    };
    let (_, _, _, m) = mcp(&w, &access, Some(&s), rename(&a, "dev4")).await;
    let waits = hap(&m);
    let late = w.internal_id(&last).await;
    w.exec(
        "UPDATE hub_call_approvals SET expires_at = now() WHERE id = $1",
        &[late],
    )
    .await;
    let db = w.pg.app_db(Default::default());
    ls_control_plane::notify::fanout::run_org(&db, alice.org, false).await;
    assert_eq!(state_of(&last).await, "expired");
    assert_eq!(state_of(&waits).await, "open");
    assert_eq!(ended().await, 1);

    // The app is disconnected: nothing it asked for can be approved any more.
    let open = w
        .count("hub_call_approvals", alice.org, "state = 'open'")
        .await;
    let list = w
        .as_("alice")
        .org(alice.org)
        .get("/v1/mcp/connections")
        .await;
    let app = list.body["items"][0]["id"].as_str().unwrap().to_owned();
    w.as_("alice")
        .org(alice.org)
        .post(&format!("/v1/mcp/connections/{app}/revoke"), json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(state_of(&waits).await, "expired");
    assert_eq!(ended().await, 1 + usize::try_from(open).unwrap());
}

/// Removing a member disconnects their apps, and nobody can approve what those apps still waited for.
#[tokio::test]
async fn removing_a_member_ends_the_approvals_of_their_apps() {
    let w = World::start_with(configure).await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    let a = place(&w, alice.org, "a").await;
    let client = register(&w).await;
    authorize(
        &w,
        "alice",
        alice.org,
        &client,
        json!({"projects": "change"}),
        &[&a],
    )
    .await;
    w.plant(alice.org, bob.id, "owner").await;
    w.exec(
        "INSERT INTO hub_call_approvals (org_id, connection_id, user_id, tool, area, production, args_sha256) \
         SELECT org_id, id, user_id, 'update_environment', 'projects', false, repeat('a', 64) \
         FROM hub_connections WHERE org_id = $1",
        &[alice.org],
    )
    .await;
    let open = async || {
        w.count("hub_call_approvals", alice.org, "state = 'open'")
            .await
    };
    assert_eq!(open().await, 1);
    let member = w.user_public(alice.id).await;
    w.as_("bob")
        .org(alice.org)
        .delete(&format!("/v1/orgs/current/members/{member}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(open().await, 0);
    assert_eq!(
        w.count("hub_connections", alice.org, "revoked_at IS NULL")
            .await,
        0
    );
    let ledger = w.ledger(alice.org).await;
    assert!(ledger.iter().any(|e| e.0 == "mcp.call_expired"));
}

/// A mailer that takes every email.
struct Post;

impl Mailer for Post {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, _mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn an_app_sets_agents_up_only_where_it_may_work_and_only_with_that_area() {
    let w = World::start_with(|s| configure(s).with_mailer(Arc::new(Post))).await;
    let alice = w.person("alice").await;
    let a = place(&w, alice.org, "a").await;
    let b = place(&w, alice.org, "b").await;
    let client = register(&w).await;
    let grant = |p: &Place, agent: &Value| {
        call(
            "create_grant",
            json!({"agent_id": agent, "project_id": p.project, "environment_id": p.env, "secret_id": p.secret}),
        )
    };

    // What an app was given before these tools does not reach them: it asks for the new area.
    let (access, s) = authorized(
        &w,
        alice.org,
        &client,
        json!({"agent_access": "change"}),
        &[&a],
    )
    .await;
    let (st, challenge, _, _) = mcp(
        &w,
        &access,
        Some(&s),
        call("create_agent", json!({"name": "nightly"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(challenge.unwrap().contains("agent_setup:change"));

    let levels = json!({"agent_setup": "change", "users": "change"});
    let (access, s) = authorized(&w, alice.org, &client, levels, &[&a]).await;
    let (_, _, _, m) = mcp(
        &w,
        &access,
        Some(&s),
        call("create_agent", json!({"name": "nightly"})),
    )
    .await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    let agent = m["result"]["structuredContent"]["agent_id"].clone();
    let (_, _, _, m) = mcp(&w, &access, Some(&s), grant(&a, &agent)).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    let (st, challenge, _, _) = mcp(&w, &access, Some(&s), grant(&b, &agent)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(
        challenge
            .unwrap()
            .contains(&format!("environment:{}", b.env))
    );

    // Never to another user's agent, though the user who authorized the app is an owner and could.
    let bob = w.person("bob").await;
    w.plant(alice.org, bob.id, "member").await;
    let theirs = w
        .as_("alice")
        .org(alice.org)
        .post("/v1/agents", json!({"name": "bobs"}))
        .await
        .expect(StatusCode::CREATED)
        .body["agent"]["id"]
        .clone();
    let id = w.internal_id(theirs.as_str().unwrap()).await;
    w.exec(
        "UPDATE agents SET kind = 'user', owner_user_id = $2, created_by = $2 WHERE id = $1",
        &[id, bob.id],
    )
    .await;
    let (_, _, _, m) = mcp(&w, &access, Some(&s), grant(&a, &theirs)).await;
    assert_eq!(m["result"]["isError"], true, "{m}");
    assert!(m.to_string().contains("403"), "{m}");
    w.as_("alice")
        .org(alice.org)
        .post(
            &format!("/v1/agents/{}/grants", theirs.as_str().unwrap()),
            json!({"secret_id": a.secret}),
        )
        .await
        .expect(StatusCode::CREATED);

    // A binding of a secret elsewhere is not listed.
    for (p, name) in [(&a, "one"), (&b, "two")] {
        w.as_("alice")
            .org(alice.org)
            .post(
                "/v1/gateway-bindings",
                json!({"kind": "http", "name": name, "spec": {"secret_id": p.secret,
                       "origin": "https://api.example.com", "header": "Authorization",
                       "template": "Bearer {secret}"}}),
            )
            .await
            .expect(StatusCode::CREATED);
    }
    let (_, _, _, m) = mcp(&w, &access, Some(&s), call("list_bindings", json!({}))).await;
    let items = m["result"]["structuredContent"]["items"]
        .as_array()
        .unwrap();
    assert_eq!(items.len(), 1, "{m}");
    assert_eq!(items[0]["name"], "one");

    // An invite is a member's, and its link goes by email only.
    let invite = call("create_invite", json!({"email": "new@example.com"}));
    let (_, _, _, m) = mcp(&w, &access, Some(&s), invite).await;
    assert_eq!(m["result"]["isError"], false, "{m}");
    assert_eq!(m["result"]["structuredContent"]["role"], "member");
    assert_eq!(m["result"]["structuredContent"]["emailed"], true);
    assert!(!m.to_string().contains("#/"), "{m}");
}

/// An app alice authorized with `levels` on `places`: its access token and MCP session.
pub(super) async fn authorized(
    w: &World,
    org: Uuid,
    client: &str,
    levels: Value,
    places: &[&Place],
) -> (String, String) {
    let (_, code) = authorize(w, "alice", org, client, levels, places).await;
    let (code, verifier) = code.unwrap();
    let (access, _) = tokens(&exchange(w, client, &code, &verifier).await);
    let s = session(w, &access).await;
    (access, s)
}

#[tokio::test]
async fn an_app_is_refused_from_a_network_its_users_workspace_is_closed_to() {
    let policy = Arc::new(common::mcp::Closed::default());
    let installed = policy.clone();
    let w = World::start_with(move |s| configure(s).with_sign_in_policy(installed)).await;
    let alice = w.person("alice").await;
    let a = place(&w, alice.org, "a").await;
    let client = register(&w).await;
    let (_, code) = authorize(
        &w,
        "alice",
        alice.org,
        &client,
        json!({"projects": "view"}),
        &[&a],
    )
    .await;
    let (code, verifier) = code.unwrap();
    let (access, _) = tokens(&exchange(&w, &client, &code, &verifier).await);
    let s = session(&w, &access).await;
    let list = || call("list_projects", json!({}));
    let (st, _, _, m) = mcp(&w, &access, Some(&s), list()).await;
    assert_eq!(st, StatusCode::OK, "{m}");

    // The same live session, once the workspace closes.
    policy.0.store(true, std::sync::atomic::Ordering::SeqCst);
    let (st, challenge, _, m) = mcp(&w, &access, Some(&s), list()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        m["type"], "urn:locksmith:problem:network-not-allowed",
        "{m}"
    );
    // Not a sign-in problem: the app is not told to authorize again.
    assert!(challenge.is_none());
}

/// Its tokens are good, so the app is told why and not to authorize again, and it goes on once the suspension is lifted.
#[tokio::test]
async fn an_app_of_a_suspended_user_waits_for_the_suspension_to_be_lifted() {
    let w = World::start_with(configure).await;
    let alice = w.person("alice").await;
    let a = place(&w, alice.org, "a").await;
    let client = register(&w).await;
    let view = || json!({"projects": "view"});
    let (_, code) = authorize(&w, "alice", alice.org, &client, view(), &[&a]).await;
    let (code, verifier) = code.unwrap();
    let (access, refresh) = tokens(&exchange(&w, &client, &code, &verifier).await);
    let (_, code) = authorize(&w, "alice", alice.org, &client, view(), &[&a]).await;
    let (code, verifier) = code.unwrap();

    w.exec(
        "UPDATE users SET suspended_at = now() WHERE id = $1",
        &[alice.id],
    )
    .await;
    let (st, challenge, _, m) = mcp(&w, &access, None, call("list_projects", json!({}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{m}");
    assert!(challenge.is_none());
    for r in [
        refresh_with(&w, &refresh, &client).await,
        exchange(&w, &client, &code, &verifier).await,
    ] {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert_eq!(r.body["type"], "urn:locksmith:problem:account-suspended");
    }
    // Only a good token hears of it.
    let r = refresh_with(&w, &refresh, "another-app").await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);

    w.exec(
        "UPDATE users SET suspended_at = NULL WHERE id = $1",
        &[alice.id],
    )
    .await;
    assert!(works(&w, &access).await);
    let (_, next) = tokens(&refresh_with(&w, &refresh, &client).await);
    tokens(&exchange(&w, &client, &code, &verifier).await);

    // A replaced token used again ends its sign-in during a suspension too, and what it ended is no longer good.
    after_the_repeat_window(&w).await;
    w.exec(
        "UPDATE users SET suspended_at = now() WHERE id = $1",
        &[alice.id],
    )
    .await;
    for token in [&refresh, &next] {
        let r = refresh_with(&w, token, &client).await;
        assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
    }
}
