//! Tools that change a workspace.

use super::*;

#[tokio::test]
async fn mcp_a_user_who_asks_for_an_email_code_is_sent_to_the_console_first() {
    let f = start().await;
    let mut alice = Person::connect(&f, "alice").await;
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    let mut c = f.pg.admin().await;
    sqlx_core::query::query("UPDATE users SET email_code_on = true WHERE subject = 'alice'")
        .execute(&mut c)
        .await
        .unwrap();
    let (err, out) = alice.call("list_projects", json!({})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "second-step-required");
    assert!(
        out.to_string().contains("enter the code we email you"),
        "the agent is told where to enter it: {out}"
    );
    sqlx_core::query::query("UPDATE users SET email_code_on = false WHERE subject = 'alice'")
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
}

#[tokio::test]
async fn mcp_a_wrong_argument_is_named_and_names_follow_the_consoles_rules() {
    let f = start().await;
    let mut p = Person::connect(&f, "alice").await;
    for (tool, args, says) in [
        (
            "list_grants",
            json!({"agent_id": "prj_AAAAAAAAAAAAAA"}),
            "`agent_id` takes an id (agt_...)",
        ),
        ("list_grants", json!({}), "missing field `agent_id`"),
        (
            "create_project",
            json!({"title": "x", "name": "x"}),
            "unknown argument, expected",
        ),
    ] {
        let r = p
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        let message = r["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains(says), "{r}");
        assert!(
            !message.contains("prj_A") && !message.contains("title"),
            "{r}"
        );
    }
    p.call("list_projects", json!({})).await;
    let org = first_org(&f, "alice").await;
    for tool in ["create_project", "create_secret"] {
        let path = format!("/v1/mcp/tools/hub/{tool}");
        rest(&f, "PUT", &path, org, json!({"enabled": true})).await;
    }
    let (err, out) = p.call("create_project", json!({"name": "My App"})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "validation");
    let (err, out) = p.call("create_project", json!({"name": "my-app"})).await;
    assert!(!err, "{out}");
    let (_, list) = p.call("list_projects", json!({})).await;
    let env = &list["items"][0]["environments"][0]["id"];
    let secret =
        |name: &str| json!({"project_id": out["project_id"], "environment_id": env, "name": name});
    let (err, bad) = p.call("create_secret", secret("api key")).await;
    assert!(err);
    assert_eq!(bad["error"]["code"], "validation");
    let (err, good) = p.call("create_secret", secret("API_KEY")).await;
    assert!(!err, "{good}");
}

/// An agent set up end to end from an AI tool: added, given a secret, the secret bound to a site. Nothing it answers
/// signs anyone in, and a production secret stays with the console.
#[tokio::test]
async fn mcp_an_agent_is_set_up_without_its_key_and_never_with_a_production_secret() {
    let (f, mut alice, mut bob, a, _b) = two_people().await;
    let tools = alice.list_tools().await;
    let schema =
        |name: &str| tools.iter().find(|t| t["name"] == name).unwrap()["outputSchema"].clone();
    let (err, agent) = alice.call("create_agent", json!({"name": "nightly"})).await;
    assert!(!err, "{agent}");
    conforms(&schema("create_agent"), &agent, "create_agent");
    assert!(!agent.to_string().contains("lse_"), "{agent}");

    let place = json!({"project_id": a.project, "environment_id": a.env, "secret_id": a.secret});
    let with = |extra: Value| {
        let mut v = place.clone();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    let give = with(json!({"agent_id": agent["agent_id"]}));
    let (err, grant) = alice.call("create_grant", give.clone()).await;
    assert!(!err, "{grant}");
    conforms(&schema("create_grant"), &grant, "create_grant");
    let bind = with(json!({"name": "example", "origin": "https://api.example.com"}));
    let (err, binding) = alice.call("create_binding", bind.clone()).await;
    assert!(!err, "{binding}");
    conforms(&schema("create_binding"), &binding, "create_binding");
    assert_eq!(binding["header"], "Authorization");
    let (_, list) = alice.call("list_bindings", json!({})).await;
    conforms(&schema("list_bindings"), &list, "list_bindings");
    assert_eq!(list["items"][0], binding);

    // Out of range, and another workspace's secret.
    let long = with(json!({"agent_id": agent["agent_id"], "expires_in_days": 366}));
    let (err, out) = alice.call("create_grant", long).await;
    assert!(err && out["error"]["status"] == 400, "{out}");
    let (err, out) = bob.call("create_binding", bind.clone()).await;
    assert!(err && out["error"]["status"] == 404, "{out}");

    // Production and restricted secrets, even for the workspace's owner.
    for guard in [
        "UPDATE environments SET production = true WHERE id = $1",
        "UPDATE environments SET production = false, restricted = true WHERE id = $1",
    ] {
        let mut c = f.pg.admin().await;
        query(guard).bind(a.env).execute(&mut c).await.unwrap();
        c.close().await.unwrap();
        for (tool, args) in [
            ("create_grant", give.clone()),
            ("create_binding", bind.clone()),
            (
                "create_mcp_server",
                with(
                    json!({"slug": "tools", "name": "Tools", "url": "https://mcp.example.com/mcp"}),
                ),
            ),
        ] {
            let (err, out) = alice.call(tool, args).await;
            assert!(err && out["error"]["status"] == 403, "{tool} {out}");
        }
    }

    let (_, users) = alice.call("list_users", json!({})).await;
    conforms(&schema("list_users"), &users, "list_users");
    assert_eq!(users["items"][0]["email"], "alice@example.com");
    let (_, servers) = alice.call("list_mcp_servers", json!({})).await;
    conforms(&schema("list_mcp_servers"), &servers, "list_mcp_servers");
    // No email leaves this server, so there is no link to pass on: nothing is made.
    let (err, out) = alice
        .call("create_invite", json!({"email": "new@example.com"}))
        .await;
    assert!(err && out["error"]["status"] == 409, "{out}");
    let count: i64 = {
        let mut c = f.pg.admin().await;
        let n = query_scalar("SELECT count(*) FROM invites")
            .fetch_one(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        n
    };
    assert_eq!(count, 0);
}

/// The app that may not touch a production secret may not take the production mark off first either.
#[tokio::test]
async fn mcp_an_app_never_unmarks_production() {
    let (_f, mut alice, _bob, a, _b) = two_people().await;
    let env = |extra: Value| {
        let mut v = json!({"project_id": a.project, "environment_id": a.env});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };
    // Not production yet: saying so changes nothing.
    let (err, out) = alice
        .call(
            "update_environment",
            env(json!({"name": "stage", "production": false})),
        )
        .await;
    assert!(!err && out["production"] == false, "{out}");
    let (err, out) = alice
        .call("update_environment", env(json!({"production": true})))
        .await;
    assert!(!err && out["production"] == true, "{out}");
    let (err, out) = alice
        .call(
            "update_environment",
            env(json!({"name": "live", "production": false})),
        )
        .await;
    assert!(err && out["error"]["status"] == 403, "{out}");
    let (err, out) = alice
        .call("update_environment", env(json!({"name": "live"})))
        .await;
    assert!(!err && out["production"] == true, "{out}");
    let give = env(json!({"secret_id": a.secret, "agent_id": a.agent}));
    let (err, out) = alice.call("create_grant", give).await;
    assert!(err && out["error"]["status"] == 403, "{out}");
}

#[tokio::test]
async fn mcp_a_server_follows_the_secrets_newest_version() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    let (err, out) = alice
        .call(
            "create_mcp_server",
            json!({"slug": "tools", "name": "Tools", "url": "https://mcp.example.com/mcp",
                   "project_id": a.project, "environment_id": a.env, "secret_id": a.secret}),
        )
        .await;
    assert!(!err, "{out}");
    let mut c = f.pg.admin().await;
    let version: Option<i32> =
        query_scalar("SELECT secret_version FROM mcp_servers WHERE secret_id = $1")
            .bind(a.secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    c.close().await.unwrap();
    assert_eq!(version, None);
}

#[tokio::test]
async fn a_users_own_token_is_refused_from_a_network_their_workspace_is_closed_to() {
    let closed = Arc::new(common::mcp::Closed::default());
    let f = start_closable(false, closed.clone()).await;
    let mut p = Person::connect_as(&f, "ada", Some("laptop")).await;
    let (refused, body) = p.call("list_projects", json!({})).await;
    assert!(!refused, "{body}");

    // The same session, once the workspace closes. The app is told why, not to sign in again.
    closed.0.store(true, Ordering::SeqCst);
    let (refused, body) = p.call("list_projects", json!({})).await;
    assert!(refused, "{body}");
    assert!(body.to_string().contains("network"), "{body}");
    let list = p.rpc("tools/list", json!({})).await;
    let why = list["error"]["message"].as_str().unwrap_or_default();
    assert!(why.contains("network"), "{list}");
}
