//! Tools that are switched off or on, and the audit of every call.

use super::*;

#[tokio::test]
async fn mcp_an_off_tool_is_hidden_and_refused_and_switches_are_per_org() {
    let (f, mut alice, mut bob, _a, _b) = two_people().await;
    let org_a = first_org(&f, "alice").await;
    let put = |org, tool: &'static str, enabled: bool| {
        let f = &f;
        async move {
            rest(
                f,
                "PUT",
                &format!("/v1/mcp/tools/hub/{tool}"),
                org,
                json!({ "enabled": enabled }),
            )
            .await
        }
    };
    put(org_a, "list_projects", false).await;
    let names: Vec<String> = alice
        .list_tools()
        .await
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(!names.iter().any(|n| n == "list_projects"), "{names:?}");
    let r = alice
        .rpc(
            "tools/call",
            json!({"name": "list_projects", "arguments": {}}),
        )
        .await;
    assert!(r["error"].is_object(), "off tool must be refused: {r}");
    // Another org keeps the default.
    let (err, _) = bob.call("list_projects", json!({})).await;
    assert!(!err);
    assert!(
        bob.list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "list_projects")
    );
    // Turning it back on lists and runs it again.
    put(org_a, "list_projects", true).await;
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    // A tool that changes things can be switched off for the whole workspace too.
    put(org_a, "revoke_grant", false).await;
    assert!(
        !alice
            .list_tools()
            .await
            .iter()
            .any(|t| t["name"] == "revoke_grant")
    );
}

#[tokio::test]
async fn mcp_initialize_records_the_client_and_never_unrevokes_it() {
    let f = start().await;
    let _first = Person::connect_as(&f, "alice", Some("client-abc")).await;
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let items = rows["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{rows}");
    assert_eq!(items[0]["client_id"], "client-abc");
    assert_eq!(items[0]["client_name"], "test");
    assert_eq!(items[0]["layer"], "hub");
    assert!(items[0]["revoked_at"].is_null());
    // A second initialize (a new session) is the same row.
    let _second = Person::connect_as(&f, "alice", Some("client-abc")).await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 1, "{rows}");
    // After a revoke, initializing again keeps the first revoke time.
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let revoked = rest(
        &f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    let third = Person::raw(&f, f.key.token_for("alice", true, Some("client-abc")));
    assert_eq!(third.init_status().await, StatusCode::UNAUTHORIZED);
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 1, "{rows}");
    assert_eq!(rows["items"][0]["revoked_at"], revoked["revoked_at"]);
    // A different client is a different row; a token without a client id records none.
    let _other = Person::connect_as(&f, "alice", Some("client-xyz")).await;
    let _none = Person::connect(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    assert_eq!(rows["items"].as_array().unwrap().len(), 2, "{rows}");
}

#[tokio::test]
async fn mcp_mutating_tools_work_only_when_switched_on_and_stay_in_the_callers_org() {
    let (f, mut alice, mut bob, a, _b) = two_people().await;
    for (who, org) in [
        ("alice", first_org(&f, "alice").await),
        ("bob", first_org(&f, "bob").await),
    ] {
        let _ = who;
        for tool in ["revoke_grant"] {
            rest(
                &f,
                "PUT",
                &format!("/v1/mcp/tools/hub/{tool}"),
                org,
                json!({"enabled": true}),
            )
            .await;
        }
    }
    // Another org's grant is the same 404 the console gives, and it survives the attempt.
    let (err, out) = bob.call("revoke_grant", json!({"grant_id": a.grant})).await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
    let (_, out) = alice
        .call("list_grants", json!({"agent_id": a.agent}))
        .await;
    assert_eq!(out["items"].as_array().unwrap().len(), 1);

    let grant = pid(&f, "agent_grants", a.grant).await;
    // The owner revokes it; the result matches the registered output schema.
    let (err, out) = alice.call("revoke_grant", json!({"grant_id": grant})).await;
    assert!(!err, "{out}");
    let tools = alice.list_tools().await;
    let schema =
        tools.iter().find(|t| t["name"] == "revoke_grant").unwrap()["outputSchema"].clone();
    conforms(&schema, &out, "revoke_grant");
    assert_eq!(out["grant_id"], grant);
    let (_, out) = alice
        .call("list_grants", json!({"agent_id": a.agent}))
        .await;
    assert!(out["items"].as_array().unwrap().is_empty());
    let (err, out) = alice
        .call("revoke_grant", json!({"grant_id": a.grant}))
        .await;
    assert!(err);
    assert_eq!(out["error"]["code"], "not-found");
}

/// `(kind, actor, target, outcome, attrs)` of every ledger row of `kind`, oldest first.
pub(super) async fn ledger(f: &Fixture, kind: &str) -> Vec<(String, String, String, String)> {
    let mut c = f.pg.admin().await;
    let rows: Vec<(String, String, String, String)> = sqlx_core::query_as::query_as(
        "SELECT actor, COALESCE(target, ''), outcome, attrs::text FROM audit_events \
         WHERE kind = $1 ORDER BY seq",
    )
    .bind(kind)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    rows
}

#[tokio::test]
async fn mcp_every_call_is_audited_denied_ones_too_and_arguments_are_never_recorded() {
    let f = start().await;
    let mut alice = Person::connect(&f, "alice").await;
    let canary = "ARG-CANARY-5e1d-do-not-record";

    // Allowed, off (the workspace switched revoke_grant off), unknown, bad arguments, and a failed read.
    let (err, _) = alice.call("list_projects", json!({})).await;
    assert!(!err);
    // The first call created the person and the org.
    let org = first_org(&f, "alice").await;
    rest(
        &f,
        "PUT",
        "/v1/mcp/tools/hub/revoke_grant",
        org,
        json!({"enabled": false}),
    )
    .await;
    for (tool, args) in [
        (
            "revoke_grant",
            json!({"grant_id": Uuid::nil(), "note": canary}),
        ),
        ("no_such_tool", json!({"password": canary})),
        ("list_grants", json!({"agent_id": canary})),
    ] {
        let r = alice
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        assert!(r["error"].is_object(), "{tool}: {r}");
    }
    let (err, _) = alice
        .call("list_grants", json!({"agent_id": Uuid::new_v4()}))
        .await;
    // An unknown agent lists nothing or 404s; either way it is a recorded call.
    let _ = err;

    let rows = ledger(&f, "mcp.call").await;
    let user = {
        let mut c = f.pg.admin().await;
        let id: Uuid = query_scalar("SELECT id FROM users WHERE subject = 'alice'")
            .fetch_one(&mut c)
            .await
            .unwrap();
        c.close().await.unwrap();
        format!("user:{id}")
    };
    assert_eq!(rows.len(), 5, "{rows:?}");
    for (actor, target, _, attrs) in &rows {
        assert_eq!(actor, &user);
        assert_eq!(target, &format!("org:{org}"));
        assert!(attrs.contains("hub"), "layer missing: {attrs}");
    }
    let has = |i: usize, outcome: &str, tool: &str, reason: Option<&str>| {
        let (_, _, o, attrs) = &rows[i];
        assert_eq!(o, outcome, "row {i}: {rows:?}");
        assert!(attrs.contains(tool), "row {i} tool {tool}: {attrs}");
        if let Some(r) = reason {
            assert!(attrs.contains(r), "row {i} reason {r}: {attrs}");
        }
    };
    has(0, "ok", "list_projects", None);
    // A denied call is recorded, with the typed reason.
    has(1, "denied", "revoke_grant", Some("tool_off"));
    has(2, "denied", "unknown", Some("unknown_tool"));
    has(3, "error", "list_grants", Some("invalid_arguments"));

    // Nothing the client sent (tool name of an unknown tool, argument names or values) is stored.
    let mut c = f.pg.admin().await;
    let all: String = query_scalar("SELECT string_agg(t::text, E'\n') FROM audit_events t")
        .fetch_one(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    for leaked in [canary, "no_such_tool", "password"] {
        assert!(!all.contains(leaked), "ledger contains {leaked}");
    }
}
