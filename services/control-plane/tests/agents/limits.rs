//! Limits, and calls that wait for a user's yes.

use super::*;

/// Agent data model v2, slice V5: limits on an agent and on one grant are validated, recorded and served to the
/// gateway with the grant (the agent's first, then the grant's); `null` takes them off.
#[tokio::test]
async fn limits_on_an_agent_and_a_grant_reach_the_gateway() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "limited").await;
    let r = f
        .grant(f.a.org, agent, json!({ "secret_id": f.a.secret }))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    assert!(r.body["limits"].is_null());
    let grant: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let put =
        async |uri: String, body: Value| call(&f.app, "PUT", &uri, Some(f.a.org), Some(body)).await;
    let agent_uri = format!("/v1/agents/{agent}/limits");
    let grant_uri = format!("/v1/agents/{agent}/grants/{grant}/limits");
    // What a build that decides on the server sees: the same grants, and whether rules apply.
    let relay_use = async |secret: Uuid| {
        let mut c = f.pg.admin().await;
        ls_control_plane::api::agent_reach::relay_use(
            &mut c,
            std::sync::Arc::new(ls_control_plane::project_access::OpenAccess),
            f.a.org,
            agent,
            secret,
        )
        .await
        .unwrap()
    };
    let used = relay_use(f.a.secret).await.expect("a grant");
    assert!(!used.limited);
    // An agent identity's grant ends by itself (GP-7).
    assert!(used.expires_at.is_some());
    assert_eq!(relay_use(f.b.secret).await, None);
    // A blocked agent keeps its grants and may use none of them.
    for (until, usable) in [("infinity", false), ("-infinity", true)] {
        let mut c = f.pg.admin().await;
        sql::query("UPDATE agents SET blocked_until = $2::timestamptz WHERE id = $1")
            .bind(agent)
            .bind(until)
            .execute(&mut c)
            .await
            .unwrap();
        assert_eq!(relay_use(f.a.secret).await.is_some(), usable);
    }
    let only_get = json!({"v": 1, "rules": [{"methods": ["GET"], "effect": "allow"}]});
    let approve_refunds = json!({"v": 1, "rules": [
        {"methods": ["POST"], "paths": ["/v1/refunds*"], "effect": "approve"},
        {"effect": "allow", "rate": {"max": 60, "per": "minute"}},
    ]});
    for bad in [
        json!({"limits": {"v": 2, "rules": []}}),
        json!({"limits": {"v": 1, "rules": [{"methods": ["TRACE"], "effect": "allow"}]}}),
        json!({"limits": {"v": 1, "rules": [{"paths": ["no-slash"], "effect": "allow"}]}}),
        json!({"limits": {"v": 1, "rules": [{"effect": "allow"}]}, "extra": 1}),
    ] {
        assert_problem(
            &put(agent_uri.clone(), bad).await,
            StatusCode::BAD_REQUEST,
            "validation",
        );
    }
    let r = put(agent_uri.clone(), json!({ "limits": only_get })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["limits"], only_get);
    assert!(relay_use(f.a.secret).await.unwrap().limited);
    let r = put(grant_uri.clone(), json!({ "limits": approve_refunds })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["limits"], approve_refunds);
    // An unknown grant is a 404.
    let r = put(
        format!("/v1/agents/{agent}/grants/{}/limits", Uuid::now_v7()),
        json!({ "limits": null }),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.raw);

    let lookup = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent}/grants"),
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", lookup.raw);
    assert_eq!(
        lookup.body["items"][0]["limits"],
        json!([only_get, approve_refunds])
    );

    // Taking the agent's limits off leaves the grant's.
    let r = put(agent_uri.clone(), json!({ "limits": null })).await;
    assert!(r.body["limits"].is_null(), "{}", r.raw);
    let lookup = internal(
        &f.app,
        &format!("/internal/v1/agents/{agent}/grants"),
        f.a.org,
        Some(SERVICE_TOKEN),
    )
    .await;
    assert_eq!(lookup.body["items"][0]["limits"], json!([approve_refunds]));
    assert!(relay_use(f.a.secret).await.unwrap().limited);
    // What opened is in the ledger, kind by kind; version 1 rules refuse all four.
    let opens = json!({"v": 2, "rules": [], "git": "approve_push", "databases": "allow", "cloud": "approve",
                       "mcp": "rules"});
    let r = put(agent_uri, json!({ "limits": opens })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let mut c = f.pg.admin().await;
    let said: Vec<Option<String>> = sql::query_scalar(
        "SELECT concat_ws(' ', attrs #>> '{limit_git,code}', attrs #>> '{limit_databases,code}', \
           attrs #>> '{limit_cloud,code}', attrs #>> '{limit_mcp,code}', attrs #>> '{reason,code}') \
         FROM audit_events WHERE org_id = $1 AND kind IN ('agent.limited', 'grant.limited') ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    let said: Vec<&str> = said.iter().map(|s| s.as_deref().unwrap_or("")).collect();
    assert_eq!(
        said,
        [
            "deny deny deny deny",
            "deny deny deny deny",
            "cleared",
            "approve_push allow approve rules"
        ]
    );
    let kinds: Vec<String> = sql::query_scalar(
        "SELECT kind FROM audit_events WHERE org_id = $1 AND kind IN ('agent.limited', 'grant.limited') ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert_eq!(
        kinds,
        [
            "agent.limited",
            "grant.limited",
            "agent.limited",
            "agent.limited"
        ]
    );
}

/// Agent data model v2, slice V6: a relay call a limits rule holds opens an approval (once, however often the agent
/// tries); a person lets that exact call through once, or every call the rule holds for a while, or refuses it for an
/// hour. Each ask and each decision is in the ledger.
#[tokio::test]
async fn a_held_relay_call_waits_for_a_persons_yes() {
    let f = Fixture::start().await;
    let (agent, _) = f.agent(f.a.org, "careful").await;
    let rule = "a".repeat(64);
    let post = async |path: &str, body: Value| -> Reply {
        let req = Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Bearer {SERVICE_TOKEN}"))
            .header("x-locksmith-org", f.a.org.to_string())
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        send(&f.app, req).await
    };
    let hold_with = async |payload: &str, secret: Uuid| -> Reply {
        post(
            "/internal/v1/gateway/relay-approvals",
            json!({"agent_id": agent, "secret_id": secret, "rule_sha256": rule,
                   "payload_sha256": payload, "target_sha256": "d".repeat(64),
                   "preview": {"method": "POST", "host": "api.stripe.com", "path": "/v1/refunds",
                               "query": {"text": "expand=all\nsig=[REDACTED]", "truncated": false,
                                         "redacted": true},
                               "headers": [{"name": "stripe-account", "text": "acct_12"}],
                               "headers_truncated": true,
                               "body": {"text": "{\n  \"amount\": 4200\n}", "bytes": 15,
                                        "truncated": false, "redacted": false}}}),
        )
        .await
    };
    let hold = async |payload: &str| -> Reply { hold_with(payload, f.a.secret).await };
    let outcome = |r: &Reply| r.body["outcome"].as_str().unwrap_or("").to_owned();
    let one = "1".repeat(64);
    let two = "2".repeat(64);

    // The first held call opens an approval; the same call again names it.
    let r = hold(&one).await;
    assert_eq!(
        (r.status, outcome(&r)),
        (StatusCode::OK, "waiting".into()),
        "{}",
        r.raw
    );
    let first = r.body["approval_id"].as_str().unwrap().to_owned();
    assert!(first.starts_with("apv_") || first.len() == 36, "{first}");
    assert_eq!(hold(&one).await.body["approval_id"], first.as_str());

    // People see it, with what the query, headers and body say.
    let list = call(
        &f.app,
        "GET",
        "/v1/agent-approvals?state=open",
        Some(f.a.org),
        None,
    )
    .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.raw);
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{}", list.raw);
    assert_eq!(items[0]["preview"]["path"], "/v1/refunds");
    assert_eq!(
        items[0]["preview"]["body"]["text"],
        "{\n  \"amount\": 4200\n}"
    );
    assert_eq!(
        items[0]["preview"]["query"]["text"],
        "expand=all\nsig=[REDACTED]"
    );
    assert_eq!(
        items[0]["preview"]["headers"],
        json!([{"name": "stripe-account", "text": "acct_12"}])
    );
    assert_eq!(items[0]["preview"]["headers_truncated"], true);
    assert_eq!(items[0]["agent_name"], "careful");
    // Only the column the database empties holds them.
    let stored: String =
        ls_control_plane::db::sql::query_scalar("SELECT preview::text FROM agent_approvals")
            .fetch_one(&mut f.pg.admin().await)
            .await
            .unwrap();
    assert!(
        !stored.contains("acct_12") && !stored.contains("expand"),
        "{stored}"
    );

    // Let that exact call through once.
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{first}/approve"),
        Some(f.a.org),
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        (r.body["state"].as_str(), r.body["approve_scope"].as_str()),
        (Some("approved"), Some("call"))
    );
    // What the call says goes the moment it is decided; the method, host and path stay.
    for gone in ["query", "headers", "headers_truncated", "body"] {
        assert!(r.body["preview"].get(gone).is_none(), "{gone}: {}", r.raw);
    }
    assert_eq!(r.body["preview"]["path"], "/v1/refunds");
    // The same call with another key is another approval (review of V6).
    let other_key: Uuid = {
        let r = call(
            &f.app,
            "POST",
            f.a.secret_uri.rsplit_once('/').unwrap().0,
            Some(f.a.org),
            Some(json!({"name": "OTHER_KEY"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        r.body["id"].as_str().unwrap().parse().unwrap()
    };
    let r = hold_with(&one, other_key).await;
    assert_eq!(outcome(&r), "waiting", "{}", r.raw);
    assert_ne!(r.body["approval_id"], first.as_str());
    // Deleting the key takes its open approval along, and the kept copy has no body.
    let secrets = f.a.secret_uri.rsplit_once('/').unwrap().0;
    let gone = call(
        &f.app,
        "DELETE",
        &format!("{secrets}/{other_key}"),
        Some(f.a.org),
        None,
    )
    .await;
    assert!(gone.status.is_success(), "{}", gone.raw);
    let kept: Vec<String> = ls_control_plane::db::sql::query_scalar(
        "SELECT row::text FROM deleted_rows WHERE table_name = 'agent_approvals'",
    )
    .fetch_all(&mut f.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].contains("request_body"), "{}", kept[0]);
    assert!(!kept[0].contains("4200"), "{}", kept[0]);
    assert!(!kept[0].contains("acct_12"), "{}", kept[0]);
    let r = hold(&one).await;
    assert_eq!(
        (outcome(&r), r.body["approval_id"].as_str()),
        ("pass".into(), Some(first.as_str()))
    );
    // A pass the gateway didn't use (the call failed before it was sent) comes back, once.
    let release = json!({"agent_id": agent, "approval_id": first});
    let r = post(
        "/internal/v1/gateway/relay-approvals/release",
        release.clone(),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    assert_eq!(outcome(&hold(&one).await), "pass");
    // Used up: the next one asks again.
    let r = hold(&one).await;
    assert_eq!(outcome(&r), "waiting");
    let second = r.body["approval_id"].as_str().unwrap().to_owned();
    assert_ne!(second, first);
    // Deciding twice is a conflict.
    let again = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{first}/deny"),
        Some(f.a.org),
        Some(json!({})),
    )
    .await;
    assert_problem(&again, StatusCode::CONFLICT, "conflict");

    // Refused: the same call is refused for a while without a new approval.
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{second}/deny"),
        Some(f.a.org),
        Some(json!({"note": "not today"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let r = hold(&one).await;
    assert_eq!(
        (outcome(&r), r.body["approval_id"].as_str()),
        ("denied".into(), Some(second.as_str()))
    );

    // Approving the rule lets every call it holds through, for its hours.
    let third = hold(&two).await.body["approval_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for bad in [
        json!({"scope": "rule", "hours": 25}),
        json!({"scope": "call", "hours": 2}),
    ] {
        assert_problem(
            &call(
                &f.app,
                "POST",
                &format!("/v1/agent-approvals/{third}/approve"),
                Some(f.a.org),
                Some(bad),
            )
            .await,
            StatusCode::BAD_REQUEST,
            "validation",
        );
    }
    let r = call(
        &f.app,
        "POST",
        &format!("/v1/agent-approvals/{third}/approve"),
        Some(f.a.org),
        Some(json!({"scope": "rule", "hours": 2})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(outcome(&hold(&two).await), "pass");
    assert_eq!(outcome(&hold(&"3".repeat(64)).await), "pass");

    let mut c = f.pg.admin().await;
    let kinds: Vec<String> = sql::query_scalar(
        "SELECT kind FROM audit_events WHERE org_id = $1 AND kind LIKE 'agent.approval%' ORDER BY seq",
    )
    .bind(f.a.org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    assert_eq!(
        kinds,
        [
            "agent.approval_requested",
            "agent.approval_decided",
            // The same call with the other key.
            "agent.approval_requested",
            "agent.approval_requested",
            "agent.approval_decided",
            "agent.approval_requested",
            "agent.approval_decided",
        ]
    );
}
