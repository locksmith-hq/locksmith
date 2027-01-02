//! Agents: their clients, sessions and refusals.

use super::*;

/// m1-remote-mcp task 4.2 (gateway half): the gateway records an agent as an MCP client on
/// `initialize`, the console lists and revokes it, and the gateway reads the revoked set. All of
/// it per org, service token only.
#[tokio::test]
async fn gateway_records_agent_mcp_clients_and_reads_the_revoked_ones() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("rev-a").await, f.org("rev-b").await);
    let auth = bearer(TOKEN);
    let agent_of = |org: Uuid, name: &'static str| {
        let app = f.app.clone();
        async move {
            let r = dev(&app, "POST", "/v1/agents", org, Some(json!({"name": name}))).await;
            assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
            r.body["agent"]["id"]
                .as_str()
                .unwrap()
                .parse::<Uuid>()
                .unwrap()
        }
    };
    let (one, two, theirs) = (
        agent_of(a, "one").await,
        agent_of(a, "two").await,
        agent_of(b, "theirs").await,
    );
    let upsert = |org: Option<Uuid>, auth: Option<&str>, body: Value| {
        let mut r = Request::builder()
            .method("POST")
            .uri("/internal/v1/mcp/agent-clients")
            .header("content-type", "application/json");
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        if let Some(o) = org {
            r = r.header("x-locksmith-org", o.to_string());
        }
        send(&f.app, r.body(Body::from(body.to_string())).unwrap())
    };
    let revoked = |org: Uuid| {
        send(
            &f.app,
            Request::builder()
                .method("GET")
                .uri("/internal/v1/mcp/revoked-agent-clients")
                .header("authorization", auth.clone())
                .header("x-locksmith-org", org.to_string())
                .body(Body::empty())
                .unwrap(),
        )
    };

    // Initialize records the agent (twice is one row); nothing is revoked yet.
    for _ in 0..2 {
        let r = upsert(
            Some(a),
            Some(&auth),
            json!({"agent_id": one, "client_name": "claude"}),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        assert_eq!(r.body, json!({"revoked": false}));
    }
    upsert(
        Some(a),
        Some(&auth),
        json!({"agent_id": two, "client_name": "x"}),
    )
    .await;
    let r = dev(&f.app, "GET", "/v1/mcp/clients", a, None).await;
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{}", r.raw);
    let row = items
        .iter()
        .find(|i| i["client_id"] == one.to_string())
        .unwrap();
    assert_eq!(row["layer"], "agent");
    assert_eq!(row["principal"], one.to_string());
    assert_eq!(row["client_name"], "claude");
    assert_eq!(revoked(a).await.body["items"], json!([]));

    // The console revokes agent one; only that agent is listed, and only in its org.
    let r = dev(
        &f.app,
        "POST",
        &format!("/v1/mcp/clients/{}/revoke", row["id"].as_str().unwrap()),
        a,
        Some(json!({})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(revoked(a).await.body["items"], json!([{"agent_id": one}]));
    assert_eq!(revoked(b).await.body["items"], json!([]));
    // A second initialize keeps it revoked and says so; the row is not recreated.
    let r = upsert(
        Some(a),
        Some(&auth),
        json!({"agent_id": one, "client_name": "again"}),
    )
    .await;
    assert_eq!(r.body, json!({"revoked": true}));
    let r = dev(&f.app, "GET", "/v1/mcp/clients", a, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 2);

    // Another org's agent is a 404 (like one that does not exist); no token, a wrong token and
    // unknown fields are refused.
    assert_eq!(
        upsert(
            Some(a),
            Some(&auth),
            json!({"agent_id": theirs, "client_name": "x"})
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        upsert(
            Some(a),
            Some(&auth),
            json!({"agent_id": Uuid::now_v7(), "client_name": "x"})
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        upsert(Some(a), None, json!({"agent_id": one, "client_name": "x"}))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        upsert(
            Some(a),
            Some(&bearer(WRONG)),
            json!({"agent_id": one, "client_name": "x"})
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        upsert(
            Some(a),
            Some(&auth),
            json!({"agent_id": one, "client_name": "x", "token": "t"})
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let no_token = send(
        &f.app,
        Request::builder()
            .method("GET")
            .uri("/internal/v1/mcp/revoked-agent-clients")
            .header("x-locksmith-org", a.to_string())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(no_token.status, StatusCode::UNAUTHORIZED);
}

/// T8 tasks 2.1 and 2.2: the gateway reports sessions (one per token while no call says its conversation,
/// opened once, then heartbeaten; a revoked one is never revived) and reads the org's pause flag and revoked token ids, org-scoped,
/// service token only, never echoing a token.
#[tokio::test]
async fn gateway_reports_agent_sessions_and_reads_pause_and_revoked_tokens() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("sess-a").await, f.org("sess-b").await);
    let auth = bearer(TOKEN);
    let agent = {
        let r = dev(
            &f.app,
            "POST",
            "/v1/agents",
            a,
            Some(json!({"name": "one"})),
        )
        .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        r.body["agent"]["id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap()
    };
    let report = |org: Uuid, auth: Option<&str>, body: Value| {
        let mut r = Request::builder()
            .method("POST")
            .uri("/internal/v1/agent-sessions")
            .header("content-type", "application/json")
            .header("x-locksmith-org", org.to_string());
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        send(&f.app, r.body(Body::from(body.to_string())).unwrap())
    };
    let access = |org: Uuid| {
        send(
            &f.app,
            Request::builder()
                .method("GET")
                .uri("/internal/v1/agent-access")
                .header("authorization", bearer(TOKEN))
                .header("x-locksmith-org", org.to_string())
                .body(Body::empty())
                .unwrap(),
        )
    };
    let rows = |org: Uuid| {
        let pg = &f.pg;
        async move {
            let mut c = pg.admin().await;
            let n: Vec<(Uuid, Vec<String>, bool)> = sqlx_core::query_as::query_as(
                "SELECT own_token, used, revoked_at IS NOT NULL FROM agent_sessions \
                 WHERE org_id = $1 ORDER BY started_at",
            )
            .bind(org)
            .fetch_all(&mut c)
            .await
            .unwrap();
            c.close().await.unwrap();
            n
        }
    };
    let (jti, other) = (Uuid::now_v7(), Uuid::now_v7());
    let item = |jti: Uuid, kind: &str| json!({"agent_id": agent, "token_jti": jti, "kind": kind, "slug": "agent"});

    // Opened once, then heartbeaten; another org's agent is skipped, not inserted.
    for _ in 0..2 {
        let r = report(
            a,
            Some(&auth),
            json!({"items": [item(jti, "mcp"), item(jti, "http")]}),
        )
        .await;
        assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    }
    let r = report(b, Some(&auth), json!({"items": [item(other, "mcp")]})).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.raw);
    // One session for the token, noting each use once.
    let opened = rows(a).await;
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_eq!(opened[0].1, ["mcp:agent", "http:agent"]);
    assert!(rows(b).await.is_empty());

    // Refusals: no token, unknown fields, labels that are not lowercase, too many items.
    assert_eq!(
        report(a, None, json!({"items": []})).await.status,
        StatusCode::UNAUTHORIZED
    );
    for bad in [
        json!({"items": [], "token": "t"}),
        json!({"items": [{"agent_id": agent, "token_jti": jti, "kind": "HTTP", "slug": "x"}]}),
        json!({"items": [{"agent_id": agent, "token_jti": jti, "kind": "http", "slug": "https://api.example"}]}),
        json!({"items": vec![item(jti, "http"); 201]}),
    ] {
        let r = report(a, Some(&auth), bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.raw);
        assert!(!r.raw.contains("api.example"));
    }

    // Nothing paused or revoked yet.
    let r = access(a).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        r.body,
        json!({"agents_paused": false, "revoked_jtis": [], "revoked_before": null, "blocked_agents": [], "removed_agents": [], "suspended_agents": [], "holds": []})
    );

    // A revoked session is listed by its jti and stays revoked across heartbeats; a pause shows.
    let mut c = f.pg.admin().await;
    sqlx_core::query::query("UPDATE agent_sessions SET revoked_at = now() WHERE org_id = $1")
        .bind(a)
        .execute(&mut c)
        .await
        .unwrap();
    // The owners' pause is the workspace's `admin.agents` hold.
    sqlx_core::query::query(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'admin.agents', ARRAY['agents'], 'Paused', 'service:control_plane')",
    )
    .bind(a)
    .execute(&mut c)
    .await
    .unwrap();
    // A block that is still running is listed; one that has ended is not.
    sqlx_core::query::query("UPDATE agents SET blocked_until = 'infinity' WHERE id = $1")
        .bind(agent)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    let r = report(a, Some(&auth), json!({"items": [item(jti, "mcp")]})).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(rows(a).await.iter().all(|(_, _, revoked)| *revoked));
    let r = access(a).await;
    assert_eq!(r.body["agents_paused"], true, "{}", r.raw);
    assert_eq!(r.body["revoked_jtis"], json!([jti.to_string()]));
    assert_eq!(r.body["blocked_agents"], json!([agent.to_string()]));
    assert_eq!(r.body["holds"][0]["key"], "admin.agents");
    let mut c = f.pg.admin().await;
    sqlx_core::query::query(
        "UPDATE agents SET blocked_until = now() - interval '1 second' WHERE id = $1",
    )
    .bind(agent)
    .execute(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    let r = access(a).await;
    assert_eq!(r.body["blocked_agents"], json!([]));
    let r = access(b).await;
    assert_eq!(
        r.body,
        json!({"agents_paused": false, "revoked_jtis": [], "revoked_before": null, "blocked_agents": [], "removed_agents": [], "suspended_agents": [], "holds": []})
    );
}

const AGENT_REFUSALS: &str = "/internal/v1/audit/agent-refusals";

/// `POST /internal/v1/audit/agent-refusals` with optional `Authorization` and `X-Locksmith-Org`.
async fn post_refusal(app: &Router, auth: Option<&str>, org: Option<Uuid>, body: &Value) -> Reply {
    let mut b = Request::builder()
        .method("POST")
        .uri(AGENT_REFUSALS)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    if let Some(o) = org {
        b = b.header("x-locksmith-org", o.to_string());
    }
    send(app, b.body(Body::from(body.to_string())).unwrap()).await
}

/// T8: a paused refusal needs the service token, and only the agent and a known reason pass;
/// anything else is `400` before any database access and never echoed.
#[tokio::test]
async fn agent_refusals_need_the_service_token_and_take_ids_and_a_reason_only() {
    let app = app::build(state(common::unreachable_db(), Some(TOKEN)));
    let org = Some(Uuid::now_v7());
    let body = json!({ "agent_id": Uuid::now_v7(), "reason": "agents_paused" });
    for auth in [None, Some(bearer(WRONG))] {
        let r = post_refusal(&app, auth.as_deref(), org, &body).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let auth = bearer(TOKEN);
    for bad in [
        json!({ "agent_id": Uuid::now_v7(), "reason": CANARY }),
        json!({ "agent_id": Uuid::now_v7(), "reason": "session_revoked" }),
        json!({ "agent_id": CANARY, "reason": "agents_paused" }),
        json!({ "agent_id": Uuid::now_v7(), "reason": "agents_paused", "host": CANARY }),
        json!({ "reason": "agents_paused" }),
    ] {
        let r = post_refusal(&app, Some(&auth), org, &bad).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
        assert!(!r.raw.contains(CANARY), "{}", r.raw);
    }
}

/// T8: each refused request while paused is one `agent.refused` event in the named org's chain,
/// the agent as actor and target, outcome `denied`, the reason code only.
#[tokio::test]
async fn agent_refusals_append_in_the_named_org_only() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("a").await, f.org("b").await);
    let agent = Uuid::now_v7();
    let body = json!({ "agent_id": agent, "reason": "agents_paused" });
    for _ in 0..2 {
        let r = post_refusal(&f.app, Some(&bearer(TOKEN)), Some(a), &body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    }
    let rows = f.records(a).await;
    let refused: Vec<_> = rows.iter().filter(|r| r.kind == "agent.refused").collect();
    assert_eq!(refused.len(), 2);
    for row in refused {
        assert_eq!(row.actor, format!("agent:{agent}"));
        assert_eq!(
            row.target.as_deref(),
            Some(format!("agent:{agent}").as_str())
        );
        assert_eq!(row.outcome, "denied");
        let attrs = row.attrs.as_ref().unwrap().to_json();
        assert_eq!(attrs, json!({ "reason": { "code": "agents_paused" } }));
    }
    assert_intact(&rows);
    assert!(
        f.records(b).await.iter().all(|r| r.kind != "agent.refused"),
        "the event lands only in the org named by the header"
    );
}

/// Session page: every gateway event that carries the agent token's `jti` is tagged with the
/// session it belongs to (opened by the event when the heartbeat has not come yet, the same row
/// the heartbeat then moves on), and `GET /v1/audit/events?session=` lists exactly those events.
/// The ledger and the API never carry the `jti`.
#[tokio::test]
async fn gateway_events_are_tagged_with_their_session_and_listed_by_it() {
    let f = Fixture::start().await;
    let a = f.org("session-events").await;
    let auth = bearer(TOKEN);
    let agent: Uuid = {
        let r = dev(&f.app, "POST", "/v1/agents", a, Some(json!({"name": "s"}))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        r.body["agent"]["id"].as_str().unwrap().parse().unwrap()
    };
    let (jti, other_jti, secret) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let post = |uri: &'static str, body: Value| {
        let auth = auth.clone();
        let app = f.app.clone();
        async move {
            let r = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .header("authorization", auth)
                    .header("x-locksmith-org", a.to_string())
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
            assert!(r.status.is_success(), "{uri}: {}", r.raw);
            r
        }
    };
    let with_jti = |mut v: Value, j: Uuid| {
        v["token_jti"] = json!(j);
        v
    };

    // The relay attempt comes before any heartbeat: it opens the session.
    let first = id(&post(EVENTS, with_jti(attempt(agent, secret), jti)).await);
    // The heartbeat for the same token lands on that row.
    let r = post(
        "/internal/v1/agent-sessions",
        json!({"items": [{"agent_id": agent, "token_jti": jti, "kind": "http", "slug": secret, "calls": 1}]}),
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let outcome = id(&post(
        EVENTS,
        json!({
            "kind": "relay.outcome", "outcome": "ok", "agent_id": agent, "secret_id": secret,
            "version": 1, "method": "GET", "host": "api.example.com", "status": 200,
            "attempt_id": first, "token_jti": jti,
        }),
    )
    .await);
    // The same token on the agent MCP endpoint is the same session; another token is another.
    let mcp = id(&post(
        "/internal/v1/mcp/agent-calls",
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "ok", "token_jti": jti}),
    )
    .await);
    let other = id(&post(EVENTS, with_jti(attempt(agent, secret), other_jti)).await);
    // No jti (an older gateway, or a short-lived credential): nothing is tagged or opened.
    let bare = id(&post(EVENTS, attempt(agent, secret)).await);
    // A refusal before the call was read says nothing about a live session.
    let refused = id(&post(
        "/internal/v1/audit/agent-refusals",
        json!({"agent_id": agent, "reason": "agents_paused", "token_jti": other_jti}),
    )
    .await);

    let sessions: Vec<(Uuid, Uuid, Vec<String>, i64)> = {
        let mut c = f.pg.admin().await;
        sqlx_core::query_as::query_as(
            "SELECT id, own_token, used, calls FROM agent_sessions WHERE org_id = $1 \
             ORDER BY started_at, id",
        )
        .bind(a)
        .fetch_all(&mut c)
        .await
        .unwrap()
    };
    assert_eq!(sessions.len(), 2, "{sessions:?}");
    let find = |j: Uuid| {
        sessions
            .iter()
            .find(|s| s.1 == j)
            .unwrap_or_else(|| panic!("session of {j}"))
    };
    let http = find(jti);
    assert_eq!(
        (http.2.clone(), http.3),
        (vec![format!("http:{secret}"), "mcp:agent".to_owned()], 1)
    );
    let (http, mcp_session, other_session) = (http.0, http.0, find(other_jti).0);

    let tagged = |e: Uuid| {
        let rows = f.records(a);
        async move {
            let rows = rows.await;
            let row = rows.iter().find(|r| r.id == e).unwrap();
            row.attrs.as_ref().unwrap().to_json()["session_id"]["id"]
                .as_str()
                .map(|s| s.parse::<Uuid>().unwrap())
        }
    };
    assert_eq!(tagged(first).await, Some(http));
    assert_eq!(tagged(outcome).await, Some(http));
    assert_eq!(tagged(mcp).await, Some(mcp_session));
    assert_eq!(tagged(other).await, Some(other_session));
    assert_eq!(tagged(refused).await, None);
    assert_eq!(tagged(bare).await, None);
    assert_intact(&f.records(a).await);

    // The session page: its header, and exactly its events, newest first. The API names both by public id.
    let http_p = public_id(&f.pg, "agent_sessions", http).await;
    let r = dev(
        &f.app,
        "GET",
        &format!("/v1/agent-sessions/{http_p}"),
        a,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    // The secret is a made-up id that names no row.
    assert_eq!(
        r.body["used"],
        json!([{"kind": "http", "slug": "unknown"}, {"kind": "mcp", "slug": "agent"}])
    );
    let r = dev(
        &f.app,
        "GET",
        &format!("/v1/audit/events?session={http_p}"),
        a,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    let mut listed: Vec<Uuid> = Vec::new();
    for e in r.body["items"].as_array().unwrap() {
        assert!(e["id"].as_str().unwrap().starts_with("evt_"));
        assert_eq!(e["attrs"]["session_id"]["id"], json!(http_p));
        listed.push(f.pg.internal_id(e["id"].as_str().unwrap()).await);
    }
    assert_eq!(listed, vec![mcp, outcome, first]);
    for j in [jti, other_jti] {
        assert!(
            !r.raw.contains(&j.to_string()),
            "a token id reached the API"
        );
    }
    // A session that names no row has no events.
    let gone = format!("{}0", &http_p[..http_p.len() - 1]);
    let gone = if gone == http_p {
        format!("{}1", &http_p[..http_p.len() - 1])
    } else {
        gone
    };
    let r = dev(
        &f.app,
        "GET",
        &format!("/v1/audit/events?session={gone}"),
        a,
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body["items"], json!([]));
    let r = dev(
        &f.app,
        "GET",
        "/v1/audit/events?session=not-a-uuid",
        a,
        None,
    )
    .await;
    assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
}
