//! What the gateway may append, and the chain it makes.

use super::*;

/// No token, a wrong token, a token without an org, and no configured token are all `401`
/// before any database access (the pool here never connects).
#[tokio::test]
async fn missing_or_wrong_service_token_is_401() {
    let app = app::build(state(common::unreachable_db(), Some(TOKEN)));
    let org = Some(Uuid::now_v7());
    let body = attempt(Uuid::now_v7(), Uuid::now_v7());

    for auth in [
        None,
        Some(bearer(WRONG)),
        Some(TOKEN.to_owned()),
        Some(format!("Basic {TOKEN}")),
        Some("Bearer ".to_owned()),
    ] {
        let r = post_event(&app, auth.as_deref(), org, &body).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let r = post_event(&app, Some(&bearer(TOKEN)), None, &body).await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    // The dev org header does not open the internal route.
    let r = send(
        &app,
        Request::builder()
            .method("POST")
            .uri(EVENTS)
            .header("content-type", "application/json")
            .header("x-locksmith-dev-org", Uuid::now_v7().to_string())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");

    // Fail closed: with no token configured, every token is refused.
    let closed = app::build(state(common::unreachable_db(), None));
    for auth in [None, Some(bearer(TOKEN))] {
        let r = post_event(&closed, auth.as_deref(), org, &body).await;
        assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

/// Bodies outside the allow-list are `400` before any database access, and the problem never
/// echoes the value: free-form strings, a host with a port, path or query, unknown kinds,
/// outcomes or methods, and an outcome that does not fit the kind.
#[tokio::test]
async fn non_allow_listed_bodies_are_400() {
    let app = app::build(state(common::unreachable_db(), Some(TOKEN)));
    let auth = bearer(TOKEN);
    let org = Some(Uuid::now_v7());
    let base = attempt(Uuid::now_v7(), Uuid::now_v7());
    let with = |k: &str, v: Value| {
        let mut b = base.clone();
        b[k] = v;
        b
    };
    for bad in [
        with("url", json!(format!("https://api.example.com/?k={CANARY}"))),
        with("path", json!(format!("/v1/{CANARY}"))),
        with("header", json!(CANARY)),
        with("request_id", json!(CANARY)),
        with("host", json!(CANARY)),
        with("host", json!("api.example.com:443")),
        with("host", json!("api.example.com/v1")),
        with("host", json!(format!("api.example.com?token={CANARY}"))),
        with("kind", json!(CANARY)),
        with("kind", json!("agent.created")),
        with("outcome", json!(CANARY)),
        with("outcome", json!("ok")),
        with("method", json!(CANARY)),
        with("method", json!("CONNECT")),
        with("agent_id", json!(CANARY)),
        with("version", json!(0)),
        with("status", json!(42)),
        // `refused_by` is a closed set, and only on the `denied` of a relayed call or a push.
        json!({"kind": "relay.denied", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "refused_by": CANARY}),
        json!({"kind": "relay.denied", "outcome": "no_grant", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "refused_by": "rate_limited"}),
        json!({"kind": "git.denied", "outcome": "no_grant", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "refused_by": "approval_required"}),
        json!({"kind": "aws.credentials.denied", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "refused_by": "approval_required"}),
        // `network` is a closed set, and only with a host.
        with("network", json!(CANARY)),
        with("network", json!("public")),
        json!({"kind": "relay.attempt", "outcome": "pending", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "network": "internal"}),
        json!({"kind": "aws.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1", "duration_secs": 900, "network": "internal"}),
        json!({"kind": "relay.outcome", "outcome": "pending", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "relay.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "relay.attempt", "outcome": "pending", "agent_id": Uuid::now_v7()}),
        // Git events: one per call, never pending, and a denial only as `git.denied`.
        json!({"kind": "git.fetch", "outcome": "pending", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "git.push", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "git.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        // AWS events (D2): region and duration only, issued only as `ok`.
        json!({"kind": "aws.credentials.issued", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1", "duration_secs": 900}),
        json!({"kind": "aws.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1"}),
        json!({"kind": "aws.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": CANARY, "duration_secs": 900}),
        json!({"kind": "aws.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1", "duration_secs": 7200}),
        json!({"kind": "aws.credentials.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1"}),
        json!({"kind": "aws.credentials.denied", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1", "host": "sts.amazonaws.com"}),
        json!({"kind": "relay.denied", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1"}),
        // Google Cloud events: a duration, and no region.
        json!({"kind": "gcp.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "gcp.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "duration_secs": 0}),
        json!({"kind": "gcp.credentials.issued", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "duration_secs": 900}),
        json!({"kind": "gcp.credentials.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "region": "us-east-1", "duration_secs": 900}),
        json!({"kind": "gcp.credentials.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "gcp.credentials.denied", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "host": "sts.googleapis.com"}),
        // SSH logins: signed only as `ok`, always with the server, and nothing of an HTTP call.
        json!({"kind": "ssh.login.signed", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "host": "web-1.example.com"}),
        json!({"kind": "ssh.login.signed", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "ssh.login.signed", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "host": "web-1.example.com", "method": "GET"}),
        json!({"kind": "ssh.login.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "host": "web-1.example.com"}),
        json!({"kind": "ssh.login.denied", "outcome": "no_grant", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "host": "web-1.example.com", "refused_by": "host_key_mismatch"}),
        // Postgres refusals (D3): only denial outcomes.
        json!({"kind": "db.session.denied", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "db.session.denied", "outcome": "pending", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "db.session.denied", "outcome": "upstream_timeout", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        // Session events (D3): outcome `ok` only; `reason` only on the closing event.
        json!({"kind": "db.session.opened", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "db.session.opened", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "reason": "revoked"}),
        json!({"kind": "db.session.opened", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "bytes_in": 1}),
        json!({"kind": "db.session.closed", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        json!({"kind": "db.session.closed", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "reason": "query text"}),
        // An outcome must name its attempt (the idempotency key).
        json!({"kind": "relay.outcome", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7()}),
        // A short-lived credential issue: outcome `ok`, its id and expiry, no upstream fields,
        // and no field for the credential itself.
        json!({"kind": "credential.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "expires_at": 1}),
        json!({"kind": "credential.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "credential_id": Uuid::now_v7()}),
        json!({"kind": "credential.issued", "outcome": "denied", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "credential_id": Uuid::now_v7(), "expires_at": 1}),
        json!({"kind": "credential.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "credential_id": Uuid::now_v7(), "expires_at": 1, "host": "api.example.com"}),
        json!({"kind": "credential.issued", "outcome": "ok", "agent_id": Uuid::now_v7(), "secret_id": Uuid::now_v7(), "credential_id": Uuid::now_v7(), "expires_at": 1, "credential": CANARY}),
        with("credential_id", json!(Uuid::now_v7())),
        with("expires_at", json!(1)),
    ] {
        let r = post_event(&app, Some(&auth), org, &bad).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
}

/// Git events (D1): `git.fetch`, `git.push` and `git.denied` append to the chain with their own
/// kinds, and carry the host, port and status but no attempt.
#[tokio::test]
async fn git_events_append_to_the_chain() {
    let f = Fixture::start().await;
    let org = f.org("git").await;
    let auth = bearer(TOKEN);
    let (agent, secret) = (Uuid::now_v7(), Uuid::now_v7());
    let base = |kind: &str, outcome: &str| {
        json!({
            "kind": kind, "outcome": outcome, "agent_id": agent, "secret_id": secret,
            "version": 1, "method": "POST", "host": "github.com", "status": 200,
        })
    };
    for (n, (kind, outcome)) in [
        ("git.fetch", "ok"),
        ("git.push", "upstream_timeout"),
        ("git.denied", "denied"),
        ("db.session.denied", "no_grant"),
        ("db.session.denied", "decrypt_failed"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = post_event(&f.app, Some(&auth), Some(org), &base(kind, outcome)).await;
        assert_eq!(
            (r.status, r.body["seq"].as_u64()),
            (StatusCode::CREATED, Some(n as u64 + 1))
        );
    }
    let rows = f.records(org).await;
    assert_intact(&rows);
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("git.fetch", "ok"),
            ("git.push", "upstream_timeout"),
            ("git.denied", "denied"),
            ("db.session.denied", "no_grant"),
            ("db.session.denied", "decrypt_failed")
        ]
    );
}

/// Credential events of a cloud: `aws.credentials.*` append with the region, `gcp.credentials.*` without one, both with
/// the duration as an attribute and the binding's secret as the target.
#[tokio::test]
async fn cloud_credential_events_append_to_the_chain() {
    let f = Fixture::start().await;
    let org = f.org("aws").await;
    let auth = bearer(TOKEN);
    let (agent, secret) = (Uuid::now_v7(), Uuid::now_v7());
    for (n, ev) in [
        json!({"kind": "aws.credentials.issued", "outcome": "ok", "agent_id": agent,
               "secret_id": secret, "region": "eu-west-2", "duration_secs": 900}),
        json!({"kind": "aws.credentials.denied", "outcome": "no_grant", "agent_id": agent,
               "secret_id": secret, "region": "eu-west-2"}),
        json!({"kind": "aws.credentials.denied", "outcome": "upstream_error", "agent_id": agent,
               "secret_id": secret, "region": "eu-west-2", "duration_secs": 1800}),
        json!({"kind": "gcp.credentials.issued", "outcome": "ok", "agent_id": agent,
               "secret_id": secret, "duration_secs": 300}),
        json!({"kind": "gcp.credentials.denied", "outcome": "no_grant", "agent_id": agent,
               "secret_id": secret}),
    ]
    .iter()
    .enumerate()
    {
        let r = post_event(&f.app, Some(&auth), Some(org), ev).await;
        assert_eq!(
            (r.status, r.body["seq"].as_u64()),
            (StatusCode::CREATED, Some(n as u64 + 1))
        );
    }
    let rows = f.records(org).await;
    assert_intact(&rows);
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("aws.credentials.issued", "ok"),
            ("aws.credentials.denied", "no_grant"),
            ("aws.credentials.denied", "upstream_error"),
            ("gcp.credentials.issued", "ok"),
            ("gcp.credentials.denied", "no_grant")
        ]
    );
    let attrs = rows[0].attrs.as_ref().unwrap().to_json();
    assert_eq!(
        attrs,
        json!({"duration_secs": {"int": 900}, "region": {"host": "eu-west-2"}})
    );
    let google = rows[3].attrs.as_ref().unwrap().to_json();
    assert_eq!(google, json!({"duration_secs": {"int": 300}}));
    assert_eq!(
        rows[0].target.as_deref(),
        Some(format!("secret:{secret}").as_str())
    );
}

/// Session events (D3): `db.session.opened` then `db.session.closed` with reason, duration and
/// byte counts, linked by `attempt_id`.
#[tokio::test]
async fn db_session_events_append_to_the_chain() {
    let f = Fixture::start().await;
    let org = f.org("dbsession").await;
    let auth = bearer(TOKEN);
    let (agent, secret) = (Uuid::now_v7(), Uuid::now_v7());
    let opened = post_event(
        &f.app,
        Some(&auth),
        Some(org),
        &json!({"kind": "db.session.opened", "outcome": "ok", "agent_id": agent,
                "secret_id": secret, "version": 1, "host": "db.internal", "port": 5432}),
    )
    .await;
    assert_eq!(opened.status, StatusCode::CREATED);
    let closed = post_event(
        &f.app,
        Some(&auth),
        Some(org),
        &json!({"kind": "db.session.closed", "outcome": "ok", "agent_id": agent,
                "secret_id": secret, "version": 1, "host": "db.internal", "port": 5432,
                "attempt_id": opened.body["id"], "reason": "revoked",
                "duration_ms": 1234, "bytes_in": 10, "bytes_out": 2048}),
    )
    .await;
    assert_eq!(closed.status, StatusCode::CREATED);
    let rows = f.records(org).await;
    assert_intact(&rows);
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    assert_eq!(
        seen,
        [("db.session.opened", "ok"), ("db.session.closed", "ok")]
    );
}

/// m1-remote-mcp task 3.3: `credential.issued` appends with the credential's id and expiry as
/// attributes, actor the agent and target the secret.
#[tokio::test]
async fn credential_issued_appends_to_the_chain() {
    let f = Fixture::start().await;
    let org = f.org("short-lived").await;
    let auth = bearer(TOKEN);
    let (agent, secret, credential) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let body = json!({
        "kind": "credential.issued", "outcome": "ok", "agent_id": agent, "secret_id": secret,
        "version": 1, "credential_id": credential, "expires_at": 1_900_000_000_i64,
    });
    let r = post_event(&f.app, Some(&auth), Some(org), &body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let rows = f.records(org).await;
    assert_intact(&rows);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].kind.as_str(), rows[0].outcome.as_str()),
        ("credential.issued", "ok")
    );
    let text = f.ledger_text().await;
    assert!(text.contains(&credential.to_string()), "{text}");
    assert!(text.contains("1900000000"), "{text}");
}

/// m1-remote-mcp task 3.4: the gateway reads the org's agent-tool overrides (only its own org's,
/// and only the agent layer), and appends one `mcp.call` per agent MCP call.
#[tokio::test]
async fn gateway_reads_agent_tool_settings_and_appends_mcp_calls() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("tools-a").await, f.org("tools-b").await);
    let auth = bearer(TOKEN);
    // Overrides set in the console: one agent tool on, one hub tool (never returned here).
    for (uri, on) in [
        ("/v1/mcp/tools/agent/issue_short_lived_credential", true),
        ("/v1/mcp/tools/agent/list_my_keys", false),
        ("/v1/mcp/tools/hub/revoke_grant", true),
    ] {
        let r = dev(&f.app, "PUT", uri, a, Some(json!({"enabled": on}))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    }
    let get = |org: Option<Uuid>, auth: Option<&str>| {
        let mut b = Request::builder()
            .method("GET")
            .uri("/internal/v1/mcp/agent-tool-settings");
        if let Some(a) = auth {
            b = b.header("authorization", a);
        }
        if let Some(o) = org {
            b = b.header("x-locksmith-org", o.to_string());
        }
        send(&f.app, b.body(Body::empty()).unwrap())
    };
    let r = get(Some(a), Some(&auth)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(
        r.body["items"],
        json!([
            {"tool": "issue_short_lived_credential", "enabled": true},
            {"tool": "list_my_keys", "enabled": false},
        ])
    );
    assert_eq!(get(Some(b), Some(&auth)).await.body["items"], json!([]));
    assert_eq!(get(Some(a), None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(Some(a), Some(&bearer(WRONG))).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Calls: a registry name is recorded as is, anything else as `unknown`.
    let agent = Uuid::now_v7();
    let call = |body: Value| {
        let req = Request::builder()
            .method("POST")
            .uri("/internal/v1/mcp/agent-calls")
            .header("content-type", "application/json")
            .header("authorization", auth.clone())
            .header("x-locksmith-org", a.to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        send(&f.app, req)
    };
    for body in [
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "ok"}),
        json!({"agent_id": agent, "tool": "issue_short_lived_credential", "outcome": "denied", "reason": "tool_off"}),
        json!({"agent_id": agent, "tool": "SECRET sk_live_abc", "outcome": "denied", "reason": "tool_off"}),
    ] {
        assert_eq!(call(body).await.status, StatusCode::CREATED);
    }
    for bad in [
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "ok", "reason": "tool_off"}),
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "denied"}),
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "ok", "arguments": {"x": 1}}),
        json!({"agent_id": agent, "tool": "list_my_keys", "outcome": "ok", "reason": "free text"}),
    ] {
        assert_eq!(call(bad).await.status, StatusCode::BAD_REQUEST);
    }
    let rows = f.records(a).await;
    assert_intact(&rows);
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    assert_eq!(
        seen,
        [
            ("mcp.call", "ok"),
            ("mcp.call", "denied"),
            ("mcp.call", "denied")
        ]
    );
    let text = f.ledger_text().await;
    assert!(text.contains("issue_short_lived_credential"), "{text}");
    assert!(text.contains("unknown"), "{text}");
    assert!(
        !text.contains("sk_live_abc"),
        "client text reached the ledger"
    );
}

/// m2-mcp-gateway task 4.1: `POST /internal/v1/mcp/upstream-calls` appends `mcp.upstream_call`
/// (`pending`, or `denied` alone for a refusal) and `mcp.upstream_outcome` (`ok` or `error`),
/// the outcome idempotent on `attempt_id`. Tool names are recorded only when they pass the MCP
/// rule, every reason is a closed code, nothing else is accepted, and the chain verifies.
#[tokio::test]
async fn upstream_calls_append_pairs_denials_and_idempotent_outcomes() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("upstream-a").await, f.org("upstream-b").await);
    let auth = bearer(TOKEN);
    let agent = Uuid::now_v7();
    let post = |org: Option<Uuid>, auth: Option<String>, body: Value| {
        let mut r = Request::builder()
            .method("POST")
            .uri("/internal/v1/mcp/upstream-calls")
            .header("content-type", "application/json");
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        if let Some(o) = org {
            r = r.header("x-locksmith-org", o.to_string());
        }
        send(&f.app, r.body(Body::from(body.to_string())).unwrap())
    };
    let call = |body: Value| post(Some(a), Some(auth.clone()), body);
    let pending = |tool: &str| {
        json!({"phase": "call", "agent_id": agent, "upstream": "github", "tool": tool,
            "decision": "allow", "outcome": "pending"})
    };

    // Auth first: no token, a wrong token, no org.
    let body = pending("list_issues");
    assert_eq!(
        post(Some(a), None, body.clone()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(Some(a), Some(bearer(WRONG)), body.clone())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        post(None, Some(auth.clone()), body)
            .await
            .status
            .is_client_error()
    );

    // An allowed call: pending, then its outcome; a resend is the stored event, a different
    // outcome for the same attempt is a 409.
    let p = call(pending("list_issues")).await;
    assert_eq!(p.status, StatusCode::CREATED, "{}", p.raw);
    let outcome = json!({"phase": "outcome", "agent_id": agent, "upstream": "github",
        "tool": "list_issues", "decision": "allow", "outcome": "ok", "attempt_id": id(&p)});
    let first = call(outcome.clone()).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.raw);
    let again = call(outcome.clone()).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.raw);
    assert_eq!(again.body, first.body, "the stored event, not a new one");
    let mut other = outcome.clone();
    other["outcome"] = json!("error");
    other["reason"] = json!("upstream_error");
    assert_problem(&call(other).await, StatusCode::CONFLICT, "conflict");

    // A second call whose outcome is an error; every failure reason is accepted.
    let p2 = call(pending("create_issue")).await;
    assert_eq!(p2.status, StatusCode::CREATED, "{}", p2.raw);
    let fail = |reason: &str, attempt: Uuid| {
        json!({"phase": "outcome", "agent_id": agent, "upstream": "github",
            "tool": "create_issue", "decision": "allow", "outcome": "error",
            "reason": reason, "attempt_id": attempt})
    };
    let r = call(fail("upstream_timeout", id(&p2))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    // The other failure reasons, each on its own attempt.
    for reason in [
        "denied",
        "denied_address",
        "upstream_unreachable",
        "secret_unavailable",
        "secret_unusable",
        "secret_too_short",
        "upstream_error",
        "upstream_unsupported",
        "redaction_failed",
        "internal",
    ] {
        let p = call(pending("create_issue")).await;
        let r = call(fail(reason, id(&p))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{reason}: {}", r.raw);
    }

    // Refusals: one denied call event each, the reason a refusal reason. A tool name outside the
    // MCP rule is recorded as `unknown`, never as sent.
    let denied = |tool: &str, decision: &str, reason: &str| {
        json!({"phase": "call", "agent_id": agent, "upstream": "github", "tool": tool,
            "decision": decision, "outcome": "denied", "reason": reason})
    };
    for body in [
        denied("delete_repository", "deny", "deny"),
        denied("create_issue", "hold", "hold"),
        denied("secret_admin", "hide", "hide"),
        denied("unknown", "hide", "unknown_tool"),
        denied("bad name CANARY_tool_text", "hide", "unknown_tool"),
        denied("unknown", "hide", "policy_unavailable"),
        denied("unknown", "hide", "catalogue_unavailable"),
    ] {
        let r = call(body.clone()).await;
        assert_eq!(r.status, StatusCode::CREATED, "{body}: {}", r.raw);
    }

    // Everything else is a 400: unknown fields, a name or code outside the closed sets, and
    // fields that do not fit together (phase, outcome, decision, reason, attempt).
    let mut with_args = pending("list_issues");
    with_args["arguments"] = json!({"q": CANARY});
    let mut with_result = outcome.clone();
    with_result["result"] = json!(CANARY);
    let mut bad_upstream = pending("list_issues");
    bad_upstream["upstream"] = json!("Git Hub");
    let mut long_upstream = pending("list_issues");
    long_upstream["upstream"] = json!("a".repeat(33));
    let mut empty_upstream = pending("list_issues");
    empty_upstream["upstream"] = json!("");
    let mut free_reason = denied("create_issue", "hold", "hold");
    free_reason["reason"] = json!(CANARY);
    let mut pending_reason = pending("list_issues");
    pending_reason["reason"] = json!("hide");
    let mut pending_attempt = pending("list_issues");
    pending_attempt["attempt_id"] = json!(Uuid::now_v7());
    let mut pending_deny = pending("list_issues");
    pending_deny["decision"] = json!("deny");
    let mut no_attempt = outcome.clone();
    no_attempt.as_object_mut().unwrap().remove("attempt_id");
    let mut ok_reason = outcome.clone();
    ok_reason["reason"] = json!("upstream_error");
    let mut ok_deny = outcome.clone();
    ok_deny["decision"] = json!("deny");
    let mut error_no_reason = fail("internal", id(&p));
    error_no_reason.as_object_mut().unwrap().remove("reason");
    let mut error_refusal_reason = fail("hide", id(&p));
    error_refusal_reason["decision"] = json!("allow");
    let mut denied_allow = denied("create_issue", "allow", "hold");
    denied_allow["decision"] = json!("allow");
    let mut denied_attempt = denied("create_issue", "hold", "hold");
    denied_attempt["attempt_id"] = json!(id(&p));
    let mut call_ok = pending("list_issues");
    call_ok["outcome"] = json!("ok");
    let mut outcome_denied = outcome.clone();
    outcome_denied["outcome"] = json!("denied");
    outcome_denied["reason"] = json!("deny");
    for (what, bad) in [
        ("arguments field", with_args),
        ("result field", with_result),
        ("upstream with a space and capitals", bad_upstream),
        ("upstream over 32 characters", long_upstream),
        ("empty upstream", empty_upstream),
        ("free-text reason", free_reason),
        ("reason on pending", pending_reason),
        ("attempt on a call", pending_attempt),
        ("pending with a deny decision", pending_deny),
        ("outcome without attempt", no_attempt),
        ("ok with a reason", ok_reason),
        ("outcome with a deny decision", ok_deny),
        ("error without a reason", error_no_reason),
        ("error with a refusal reason", error_refusal_reason),
        ("denied with decision allow", denied_allow),
        ("denied call with an attempt", denied_attempt),
        (
            "denied reason hold with decision deny",
            denied("x", "deny", "hold"),
        ),
        ("call phase with ok", call_ok),
        ("outcome phase with denied", outcome_denied),
        ("denied without a reason", {
            let mut d = denied("x", "deny", "deny");
            d.as_object_mut().unwrap().remove("reason");
            d
        }),
        (
            "unknown phase",
            json!({"phase": "x", "agent_id": agent, "upstream": "github",
            "tool": "t", "decision": "allow", "outcome": "pending"}),
        ),
    ] {
        let r = call(bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{what}: {}", r.raw);
    }

    // The ledger: the pairs, the denials, nothing from the 400s, the org's own chain only.
    let rows = f.records(a).await;
    assert_intact(&rows);
    let seen: Vec<_> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str()))
        .collect();
    let mut expected = vec![
        ("mcp.upstream_call", "pending"),
        ("mcp.upstream_outcome", "ok"),
        ("mcp.upstream_call", "pending"),
        ("mcp.upstream_outcome", "error"),
    ];
    for _ in 0..10 {
        expected.push(("mcp.upstream_call", "pending"));
        expected.push(("mcp.upstream_outcome", "error"));
    }
    expected.extend([("mcp.upstream_call", "denied"); 7]);
    assert_eq!(seen, expected);
    assert!(f.records(b).await.is_empty());
    let attr_of = |r: &Record, key: &str| -> Option<String> {
        r.attrs
            .as_ref()?
            .entries()
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, _, v)| v.clone())
    };
    assert_eq!(attr_of(&rows[0], "tool").as_deref(), Some("list_issues"));
    assert_eq!(attr_of(&rows[0], "upstream").as_deref(), Some("github"));
    assert_eq!(attr_of(&rows[0], "decision").as_deref(), Some("allow"));
    assert_eq!(
        attr_of(&rows[1], "attempt_id"),
        Some(rows[0].id.to_string())
    );
    assert_eq!(rows[1].actor, format!("agent:{agent}"));
    let last = &rows[rows.len() - 3];
    assert_eq!(
        attr_of(last, "tool").as_deref(),
        Some("unknown"),
        "{last:?}"
    );
    let text = f.ledger_text().await;
    for needle in [CANARY, "CANARY_tool_text", "bad name"] {
        assert!(!text.contains(needle), "{needle} reached the ledger");
    }

    // Backstop: a direct append of a second `mcp.upstream_outcome` for the first attempt is
    // refused by the unique index of migration 0016, and the chain is unchanged.
    let event = ls_audit::Event {
        kind: ls_audit::kind::MCP_UPSTREAM_OUTCOME,
        actor: ls_audit::Actor::Agent(agent),
        target: Some(ls_audit::Target::Org(a)),
        outcome: ls_audit::outcome::OK,
        attrs: ls_audit::Attrs::new().id(ls_audit::attr::ATTEMPT_ID, id(&p)),
    };
    let mut c = PgConnection::connect_with(&f.pg.app()).await.unwrap();
    let mut tx = c.begin().await.unwrap();
    ls_audit::pg::bind_org(&mut tx, a).await.unwrap();
    let err = ls_audit::pg::append_in_tx(&mut tx, a, &event)
        .await
        .expect_err("second outcome for one attempt");
    assert_eq!(
        err.as_database_error().and_then(|d| d.code()).as_deref(),
        Some("23505")
    );
    tx.rollback().await.unwrap();
    assert_eq!(f.records(a).await.len(), rows.len());
}

/// Change mcp-gateway-access-model: the rule that decided an upstream call rides on its events as `rule_id`. The
/// handler records the id as sent, on any phase, without looking it up (the gateway got it from the control plane's
/// own answer, and a rule may be removed before the event lands); leaving it out or sending `null` records none; a
/// value that is not a uuid is a `400` and appends nothing.
#[tokio::test]
async fn upstream_calls_carry_the_deciding_rule_id() {
    let f = Fixture::start().await;
    let org = f.org("upstream-rules").await;
    let agent = Uuid::now_v7();
    let rule = Uuid::now_v7();
    let unknown = Uuid::now_v7();
    let post = |body: Value| {
        let r = Request::builder()
            .method("POST")
            .uri("/internal/v1/mcp/upstream-calls")
            .header("content-type", "application/json")
            .header("authorization", bearer(TOKEN))
            .header("x-locksmith-org", org.to_string())
            .body(Body::from(body.to_string()))
            .unwrap();
        send(&f.app, r)
    };
    let base = |phase: &str, decision: &str, outcome: &str| {
        json!({"phase": phase, "agent_id": agent, "upstream": "docs", "tool": "read_page",
            "decision": decision, "outcome": outcome})
    };
    let with_rule = |mut b: Value, rule: Value| {
        b["rule_id"] = rule;
        b
    };

    let pending = post(with_rule(base("call", "allow", "pending"), json!(rule))).await;
    assert_eq!(pending.status, StatusCode::CREATED, "{}", pending.raw);
    let mut outcome = with_rule(base("outcome", "allow", "ok"), json!(rule));
    outcome["attempt_id"] = json!(id(&pending));
    let r = post(outcome).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    for (decision, reason) in [("hold", "hold"), ("hide", "hide"), ("deny", "deny")] {
        let mut refused = with_rule(base("call", decision, "denied"), json!(rule));
        refused["reason"] = json!(reason);
        let r = post(refused).await;
        assert_eq!(r.status, StatusCode::CREATED, "{decision}: {}", r.raw);
    }
    // An id no rule has: recorded as sent.
    let r = post(with_rule(base("call", "allow", "pending"), json!(unknown))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    // None: no attribute.
    let r = post(base("call", "allow", "pending")).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let r = post(with_rule(base("call", "allow", "pending"), Value::Null)).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    let before = f.records(org).await.len();
    for bad in [
        json!("not-a-uuid"),
        json!(CANARY),
        json!(42),
        json!({"id": rule}),
        json!([rule]),
    ] {
        let r = post(with_rule(base("call", "allow", "pending"), bad.clone())).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.raw);
        assert!(!r.raw.contains(CANARY), "{}", r.raw);
    }
    let rows = f.records(org).await;
    assert_eq!(rows.len(), before, "a refused body appends nothing");
    assert_intact(&rows);
    let rule_of = |r: &Record| -> Option<String> {
        r.attrs
            .as_ref()?
            .entries()
            .iter()
            .find(|(k, _, _)| k == "rule_id")
            .map(|(_, _, v)| v.clone())
    };
    let got: Vec<(&str, &str, Option<String>)> = rows
        .iter()
        .map(|r| (r.kind.as_str(), r.outcome.as_str(), rule_of(r)))
        .collect();
    let rule = Some(rule.to_string());
    assert_eq!(
        got,
        [
            ("mcp.upstream_call", "pending", rule.clone()),
            ("mcp.upstream_outcome", "ok", rule.clone()),
            ("mcp.upstream_call", "denied", rule.clone()),
            ("mcp.upstream_call", "denied", rule.clone()),
            ("mcp.upstream_call", "denied", rule),
            ("mcp.upstream_call", "pending", Some(unknown.to_string())),
            ("mcp.upstream_call", "pending", None),
            ("mcp.upstream_call", "pending", None),
        ]
    );
    assert!(!f.ledger_text().await.contains(CANARY));
}
