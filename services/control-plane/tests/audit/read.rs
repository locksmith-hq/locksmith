//! Reading the audit log.

use super::*;

/// A private build that let its user into this workspace's log reads the same pages as `GET /v1/audit/events`.
#[tokio::test]
async fn a_whole_page_is_what_an_admin_reads() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("a").await, f.org("b").await);
    let auth = bearer(TOKEN);
    for org in [a, a, a, b] {
        let one = attempt(Uuid::now_v7(), Uuid::now_v7());
        let r = post_event(&f.app, Some(&auth), Some(org), &one).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    }
    let db = f.pg.app_db(PoolSettings::default());
    let read = |params: Value| {
        db.with_org(a, move |c| {
            Box::pin(async move {
                let params = serde_json::from_value(params).unwrap();
                whole_page(c, &params).await
            })
        })
    };
    let page = json!(read(json!({ "limit": 2 })).await.unwrap());
    let r = dev(&f.app, "GET", "/v1/audit/events?limit=2", a, None).await;
    assert_eq!(page, r.body);
    let last = json!(
        read(json!({ "limit": 2, "cursor": page["next"] }))
            .await
            .unwrap()
    );
    assert_eq!(last["items"].as_array().unwrap().len(), 1);
    assert_eq!(last["items"][0]["seq"], 1);
    assert!(read(json!({ "limit": 0 })).await.is_err());
}

/// S5 task 6.1: `GET /v1/audit/events` pages the bound org's events newest first and never shows
/// another org's; `GET /v1/audit/status` reports the head, the latest checkpoint and the latest
/// verify run.
#[tokio::test]
async fn audit_read_api_pages_newest_first_and_is_org_scoped() {
    let f = Fixture::start().await;
    let (a, b) = (f.org("a").await, f.org("b").await);
    let auth = bearer(TOKEN);
    let (agent, secret) = (Uuid::now_v7(), Uuid::now_v7());
    for _ in 0..5 {
        let r = post_event(&f.app, Some(&auth), Some(a), &attempt(agent, secret)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    }
    let denied = json!({
        "kind": "relay.denied", "outcome": "no_grant", "agent_id": agent, "secret_id": secret,
    });
    assert_eq!(
        post_event(&f.app, Some(&auth), Some(b), &denied)
            .await
            .status,
        StatusCode::CREATED
    );

    // Pages of 2: seq 5,4 then 3,2 then 1; `next` only while more remain.
    let mut seen = Vec::new();
    let mut uri = "/v1/audit/events?limit=2".to_owned();
    loop {
        let r = dev(&f.app, "GET", &uri, a, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
        let items = r.body["items"].as_array().unwrap();
        assert!(items.len() <= 2);
        seen.extend(items.iter().map(|e| e["seq"].as_i64().unwrap()));
        match r.body["next"].as_str() {
            Some(n) => uri = format!("/v1/audit/events?limit=2&cursor={n}"),
            None => break,
        }
    }
    assert_eq!(seen, [5, 4, 3, 2, 1]);

    let r = dev(&f.app, "GET", "/v1/audit/events", a, None).await;
    let first = &r.body["items"][0];
    assert_eq!(first["kind"], "relay.attempt");
    assert_eq!(first["outcome"], "pending");
    // The gateway named an agent and a secret that are no rows of this org: the API shows neither uuid.
    assert_eq!(first["actor"], "agent:unknown");
    assert_eq!(first["target"], "secret:unknown");
    assert_eq!(first["attrs"]["host"]["host"], "api.example.com");
    let recs = f.records(a).await;
    assert_eq!(first["digest"], hex::encode(recs[4].hash));
    assert_eq!(first["prev_digest"], hex::encode(recs[3].hash));
    assert!(r.body.get("next").is_none());

    // Org B sees only its own event.
    let r = dev(&f.app, "GET", "/v1/audit/events", b, None).await;
    assert_eq!(r.body["items"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["items"][0]["kind"], "relay.denied");

    for bad in [
        "/v1/audit/events?limit=0",
        "/v1/audit/events?limit=1001",
        "/v1/audit/events?cursor=not-a-cursor",
        "/v1/audit/events?unknown=1",
    ] {
        let r = dev(&f.app, "GET", bad, a, None).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
    // No org binding: 401.
    let r = send(
        &f.app,
        Request::builder()
            .uri("/v1/audit/events")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_problem(&r, StatusCode::UNAUTHORIZED, "unauthenticated");

    // Status: no checkpoint and no verify run yet.
    let r = dev(&f.app, "GET", "/v1/audit/status", a, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.raw);
    assert_eq!(r.body, json!({"head_seq": 5}));
    let r = dev(&f.app, "GET", "/v1/audit/status", Uuid::now_v7(), None).await;
    assert_eq!(r.body, json!({"head_seq": 0}));

    // Seed a checkpoint (app role) and two verify runs (owner); the newest run wins, and org B
    // sees neither.
    let mut c = PgConnection::connect_with(&f.pg.app()).await.unwrap();
    let mut tx = c.begin().await.unwrap();
    ls_audit::pg::bind_org(&mut tx, a).await.unwrap();
    sqlx_core::query::query(
        "INSERT INTO audit_checkpoints (org_id, seq, hash, at, key_id, signature) \
         VALUES ($1, 5, $2, now(), 'audit-checkpoint:1', $3)",
    )
    .bind(a)
    .bind(recs[4].hash.as_slice())
    .bind([7u8; 64].as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let mut o = PgConnection::connect_with(&f.pg.owner()).await.unwrap();
    for (ok, finished, broken) in [
        (false, "2026-01-01T00:00:00Z", Some(3i64)),
        (true, "2026-01-02T00:00:00Z", None),
    ] {
        let mut tx = o.begin().await.unwrap();
        ls_audit::pg::bind_org(&mut tx, a).await.unwrap();
        sqlx_core::query::query(
            "INSERT INTO audit_verify_runs (org_id, mode, started_at, finished_at, ok, events, \
             checkpoints, broken_seq, break_kind) \
             VALUES ($1, 'db', $2::timestamptz, $2::timestamptz, $3, 5, 1, $4, \
             CASE WHEN $4::bigint IS NULL THEN NULL ELSE 'hash' END)",
        )
        .bind(a)
        .bind(finished)
        .bind(ok)
        .bind(broken)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let r = dev(&f.app, "GET", "/v1/audit/status", a, None).await;
    assert_eq!(r.body["head_seq"], 5);
    assert_eq!(r.body["latest_checkpoint"]["seq"], 5);
    assert_eq!(
        r.body["latest_checkpoint"]["digest"],
        hex::encode(recs[4].hash)
    );
    assert_eq!(r.body["latest_checkpoint"]["key_id"], "audit-checkpoint:1");
    // The signature and the signed bytes, so a copy can be checked against it; no key is named
    // here because this state signs nothing itself.
    assert!(r.body["latest_checkpoint"]["signature"].is_string());
    assert!(r.body["latest_checkpoint"]["signed_message"].is_string());
    assert!(r.body.get("checkpoint_key").is_none());
    let v = &r.body["latest_verify"];
    assert_eq!(
        (v["ok"].clone(), v["mode"].clone()),
        (json!(true), json!("db"))
    );
    assert_eq!(
        (v["events"].clone(), v["checkpoints"].clone()),
        (json!(5), json!(1))
    );
    assert_eq!(v["finished_at"], "2026-01-02T00:00:00Z");
    assert!(v.get("broken_seq").is_none());
    let r = dev(&f.app, "GET", "/v1/audit/status", b, None).await;
    assert_eq!(r.body, json!({"head_seq": 1}));
}

/// The list's filters: every one narrows the page server-side, they combine with AND, and a bad
/// value is a `400` that names only the field.
#[tokio::test]
async fn audit_read_api_filters() {
    let f = Fixture::start().await;
    let a = f.org("filters").await;
    let auth = bearer(TOKEN);
    let made = |r: Reply| -> Uuid {
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
        id(&r)
    };
    let p = made(
        dev(
            &f.app,
            "POST",
            "/v1/projects",
            a,
            Some(json!({"name": "pay"})),
        )
        .await,
    );
    let e = made(
        dev(
            &f.app,
            "POST",
            &format!("/v1/projects/{p}/environments"),
            a,
            Some(json!({"name": "qa"})),
        )
        .await,
    );
    let uri = format!("/v1/projects/{p}/environments/{e}/secrets");
    let stripe = made(dev(&f.app, "POST", &uri, a, Some(json!({"name": "STRIPE_KEY"}))).await);
    let (agent, other) = (Uuid::now_v7(), Uuid::now_v7());
    let user = Uuid::now_v7();
    let post = async |body: Value| {
        let r = post_event(&f.app, Some(&auth), Some(a), &body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.raw);
    };
    post(attempt(agent, stripe)).await;
    post(json!({"kind": "relay.denied", "outcome": "no_grant", "agent_id": agent, "secret_id": other})).await;
    // A sign-in event in the workspace ledger, as workspaces hold from before the account log.
    let event = ls_control_plane::audit::auth_sign_in(user, "idp.example");
    f.pg.app_db(PoolSettings::default())
        .with_org(a, move |c| {
            Box::pin(async move { ls_control_plane::audit::append(c, a, &event).await })
        })
        .await
        .unwrap();

    // What a service account did, as the ledger holds it.
    let account = Some(json!({ "name": "deploy" }));
    let account = made(dev(&f.app, "POST", "/v1/service-accounts", a, account).await);
    let event =
        ls_control_plane::audit::agents_paused(ls_audit::Actor::ServiceAccount(account), a, true);
    f.pg.app_db(PoolSettings::default())
        .with_org(a, move |c| {
            Box::pin(async move { ls_control_plane::audit::append(c, a, &event).await })
        })
        .await
        .unwrap();

    // The events the creates above appended come first; read what the filters return.
    let kinds = async |q: &str| -> Vec<String> {
        let r = dev(&f.app, "GET", &format!("/v1/audit/events?{q}"), a, None).await;
        assert_eq!(r.status, StatusCode::OK, "{q}: {}", r.raw);
        r.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        kinds("kind=relay.*").await,
        ["relay.denied", "relay.attempt"]
    );
    assert_eq!(
        kinds("kind=relay.denied,auth.sign_in").await,
        ["auth.sign_in", "relay.denied"]
    );
    assert_eq!(kinds("actor_type=user").await, ["auth.sign_in"]);
    let by_account = kinds("actor_type=serviceaccount").await;
    assert_eq!(by_account, ["agents.paused"]);
    assert_eq!(
        kinds(&format!("actor=serviceaccount:{account}")).await,
        by_account
    );
    assert_eq!(
        kinds(&format!("actor=agent:{agent}&result=failed")).await,
        ["relay.denied"]
    );
    assert_eq!(kinds("result=pending").await, ["relay.attempt"]);
    assert_eq!(
        kinds(&format!("target=secret:{other}")).await,
        ["relay.denied"]
    );
    assert_eq!(
        kinds(&format!("project={p}&kind=relay.*")).await,
        ["relay.attempt"]
    );
    assert_eq!(
        kinds(&format!("environment={e}&kind=relay.*")).await,
        ["relay.attempt"]
    );
    assert_eq!(
        kinds(&format!("project={}", Uuid::now_v7())).await,
        Vec::<String>::new()
    );
    assert_eq!(
        kinds(&format!("project={},{p}&kind=relay.*", Uuid::now_v7())).await,
        ["relay.attempt"]
    );
    // Search: the attributes (a host), the secret's name, case-insensitive.
    assert_eq!(kinds("q=API.EXAMPLE&kind=relay.*").await, ["relay.attempt"]);
    assert_eq!(kinds("q=stripe_key&kind=relay.*").await, ["relay.attempt"]);
    assert_eq!(
        kinds("from=2000-01-01T00:00:00Z&to=2000-01-02T00:00:00Z").await,
        Vec::<String>::new()
    );
    assert_eq!(
        kinds("from=2000-01-01T00:00:00Z&kind=auth.*").await,
        ["auth.sign_in"]
    );

    // Areas: a secret's change is in `secrets`, the gateway's calls in `gateway`, a sign-in in
    // `workspace`; they combine with the other filters.
    assert_eq!(
        kinds("category=gateway").await,
        [
            "agents.paused",
            "service_account.created",
            "relay.denied",
            "relay.attempt"
        ]
    );
    assert_eq!(
        kinds("category=workspace&kind=auth.*").await,
        ["auth.sign_in"]
    );
    assert!(
        kinds("category=secrets")
            .await
            .iter()
            .all(|k| k.starts_with("secret.")),
    );
    assert_eq!(
        kinds("category=secrets&kind=relay.*").await,
        Vec::<String>::new()
    );

    for bad in [
        "category=agents",
        "kind=Relay",
        "actor=nobody",
        "actor_type=robot",
        "result=denied",
        "project=not-a-uuid",
        "from=yesterday",
    ] {
        let r = dev(&f.app, "GET", &format!("/v1/audit/events?{bad}"), a, None).await;
        assert_problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
}
