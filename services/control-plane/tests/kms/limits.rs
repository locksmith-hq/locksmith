//! A plan's limits on keys and operations.

use super::*;

/// A plan may cap how many keys a workspace keeps; a key past its deletion date no longer counts. Every spec is on
/// every plan.
#[tokio::test]
async fn a_plan_limit_counts_live_keys() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_keys": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "only", "ed25519+ml-dsa-65").await;
    let over =
        t.w.anonymous()
            .dev(t.org)
            .post(
                "/v1/kms/keys",
                json!({ "project_id": t.project, "name": "second", "spec": "x-wing" }),
            )
            .await;
    assert_eq!(over.status, StatusCode::FORBIDDEN, "{}", over.body);
    assert!(
        over.body["type"].as_str().unwrap().contains("plan"),
        "{}",
        over.body
    );

    // Pending deletion still counts until its date; after it, the slot is free.
    t.w.anonymous()
        .dev(t.org)
        .post(&format!("/v1/kms/keys/{key}/deletion"), json!({}))
        .await
        .expect(StatusCode::OK);
    t.w.anonymous()
        .dev(t.org)
        .post(
            "/v1/kms/keys",
            json!({ "project_id": t.project, "name": "second", "spec": "x-wing" }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    t.w.exec(
        "UPDATE kms_keys SET deletion_at = now() - interval '1 second' WHERE id = $1",
        &[key],
    )
    .await;
    create(&t, "second", "x-wing").await;
    let e =
        t.w.anonymous()
            .dev(t.org)
            .get("/v1/entitlements")
            .await
            .expect(StatusCode::OK);
    assert_eq!(e.body["usage"]["kms_keys"], 1);
    assert_eq!(e.body["limits"]["kms_keys"], 1);
}

/// A monthly cap on operations: only uses that went through count, and once the month's
/// count reaches the cap the gateway gets no versions and a flag saying why.
#[tokio::test]
async fn a_plan_limit_caps_operations_a_month() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_operations_per_month": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "capped", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    let event = |outcome: &str| {
        let mut body = json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": outcome });
        if outcome == "ok" {
            body["key_version"] = json!(1);
        } else {
            body["reason"] = json!("no_grant");
        }
        body
    };
    let gw = || {
        t.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &t.org.to_string())
    };

    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);

    // A refusal is recorded but does not count.
    gw().post("/internal/v1/kms/events", event("denied"))
        .await
        .expect(StatusCode::CREATED);
    gw().post("/internal/v1/kms/events", event("ok"))
        .await
        .expect(StatusCode::CREATED);
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);

    gw().post("/internal/v1/kms/events", event("ok"))
        .await
        .expect(StatusCode::CREATED);
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], true, "{m}");
    assert_eq!(m["versions"], json!([]));
    // Reaching the limit placed one workspace hold that stops key operations, and the ledger says so.
    let live = "key = 'kms.ops' AND stops = ARRAY['kms_ops'] AND lifted_at IS NULL";
    assert_eq!(t.w.count("workspace_holds", t.org, live).await, 1);
    assert_eq!(
        t.w.count("audit_events", t.org, "kind = 'workspace.held'")
            .await,
        1
    );

    let e =
        t.w.anonymous()
            .dev(t.org)
            .get("/v1/entitlements")
            .await
            .expect(StatusCode::OK);
    assert_eq!(e.body["usage"]["kms_operations_this_month"], 2);
    assert_eq!(e.body["limits"]["kms_operations_per_month"], 2);

    // A new month starts the count again.
    t.w.exec(
        "UPDATE kms_usage SET month = (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month')::date",
        &[],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    // ... and lifts the hold.
    assert_eq!(t.w.count("workspace_holds", t.org, live).await, 0);
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'kms.ops' AND lifted_at IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        t.w.count("audit_events", t.org, "kind = 'workspace.released'")
            .await,
        1
    );
}

#[tokio::test]
async fn a_higher_plan_lifts_the_operations_hold() {
    let t = start().await;
    t.w.exec(
        r#"UPDATE plans SET limits = '{"kms_operations_per_month": 1}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let (key, _) = create(&t, "upgraded", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    t.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &t.org.to_string())
        .post(
            "/internal/v1/kms/events",
            json!({ "agent_id": t.agent, "key_id": key, "operation": "encrypt", "outcome": "ok", "key_version": 1 }),
        )
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(material(&t, key).await["operations_limit_reached"], true);
    // The plan now has no operations limit: the next read lifts the hold and hands out the key.
    t.w.exec("UPDATE plans SET limits = '{}' WHERE id = 'free'", &[])
        .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], false);
    assert_eq!(m["versions"].as_array().unwrap().len(), 1);
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'kms.ops' AND lifted_at IS NULL"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn any_hold_that_stops_key_operations_refuses_them() {
    let t = start().await;
    let (key, _) = create(&t, "quarantined", "aes-256-gcm").await;
    grant(&t, key, &["encrypt"]).await;
    // A hold another owner placed, as a security quarantine would: it names the KMS stop.
    t.w.exec(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, 'security.quarantine', ARRAY['kms_ops'], 'Quarantined', 'service:control_plane')",
        &[t.org],
    )
    .await;
    let m = material(&t, key).await;
    assert_eq!(m["operations_limit_reached"], true, "{m}");
    assert_eq!(m["versions"], json!([]));
    // The KMS lifts only its own hold.
    assert_eq!(
        t.w.count(
            "workspace_holds",
            t.org,
            "key = 'security.quarantine' AND lifted_at IS NULL"
        )
        .await,
        1
    );
}
