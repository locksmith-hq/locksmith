//! The clients a user connects, and ending their access.

use super::*;

#[tokio::test]
async fn mcp_revoke_grant_is_attributed_to_the_person_and_the_call_is_audited() {
    let (f, mut alice, _bob, a, _b) = two_people().await;
    let org = first_org(&f, "alice").await;
    rest(
        &f,
        "PUT",
        "/v1/mcp/tools/hub/revoke_grant",
        org,
        json!({"enabled": true}),
    )
    .await;
    let (err, out) = alice
        .call("revoke_grant", json!({"grant_id": a.grant}))
        .await;
    assert!(!err, "{out}");
    let revoked = ledger(&f, "grant.revoked").await;
    assert_eq!(revoked.len(), 1, "{revoked:?}");
    assert!(revoked[0].0.starts_with("user:"), "{revoked:?}");
    assert_ne!(revoked[0].0, "service:dev_auth");
    let calls = ledger(&f, "mcp.call").await;
    let row = calls
        .iter()
        .find(|r| r.3.contains("revoke_grant"))
        .expect("revoke_grant call recorded");
    assert_eq!(row.2, "ok");
    assert_eq!(row.0, revoked[0].0);
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn mcp_revoking_again_after_a_new_sign_in_cuts_that_sign_in_off() {
    let f = start().await;
    let token = |at: u64| {
        f.key
            .token_at("alice", true, Some("client-again"), Some(at))
    };
    let mut first = Person::raw(&f, token(now_secs() - 60));
    assert_eq!(first.init_status_keep().await, StatusCode::OK);
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("/v1/mcp/clients/{row_id}/revoke");
    rest(&f, "POST", &path, org, json!({})).await;
    // A sign-in after the first revoke is let through.
    let signed_in_again = now_secs() + 1;
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(
        Person::raw(&f, token(signed_in_again)).init_status().await,
        StatusCode::OK
    );
    // Revoking again moves the cut-off forward: that sign-in is now refused too.
    rest(&f, "POST", &path, org, json!({})).await;
    assert_eq!(
        Person::raw(&f, token(signed_in_again)).init_status().await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn mcp_a_revoked_client_is_refused_on_the_next_call_and_on_a_fresh_initialize() {
    let f = start().await;
    let signed_in = now_secs() - 60;
    let token = |client: &str, at: Option<u64>| f.key.token_at("alice", true, Some(client), at);
    // Connect with an issued-before-revoke token.
    let mut client = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(client.init_status_keep().await, StatusCode::OK);
    let (s, _, _) = client
        .send(json!({"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}))
        .await;
    assert_eq!(s, StatusCode::OK);
    let org = first_org(&f, "alice").await;
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    // Another client of the same person, to prove the revoke is per client.
    let other = Person::connect_as(&f, "alice", Some("client-other")).await;
    let revoked = rest(
        &f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    let revoked_secs = time::OffsetDateTime::parse(
        revoked["revoked_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp() as u64;
    // The next call on the live session is refused with 401 and a challenge.
    let (s, _, _) = client
        .send(json!({"jsonrpc": "2.0", "id": 6, "method": "tools/list", "params": {}}))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // So is a fresh initialize with the same (older) token, and with a token that has no auth_time.
    let same = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(same.init_status().await, StatusCode::UNAUTHORIZED);
    let none = Person::raw(&f, token("client-abc", None));
    assert_eq!(none.init_status().await, StatusCode::UNAUTHORIZED);
    // Opening another workspace in the console moves where her calls act (decision WA-2): the revoke still holds
    // there, and no fresh, unrevoked row is made for the client.
    let mut c = f.pg.admin().await;
    let elsewhere: Uuid = query_scalar(
        "WITH o AS (INSERT INTO orgs (name) VALUES ('Elsewhere') RETURNING id), \
              m AS (INSERT INTO memberships (org_id, user_id, role) \
                    SELECT o.id, u.id, 'owner' FROM o, users u WHERE u.subject = 'alice' RETURNING org_id) \
         UPDATE users SET last_org_id = (SELECT org_id FROM m) WHERE subject = 'alice' RETURNING last_org_id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    c.close().await.unwrap();
    let moved = Person::raw(&f, token("client-abc", Some(signed_in)));
    assert_eq!(moved.init_status().await, StatusCode::UNAUTHORIZED);
    let there = rest(&f, "GET", "/v1/mcp/clients", elsewhere, Value::Null).await;
    assert!(
        there["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["client_id"] != "client-abc"),
        "{there}"
    );
    let mut c = f.pg.admin().await;
    query("UPDATE users SET last_org_id = $1 WHERE subject = 'alice'")
        .bind(org)
        .execute(&mut c)
        .await
        .unwrap();
    c.close().await.unwrap();
    // The person's other client and another person with the same client id are unaffected.
    let mut other = other;
    assert!(!other.list_tools().await.is_empty());
    let bob = Person::raw(&f, f.key.token_at("bob", true, Some("client-abc"), None));
    assert_eq!(bob.init_status().await, StatusCode::OK);
    // A sign-in in the same second as the revoke but before it (revoked_at has microseconds) is
    // still old; only a sign-in after the revoke is let through. The row stays revoked.
    let same_second = Person::raw(&f, token("client-abc", Some(revoked_secs)));
    assert_eq!(same_second.init_status().await, StatusCode::UNAUTHORIZED);
    let fresh = Person::raw(&f, token("client-abc", Some(now_secs() + 5)));
    assert_eq!(fresh.init_status().await, StatusCode::OK);
    let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row = rows["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["client_id"] == "client-abc")
        .unwrap();
    assert!(!row["revoked_at"].is_null(), "{rows}");
}

/// Mount the issuer's token endpoint (answering `token_status`) and the consent delete
/// (answering `delete_status`).
async fn mount_issuer_admin(f: &Fixture, token_status: u16, delete_status: u16) {
    let token = if token_status == 200 {
        ResponseTemplate::new(200)
            .set_body_json(json!({"access_token": ADMIN_TOKEN, "token_type": "Bearer"}))
    } else {
        ResponseTemplate::new(token_status).set_body_string(ADMIN_TOKEN)
    };
    Mock::given(method("POST"))
        .and(path("/realms/locksmith/protocol/openid-connect/token"))
        .respond_with(token)
        .mount(&f.issuer)
        .await;
    Mock::given(method("DELETE"))
        .and(path(
            "/admin/realms/locksmith/users/alice/consents/client-abc",
        ))
        .respond_with(ResponseTemplate::new(delete_status).set_body_string(ADMIN_TOKEN))
        .mount(&f.issuer)
        .await;
}

/// Requests the mock issuer received on its admin and token endpoints.
async fn admin_requests(f: &Fixture) -> Vec<wiremock::Request> {
    f.issuer
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path().starts_with("/admin/") || r.url.path().starts_with("/realms/"))
        .collect()
}

/// Connect `alice` as `client-abc` and revoke that client; returns `(org, revoked_client)`.
async fn revoke_alices_client(f: &Fixture) -> (Uuid, Value) {
    let _alice = Person::connect_as(f, "alice", Some("client-abc")).await;
    let org = first_org(f, "alice").await;
    let rows = rest(f, "GET", "/v1/mcp/clients", org, Value::Null).await;
    let row_id = rows["items"][0]["id"].as_str().unwrap().to_owned();
    let revoked = rest(
        f,
        "POST",
        &format!("/v1/mcp/clients/{row_id}/revoke"),
        org,
        json!({}),
    )
    .await;
    (org, revoked)
}

#[tokio::test]
async fn mcp_revoke_deletes_the_persons_consent_at_the_issuer_and_audits_it() {
    let f = start_with(true).await;
    mount_issuer_admin(&f, 200, 204).await;
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    let reqs = admin_requests(&f).await;
    assert_eq!(reqs.len(), 2, "{reqs:?}");
    // The admin client signs in with its own credentials, then deletes with the access token.
    assert_eq!(reqs[0].method.as_str(), "POST");
    let basic = reqs[0]
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(basic.starts_with("Basic "), "client authentication");
    assert_eq!(reqs[1].method.as_str(), "DELETE");
    assert_eq!(
        reqs[1]
            .headers
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        format!("Bearer {ADMIN_TOKEN}")
    );
    // One event, outcome ok, no reason, nothing from the issuer.
    let events = ledger(&f, "mcp.issuer_revoke").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].2, "ok");
    assert!(!events[0].3.contains(ADMIN_TOKEN) && !events[0].3.contains(ADMIN_SECRET));
    // The revoke is enforced by the database rule whatever the issuer does.
    let again = Person::raw(&f, f.key.token_at("alice", true, Some("client-abc"), None));
    assert_eq!(again.init_status().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mcp_revoke_still_succeeds_and_holds_when_the_issuer_call_fails() {
    for (token_status, delete_status, reason) in [
        (200, 500, "issuer_admin_delete"),
        (200, 403, "issuer_admin_delete"),
        (401, 204, "issuer_admin_token"),
    ] {
        let f = start_with(true).await;
        mount_issuer_admin(&f, token_status, delete_status).await;
        let (org, revoked) = revoke_alices_client(&f).await;
        // The API answered success with the revoked row, and the row is revoked.
        assert!(revoked["revoked_at"].is_string(), "{revoked}");
        let rows = rest(&f, "GET", "/v1/mcp/clients", org, Value::Null).await;
        assert_eq!(rows["items"][0]["revoked_at"], revoked["revoked_at"]);
        // The next call and a fresh initialize are refused (the issuer step is not the control).
        let again = Person::raw(&f, f.key.token_at("alice", true, Some("client-abc"), None));
        assert_eq!(again.init_status().await, StatusCode::UNAUTHORIZED);
        // The failure is an audit event with outcome error and a static reason only.
        let events = ledger(&f, "mcp.issuer_revoke").await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].2, "error");
        assert!(events[0].3.contains(reason), "{events:?}");
        for banned in [ADMIN_TOKEN, ADMIN_SECRET, "alice"] {
            assert!(!events[0].3.contains(banned), "{banned} in {events:?}");
        }
    }
}

#[tokio::test]
async fn mcp_revoke_of_an_unreachable_issuer_still_succeeds() {
    let f = start_with(true).await;
    // Nothing mounted: the mock answers 404 to the token request.
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    let events = ledger(&f, "mcp.issuer_revoke").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].2, "error");
}

#[tokio::test]
async fn mcp_revoke_skips_the_issuer_when_no_admin_client_is_configured() {
    let f = start().await;
    mount_issuer_admin(&f, 200, 204).await;
    let (_, revoked) = revoke_alices_client(&f).await;
    assert!(revoked["revoked_at"].is_string(), "{revoked}");
    assert!(admin_requests(&f).await.is_empty(), "no issuer call");
    assert!(ledger(&f, "mcp.issuer_revoke").await.is_empty());
}
