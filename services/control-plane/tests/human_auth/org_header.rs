//! The workspace a request names in its header.

use super::*;

// T6 task 4.1: `X-Locksmith-Org` chooses the org of a signed-in person's request, after a
// membership check on every request.

const ORG: &str = "x-locksmith-org";

const NOT_FOUND: &str =
    r#"{"type":"urn:locksmith:problem:not-found","title":"Resource not found","status":404}"#;

/// `GET uri` with a bearer token and any extra headers.
pub(super) async fn send(
    app: &Router,
    uri: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut b = Request::builder().uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    for (name, value) in headers {
        b = b.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Alice and bob signed in (a first workspace each), plus a team org alice owns and bob is a member
/// of, planted by the superuser. Returns the tokens, the user ids and the org ids as text.
struct Team {
    alice: String,
    bob: String,
    carol: String,
    bob_id: uuid::Uuid,
    alice_org: String,
    bob_org: String,
    team: String,
    /// The orgs' public ids: what `X-Locksmith-Org` and the API's `id` take.
    alice_org_p: String,
    bob_org_p: String,
    team_p: String,
}

async fn team(issuer: &Issuer, key: &TestKey, app: &Router) -> Team {
    let token = |sub: &str| key.mint(&claims(sub));
    let (alice, bob, carol) = (token("alice"), token("bob"), token("carol"));
    let (_, alice_org) = call(app, Some(&alice), None).await;
    let (_, bob_org) = call(app, Some(&bob), None).await;
    call(app, Some(&carol), None).await;
    let mut c = issuer.pg.as_ref().unwrap().admin().await;
    let user = |sub: &'static str| {
        ls_control_plane::db::sql::query_scalar::<_, uuid::Uuid>(
            "SELECT id FROM users WHERE subject = $1",
        )
        .bind(sub)
    };
    let alice_id = user("alice").fetch_one(&mut c).await.unwrap();
    let bob_id = user("bob").fetch_one(&mut c).await.unwrap();
    let team: uuid::Uuid = ls_control_plane::db::sql::query_scalar(
        "INSERT INTO orgs (name) VALUES ('Team') RETURNING id",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    ls_control_plane::db::sql::query(
        "INSERT INTO memberships (org_id, user_id, role) VALUES ($1, $2, 'owner'), ($1, $3, 'member')",
    )
    .bind(team)
    .bind(alice_id)
    .bind(bob_id)
    .execute(&mut c)
    .await
    .unwrap();
    let public = |id: String| {
        ls_control_plane::db::sql::query_scalar::<_, String>(
            "SELECT public_id FROM orgs WHERE id = $1::uuid",
        )
        .bind(id)
    };
    let alice_org_p = public(alice_org.clone()).fetch_one(&mut c).await.unwrap();
    let bob_org_p = public(bob_org.clone()).fetch_one(&mut c).await.unwrap();
    let team_p = public(team.to_string()).fetch_one(&mut c).await.unwrap();
    Team {
        alice,
        bob,
        carol,
        bob_id,
        alice_org,
        bob_org,
        team: team.to_string(),
        alice_org_p,
        bob_org_p,
        team_p,
    }
}

#[tokio::test]
async fn org_header_member_acts_in_the_team_org_and_no_header_is_the_default_one() {
    let key = TestKey::new("k1", 1);
    let issuer = Issuer::start_db(&[&key]).await;
    let app = issuer.app(false);
    let t = team(&issuer, &key, &app).await;
    let team_header = [(ORG, t.team_p.as_str())];

    // With the header: the team org, its data and the caller's role there.
    let (status, body) = send(&app, "/whoami", Some(&t.bob), &team_header).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, t.team.as_str()));
    let (status, body) = send(&app, "/v1/orgs/current", Some(&t.bob), &team_header).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let org: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (org["id"].as_str(), org["name"].as_str()),
        (Some(t.team_p.as_str()), Some("Team"))
    );
    let role_of = |token: &str, headers: &[(&str, &str)]| {
        let (app, token) = (app.clone(), token.to_owned());
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        async move {
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            send(&app, "/role", Some(&token), &headers).await.1
        }
    };
    assert_eq!(role_of(&t.bob, &team_header).await, "Some(Member)");
    assert_eq!(role_of(&t.alice, &team_header).await, "Some(Owner)");
    // Bob's own workspace is not readable under the team's binding.
    let own = format!("/v1/orgs/{}", t.bob_org_p);
    assert_eq!(
        send(&app, &own, Some(&t.bob), &team_header).await.0,
        StatusCode::NOT_FOUND
    );
    // The value is trimmed.
    let padded = format!(" {} ", t.team_p);
    assert_eq!(
        send(&app, "/whoami", Some(&t.bob), &[(ORG, &padded)])
            .await
            .1,
        t.team
    );

    // Without the header, bob's own workspace: naming the team did not move his default (decision WA-2).
    for headers in [&[][..], &[(ORG, t.bob_org_p.as_str())][..]] {
        let (status, body) = send(&app, "/v1/orgs/current", Some(&t.bob), headers).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let org: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(org["id"].as_str(), Some(t.bob_org_p.as_str()));
        assert_eq!(role_of(&t.bob, headers).await, "Some(Owner)");
    }

    // A removed member is refused on the next request, and is not moved to another org.
    let mut c = issuer.pg.as_ref().unwrap().admin().await;
    ls_control_plane::db::sql::query(
        "DELETE FROM memberships WHERE org_id = $1::uuid AND user_id = $2",
    )
    .bind(&t.team)
    .bind(t.bob_id)
    .execute(&mut c)
    .await
    .unwrap();
    for uri in ["/whoami", "/v1/orgs/current"] {
        let (status, body) = send(&app, uri, Some(&t.bob), &team_header).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::NOT_FOUND, NOT_FOUND),
            "{uri}"
        );
    }
    assert_eq!(send(&app, "/whoami", Some(&t.bob), &[]).await.1, t.bob_org);
}

/// Design decision 2: the membership is validated in the transaction that binds the org. A binding
/// taken while bob was a member is refused by the next tenant transaction once he is removed,
/// before any of the handler's statements run, with the same `404` as an org that does not exist.
#[tokio::test]
async fn a_tenant_transaction_checks_the_membership_again() {
    use axum::response::IntoResponse as _;
    use ls_control_plane::db::{NotAMember, Scope, sql};
    use ls_control_plane::problem::ApiError;
    use std::sync::atomic::{AtomicU32, Ordering};

    let key = TestKey::new("k1", 1);
    let issuer = Issuer::start_db(&[&key]).await;
    let app = issuer.app(false);
    let t = team(&issuer, &key, &app).await;
    let pg = issuer.pg.as_ref().unwrap();
    let db = pg.app_db(Default::default());
    let team_id: uuid::Uuid = t.team.parse().unwrap();
    let bob = Scope {
        org_id: team_id,
        member: Some(t.bob_id),
    };
    static RAN: AtomicU32 = AtomicU32::new(0);
    let members = |scope: Scope| {
        db.with_org(scope, |c| {
            Box::pin(async move {
                RAN.fetch_add(1, Ordering::SeqCst);
                sql::query_scalar::<_, i64>("SELECT count(*) FROM memberships")
                    .fetch_one(c)
                    .await
            })
        })
    };

    // A member: the transaction runs and sees the team's two memberships, not his other orgs'.
    assert_eq!(members(bob).await.unwrap(), 2);
    assert_eq!(RAN.load(Ordering::SeqCst), 1);

    let mut c = pg.admin().await;
    sql::query("DELETE FROM memberships WHERE org_id = $1 AND user_id = $2")
        .bind(team_id)
        .bind(t.bob_id)
        .execute(&mut c)
        .await
        .unwrap();

    // Removed: the same binding is refused, and the closure never runs.
    let err = members(bob).await.unwrap_err();
    assert!(matches!(&err, sql::Error::Configuration(e) if e.is::<NotAMember>()));
    assert_eq!(RAN.load(Ordering::SeqCst), 1);
    assert_eq!(
        ApiError::from(err).into_response().status(),
        StatusCode::NOT_FOUND
    );

    // A scope with nobody to check (the dev header, a service) is unchanged.
    assert_eq!(members(Scope::from(team_id)).await.unwrap(), 1);

    // A deleted org (soft delete: its rows stay) binds for nobody, a service included.
    sql::query("UPDATE orgs SET deleted_at = now() WHERE id = $1")
        .bind(team_id)
        .execute(&mut c)
        .await
        .unwrap();
    let ran = RAN.load(Ordering::SeqCst);
    let err = members(Scope::from(team_id)).await.unwrap_err();
    assert!(
        matches!(&err, sql::Error::Configuration(e) if e.is::<ls_control_plane::db::OrgDeleted>())
    );
    assert_eq!(RAN.load(Ordering::SeqCst), ran);
    assert_eq!(
        ApiError::from(err).into_response().status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn org_header_non_member_unknown_and_malformed_get_the_same_404() {
    let key = TestKey::new("k1", 1);
    let issuer = Issuer::start_db(&[&key]).await;
    let app = issuer.app(false);
    let t = team(&issuer, &key, &app).await;
    let unknown = "org_00000000000000".to_owned();
    // Public ids are case-sensitive, and the internal uuid is no name for an org.
    let simple = t.team_p.to_lowercase();
    let braced = t.team.clone();

    // Carol is in no org but her own; alice is in the team but not in bob's first workspace.
    let cases: [(&str, &[(&str, &str)]); 8] = [
        (&t.carol, &[(ORG, &t.team_p)]),
        (&t.carol, &[(ORG, &unknown)]),
        (&t.carol, &[(ORG, &t.alice_org_p)]),
        (&t.alice, &[(ORG, &t.bob_org_p)]),
        (&t.carol, &[(ORG, "not-a-uuid")]),
        (&t.carol, &[(ORG, "")]),
        // Another spelling and a repeated header are malformed, even for a member.
        (&t.alice, &[(ORG, &simple)]),
        (&t.alice, &[(ORG, &t.team_p), (ORG, &t.alice_org_p)]),
    ];
    for (token, headers) in cases {
        for uri in ["/whoami", "/v1/orgs/current", "/v1/agents"] {
            let (status, body) = send(&app, uri, Some(token), headers).await;
            assert_eq!(
                (status, body.as_str()),
                (StatusCode::NOT_FOUND, NOT_FOUND),
                "{uri} {headers:?}"
            );
        }
    }
    let (status, body) = send(&app, "/whoami", Some(&t.alice), &[(ORG, &braced)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_FOUND, NOT_FOUND));
    // Naming the org in the path does not help either.
    let path = format!("/v1/orgs/{}", t.team_p);
    let (status, body) = send(&app, &path, Some(&t.carol), &[(ORG, &t.team_p)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::NOT_FOUND, NOT_FOUND));
}

#[tokio::test]
async fn org_header_is_ignored_without_a_bearer_token_and_on_the_dev_path() {
    let key = TestKey::new("k1", 1);
    let issuer = Issuer::start_db(&[&key]).await;
    let t = team(&issuer, &key, &issuer.app(false)).await;

    // Dev auth off: the header alone authenticates nothing.
    let (status, _) = send(&issuer.app(false), "/whoami", None, &[(ORG, &t.team)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Dev auth on: the dev header binds as before, whatever X-Locksmith-Org says, with no role.
    let dev = issuer.app(true);
    assert_eq!(
        send(&dev, "/whoami", None, &[(ORG, &t.team)]).await.0,
        StatusCode::UNAUTHORIZED
    );
    for other in [t.alice_org.as_str(), "not-a-uuid"] {
        let headers = [("x-locksmith-dev-org", DEV_ORG), (ORG, other)];
        let (status, body) = send(&dev, "/whoami", None, &headers).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, DEV_ORG));
        assert_eq!(send(&dev, "/role", None, &headers).await.1, "None");
    }
    // A bad token is refused before the header is looked at.
    for org in [t.team.as_str(), "not-a-uuid"] {
        let (status, _) = send(&dev, "/whoami", Some("not-a-jwt"), &[(ORG, org)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
