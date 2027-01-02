//! Codes that a workspace requires, passes, and resets.

use super::*;

#[tokio::test]
async fn a_workspace_that_requires_a_code_refuses_until_it_is_entered() {
    let (w, outbox) = world().await;
    let (team, org) = team(&w).await;
    let bob_own = w.person("bob").await.org;

    // Requiring it needs the admin's own sign-in proven first.
    let rules = json!({
        "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true
    });
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );
    prove(&w, &outbox, "alice", 1).await;
    // A member cannot change them.
    w.as_with("bob", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", rules)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(true));
    assert!(
        w.count("audit_events", org, "kind = 'org.sign_in_rules_changed'")
            .await
            == 1
    );

    // Bob is refused in the team until he enters a code; his own workspace is not affected.
    let r = w
        .as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:second-step-required")
    );
    // Bound to the team, the list of his workspaces still shows him the way to his own.
    assert_eq!(listed(&w, "bob", sid(7), org).await, Ok(2));
    w.as_with("bob", sid(7))
        .org(bob_own)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    prove(&w, &outbox, "bob", 7).await;
    w.as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let r = w
        .as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current/sign-in-rules")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(true));

    // Signing out ends the proven sign-in.
    w.as_with("bob", sid(7))
        .post("/v1/auth/sign-out", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    w.as_with("bob", sid(7))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let _ = team;
}

#[tokio::test]
async fn a_workspace_refuses_sign_in_methods_it_does_not_allow() {
    let (w, _outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob_own = w.person("bob").await.org;
    let google = json!({ "identity_provider": "google" });
    let only_google = json!({
        "allow_password": false, "allow_google": true, "allow_github": false, "require_email_code": false
    });

    // Alice signed in with a password, so she cannot turn passwords off.
    let r = w
        .as_("alice")
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", only_google.clone())
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("signed in this way")
    );
    // Nor every method.
    w.as_with("alice", google.clone())
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": false, "allow_google": false, "allow_github": false, "require_email_code": false }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST);
    w.as_with("alice", google.clone())
        .org(org)
        .put("/v1/orgs/current/sign-in-rules", only_google)
        .await
        .expect(StatusCode::OK);

    let r = w
        .as_("bob")
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:sign-in-method-not-allowed")
    );
    assert!(r.body["detail"].as_str().unwrap().contains("Google only"));
    // The list of his workspaces still answers, and nothing else of the team does.
    assert_eq!(listed(&w, "bob", json!({}), org).await, Ok(2));
    for path in ["/v1/projects", "/v1/orgs/current/members"] {
        let r = w.as_("bob").org(org).get(path).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    w.as_with("bob", google)
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    // Bob's own workspace keeps its own rules (decision WA-2): the team's do not reach it.
    w.as_("bob")
        .org(bob_own)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_user_can_ask_for_a_code_at_every_sign_in() {
    let (w, outbox) = world().await;
    let own = w.person("alice").await.org;
    let on = json!({ "ask_every_sign_in": true });
    w.as_with("alice", sid(1))
        .put("/v1/me/sign-in-code/setting", on.clone())
        .await
        .expect(StatusCode::FORBIDDEN);
    prove(&w, &outbox, "alice", 1).await;
    let r = w
        .as_with("alice", sid(1))
        .put("/v1/me/sign-in-code/setting", on)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    let me = w
        .as_with("alice", sid(1))
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    assert_eq!(me.body["ask_every_sign_in"], json!(true));

    // A new sign-in needs a code, even in her own workspace; the code routes stay open.
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Her own setting covers the list of her workspaces too.
    assert_eq!(
        listed(&w, "alice", sid(2), own).await,
        Err("urn:locksmith:problem:second-step-required".to_owned())
    );
    // And a password alone cannot turn it off.
    w.as_with("alice", sid(2))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": false }),
        )
        .await
        .expect(StatusCode::FORBIDDEN);
    prove(&w, &outbox, "alice", 2).await;
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn without_email_no_code_can_be_sent_or_required() {
    let w = World::start().await;
    let (_, org) = team(&w).await;
    let r = w
        .as_("alice")
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["can_send"], json!(false));
    w.as_("alice")
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let r = w
        .as_("alice")
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("cannot send email")
    );
}

/// Alice requires a code in the team (after proving her own sign-in `n`).
async fn require_code(w: &World, outbox: &Outbox, org: Uuid, n: u32) {
    prove(w, outbox, "alice", n).await;
    w.as_with("alice", sid(n))
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({
                "allow_password": true, "allow_google": true, "allow_github": false, "require_email_code": true
            }),
        )
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn an_owner_can_let_a_member_in_without_a_code_for_a_day() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    require_code(&w, &outbox, org, 1).await;
    let bob_public = w.user_public(bob.id).await;
    let alice_public = w.user_public(alice.id).await;
    let path = |p: &str| format!("/v1/orgs/current/members/{p}/sign-in-pass");

    w.as_with("bob", sid(3))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    // Bob cannot give one, to himself or anyone; Alice cannot give herself one.
    prove(&w, &outbox, "bob", 3).await;
    w.as_with("bob", sid(3))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .post(&path(&alice_public), json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("another owner or admin")
    );
    // Not in a workspace bob is not a member of.
    w.as_with("alice", sid(1))
        .org(alice.org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::NOT_FOUND);

    let r = w
        .as_with("alice", sid(1))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::CREATED);
    let ends = time::OffsetDateTime::parse(
        r.body["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let left = ends - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::hours(23) && left <= time::Duration::hours(24));
    assert_eq!(
        w.count("audit_events", org, "kind = 'auth.sign_in_pass.given'")
            .await,
        1
    );
    assert_eq!(
        w.count(
            "notification_rules",
            org,
            "kind = 'auth.sign_in_pass.given' AND enabled AND channel IN ('inbox', 'email')"
        )
        .await,
        2,
        "the owners hear of it by default"
    );

    // A new sign-in of Bob's gets into the team with no code; the method rule still holds.
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    w.as_with(
        "bob",
        json!({ "sid": "session-5", "identity_provider": "github" }),
    )
    .org(org)
    .get("/v1/orgs/current")
    .await
    .expect(StatusCode::FORBIDDEN);

    // After a day it is over.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE sign_in_passes SET given_at = given_at - interval '2 days', expires_at = expires_at - interval '1 day'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    w.as_with("bob", sid(6))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_server_reset_turns_every_rule_and_setting_off() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await;
    require_code(&w, &outbox, org, 1).await;
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query("UPDATE users SET email_code_on = true WHERE id = $1")
        .bind(bob.id)
        .execute(&mut c)
        .await
        .unwrap();
    w.as_with("bob", sid(2))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);

    let reset = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!(reset.workspaces, 1);
    assert_eq!(reset.users, 1);
    let r = w
        .as_with("bob", sid(2))
        .org(org)
        .get("/v1/orgs/current/sign-in-rules")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["require_email_code"], json!(false));
    assert_eq!(r.body["allow_github"], json!(true));
    w.as_with("bob", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(
        w.count(
            "audit_events",
            org,
            "kind = 'org.sign_in_rules_reset' AND actor = 'service:server_command'"
        )
        .await,
        1
    );
    let switched: Vec<_> = w
        .account_log(bob.id)
        .await
        .into_iter()
        .filter(|(k, actor, ..)| {
            k == "auth.email_code.switched" && actor == "service:server_command"
        })
        .collect();
    assert_eq!(switched.len(), 1);
    // Read through the API, the event names bob by his public id: no internal id leaves.
    let mine = w
        .as_with("bob", sid(2))
        .get("/v1/me/activity")
        .await
        .expect(StatusCode::OK);
    let me = w
        .as_with("bob", sid(2))
        .get("/v1/me")
        .await
        .expect(StatusCode::OK);
    let event = mine.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "auth.email_code.switched" && e["actor"] == "service:server_command")
        .expect("the reset is in bob's account log")
        .clone();
    assert!(!event.to_string().contains(&bob.id.to_string()), "{event}");
    for v in event["attrs"].as_object().unwrap().values() {
        if let Some(id) = v.get("id") {
            assert_eq!(id, &me.body["user_id"], "{event}");
        }
    }
    // Nothing left to reset.
    let again = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!((again.workspaces, again.users), (0, 0));
}

#[tokio::test]
async fn a_pass_never_lowers_an_owner_or_a_users_own_code() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let alice = w.person("alice").await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    let alice_public = w.user_public(alice.id).await;
    let bob_public = w.user_public(bob.id).await;
    let path = |p: &str| format!("/v1/orgs/current/members/{p}/sign-in-pass");

    // An admin cannot let an owner in without a code.
    prove(&w, &outbox, "carol", 2).await;
    w.as_with("carol", sid(2))
        .org(org)
        .post(&path(&alice_public), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);

    // Bob turns codes on for himself; a pass from an admin does not stand in for them.
    prove(&w, &outbox, "bob", 3).await;
    w.as_with("bob", sid(3))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": true }),
        )
        .await
        .expect(StatusCode::OK);
    let before = outbox.sent().len();
    w.as_with("carol", sid(2))
        .org(org)
        .post(&path(&bob_public), json!({}))
        .await
        .expect(StatusCode::CREATED);
    let sent = outbox.sent();
    assert_eq!(sent.len(), before + 1, "the member is emailed");
    assert_eq!(sent.last().unwrap().to, "bob@acme.test");
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_pass_ends_when_its_giver_could_no_longer_give_it() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    let bob_public = w.user_public(bob.id).await;
    let role = |who: Uuid, role: &'static str| {
        let w = &w;
        async move {
            let mut c = w.pg.admin().await;
            ls_control_plane::db::sql::query(
                "UPDATE memberships SET role = $3 WHERE org_id = $1 AND user_id = $2",
            )
            .bind(org)
            .bind(who)
            .bind(role)
            .execute(&mut c)
            .await
            .unwrap();
        }
    };

    prove(&w, &outbox, "carol", 2).await;
    w.as_with("carol", sid(2))
        .org(org)
        .post(
            &format!("/v1/orgs/current/members/{bob_public}/sign-in-pass"),
            json!({}),
        )
        .await
        .expect(StatusCode::CREATED);
    w.as_with("bob", sid(3))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    // Carol is no longer an admin: the pass she gave stops counting.
    role(carol.id, "member").await;
    w.as_with("bob", sid(4))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    role(carol.id, "admin").await;
    w.as_with("bob", sid(5))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    // Bob is made an owner: an admin's pass never stands in for an owner's code.
    role(bob.id, "owner").await;
    w.as_with("bob", sid(6))
        .org(org)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admins_tighten_the_sign_in_rules_and_only_owners_loosen_them() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let carol = w.person("carol").await;
    w.plant(org, carol.id, "admin").await;
    require_code(&w, &outbox, org, 1).await;
    prove(&w, &outbox, "carol", 2).await;
    let put = |rules: Value| {
        let w = &w;
        async move {
            w.as_with("carol", sid(2))
                .org(org)
                .put("/v1/orgs/current/sign-in-rules", rules)
                .await
        }
    };

    // Dropping the code, or letting GitHub back in, is an owner's call.
    for rules in [
        json!({ "allow_password": true, "allow_google": true, "allow_github": false, "require_email_code": false }),
        json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": true }),
    ] {
        let r = put(rules).await.expect(StatusCode::FORBIDDEN);
        assert!(
            r.body["detail"].as_str().unwrap().contains("owner"),
            "{}",
            r.body
        );
    }
    // Turning Google off tightens them: an admin may.
    put(json!({ "allow_password": true, "allow_google": false, "allow_github": false, "require_email_code": true }))
        .await
        .expect(StatusCode::OK);
    // The owner loosens them.
    w.as_with("alice", sid(1))
        .org(org)
        .put(
            "/v1/orgs/current/sign-in-rules",
            json!({ "allow_password": true, "allow_google": true, "allow_github": true, "require_email_code": false }),
        )
        .await
        .expect(StatusCode::OK);
}
