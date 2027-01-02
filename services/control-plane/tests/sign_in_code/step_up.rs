//! A change that matters asks for a new code.

use super::*;

/// A change behind a step-up (the paid restore route, say), for the test: `204` once this sign-in entered a code in
/// the last 10 minutes.
async fn guarded(
    axum::extract::State(state): axum::extract::State<ls_control_plane::app::AppState>,
    s: ls_control_plane::auth::HumanSession,
) -> Result<StatusCode, ls_control_plane::problem::ApiError> {
    ls_control_plane::second_step::require_step_up(&state, &s).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A world with a mailer, the shared store when given one, and the guarded change at `/v1/test/guarded`.
async fn guarded_world(codes: Option<Arc<RedisSessions>>) -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let kept = Arc::new(Mutex::new(None));
    let keep = kept.clone();
    let mut w = World::start_with(move |s| {
        let s = s.with_mailer(mailer);
        let s = match codes {
            Some(codes) => s.with_code_store(codes),
            None => s,
        };
        *keep.lock().unwrap() = Some(s.clone());
        s
    })
    .await;
    let state = kept.lock().unwrap().take().unwrap();
    w.app = w.app.clone().merge(
        axum::Router::new()
            .route("/v1/test/guarded", axum::routing::post(guarded))
            .with_state(state),
    );
    (w, outbox)
}

#[tokio::test]
async fn a_step_up_asks_for_a_new_code_even_on_a_proven_sign_in() {
    let (w, outbox) = guarded_world(None).await;
    step_up(&w, &outbox, None).await;
}

#[tokio::test]
async fn a_step_up_asks_for_a_new_code_from_the_shared_store() {
    for mode in [ls_redis::Mode::Plain, ls_redis::Mode::Cluster] {
        let valkey = Valkey::start(mode).await;
        let store = Arc::new(
            RedisSessions::new(
                &valkey.url,
                None,
                mode,
                None,
                &SecretString::from("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
            )
            .unwrap(),
        );
        let (w, outbox) = guarded_world(Some(store)).await;
        step_up(&w, &outbox, Some(&valkey)).await;
    }
}

/// Asked when never proven or proven too long ago, let through after a new code, for this sign-in only.
/// With the shared store (`valkey`), its resend wait is cleared after the first code, as `prove` does in Postgres.
async fn step_up(w: &World, outbox: &Outbox, valkey: Option<&Valkey>) {
    w.person("alice").await;

    // Never proven: asked.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(
        r.body["type"],
        json!("urn:locksmith:problem:step-up-required")
    );

    // Proven just now: let through.
    prove(w, outbox, "alice", 1).await;
    if let Some(v) = valkey {
        v.flush().await;
    }
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);

    // Proven longer ago than 10 minutes: asked again, though the sign-in stays proven.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE proven_sign_ins SET proven_at = proven_at - interval '11 minutes'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    // The plain route sends nothing to a proven sign-in; the step-up route does, and says it is not proven yet.
    let before = outbox.sent().len();
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    assert_eq!(outbox.sent().len(), before);
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/step-up", json!({}))
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(false));
    assert_eq!(outbox.sent().len(), before + 1);
    let code = outbox.last_code();
    w.as_with("alice", sid(1))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
        .expect(StatusCode::OK);
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
    // Another sign-in of the same user is not stepped up by it.
    w.as_with("alice", sid(2))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_account_without_an_email_address_is_told_a_step_up_cannot_reach_it() {
    let (w, outbox) = guarded_world(None).await;
    let r = w
        .as_with(
            "nomail",
            json!({ "sid": "s-1", "email": null, "email_verified": true }),
        )
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:forbidden"));
    assert!(
        r.body["detail"].as_str().unwrap().contains("no"),
        "{}",
        r.body
    );
    assert!(outbox.sent().is_empty());
}

#[tokio::test]
async fn without_email_a_step_up_is_not_asked() {
    let kept = Arc::new(Mutex::new(None));
    let keep = kept.clone();
    let mut w = World::start_with(move |s| {
        *keep.lock().unwrap() = Some(s.clone());
        s
    })
    .await;
    let state = kept.lock().unwrap().take().unwrap();
    w.app = w.app.clone().merge(
        axum::Router::new()
            .route("/v1/test/guarded", axum::routing::post(guarded))
            .with_state(state),
    );
    w.person("alice").await;
    w.as_with("alice", sid(1))
        .post("/v1/test/guarded", json!({}))
        .await
        .expect(StatusCode::NO_CONTENT);
}

/// Making someone an admin or owner, by a role change or an invite, takes a code from the last 10 minutes; anything
/// that gives no more does not, and who may not do it is told that, not asked for a code.
#[tokio::test]
async fn giving_the_admin_or_owner_role_takes_a_fresh_code() {
    let (w, outbox) = world().await;
    let (_, org) = team(&w).await;
    let bob = w.person("bob").await.id;
    let bob_path = format!("/v1/orgs/current/members/{}", w.user_public(bob).await);
    let invites = "/v1/orgs/current/invites";
    let alice = |n: u32| w.as_with("alice", sid(n)).org(org);
    let asked = |r: common::people::Reply| {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert_eq!(
            r.body["type"],
            json!("urn:locksmith:problem:step-up-required"),
            "{}",
            r.body
        );
    };
    for role in ["admin", "owner"] {
        asked(alice(1).patch(&bob_path, json!({ "role": role })).await);
        asked(
            alice(1)
                .post(invites, json!({ "email": "z@example.com", "role": role }))
                .await,
        );
    }
    assert_eq!(w.role_of(org, bob).await.as_deref(), Some("member"));
    // Bob may not at all, so he is not asked.
    let r = w
        .as_with("bob", sid(9))
        .org(org)
        .patch(&bob_path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], json!("urn:locksmith:problem:forbidden"));
    // Nothing more is given: no code.
    alice(1)
        .patch(&bob_path, json!({ "role": "member" }))
        .await
        .expect(StatusCode::OK);
    alice(1)
        .post(
            invites,
            json!({ "email": "m@example.com", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);

    prove(&w, &outbox, "alice", 1).await;
    // Another sign-in of hers has not entered it.
    asked(alice(2).patch(&bob_path, json!({ "role": "admin" })).await);
    alice(1)
        .post(
            invites,
            json!({ "email": "z@example.com", "role": "admin" }),
        )
        .await
        .expect(StatusCode::CREATED);
    alice(1)
        .patch(&bob_path, json!({ "role": "owner" }))
        .await
        .expect(StatusCode::OK);
    // Taking a role down asks nothing, however long ago the code was.
    let mut c = w.pg.admin().await;
    ls_control_plane::db::sql::query(
        "UPDATE proven_sign_ins SET proven_at = proven_at - interval '11 minutes'",
    )
    .execute(&mut c)
    .await
    .unwrap();
    alice(1)
        .patch(&bob_path, json!({ "role": "admin" }))
        .await
        .expect(StatusCode::OK);
    asked(alice(1).patch(&bob_path, json!({ "role": "owner" })).await);
}

#[tokio::test]
async fn a_service_account_gets_a_secret_and_a_way_in_only_with_a_fresh_code() {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| {
        let own = ls_control_plane::app::AgentOAuth::new("https://console.example.test", None);
        s.with_mailer(mailer).with_agent_oauth(own)
    })
    .await;
    let (_, org) = team(&w).await;
    let place = w.pg.make(org).await.place("shop", "dev").await;
    let alice = || w.as_with("alice", sid(1)).org(org);
    let made = alice()
        .post("/v1/service-accounts", json!({ "name": "deploy" }))
        .await
        .expect(StatusCode::CREATED);
    let account = format!("/v1/service-accounts/{}", made.body["id"].as_str().unwrap());
    let asks = [
        (
            format!("{account}/grants"),
            json!({ "project_id": place.project, "environment_id": place.env }),
        ),
        (
            format!("{account}/trusts"),
            json!({ "platform": "github", "repository": "acme/shop", "repository_id": "42", "branch": "main" }),
        ),
    ];
    for (url, body) in &asks {
        let kind = |r: common::people::Reply| r.expect(StatusCode::FORBIDDEN).body["type"].clone();
        assert_eq!(
            kind(alice().post(url, body.clone()).await),
            "urn:locksmith:problem:step-up-required"
        );
        // Bob may not at all, so he is not asked.
        let bob = w.as_with("bob", sid(9)).org(org);
        assert_ne!(
            kind(bob.post(url, body.clone()).await),
            "urn:locksmith:problem:step-up-required"
        );
    }
    for table in ["service_account_grants", "service_account_trusts"] {
        assert_eq!(w.count(table, org, "true").await, 0, "{table}");
    }
    prove(&w, &outbox, "alice", 1).await;
    for (url, body) in &asks {
        alice()
            .post(url, body.clone())
            .await
            .expect(StatusCode::CREATED);
    }
}

/// A mailer the provider always refuses.
struct Refusing;

impl Mailer for Refusing {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, _mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            Err(ls_control_plane::notify::mailer::MailError {
                code: ls_control_plane::notify::mailer::MailErrorCode::Rejected,
                permanent: true,
            })
        })
    }
}

#[tokio::test]
async fn the_code_guessing_email_goes_once_to_a_verified_address_only() {
    use ls_control_plane::notify::account::{SendError, send_sign_in_alert};
    let (w, outbox) = world().await;
    let ada = w.person("ada").await;
    let db = w.pg.app_db(Default::default());
    let at = time::OffsetDateTime::now_utc();
    let mut c = w.pg.admin().await;
    let verified = |on: bool| {
        ls_control_plane::db::sql::query("UPDATE users SET email_verified = $2 WHERE id = $1")
            .bind(ada.id)
            .bind(on)
    };

    // No verified address: nothing is sent.
    verified(false).execute(&mut c).await.unwrap();
    let sent = send_sign_in_alert(&db, outbox.as_ref(), None, ada.id, 3, at, "k-1").await;
    assert_eq!(sent, Ok(false));
    assert!(outbox.sent().is_empty());

    // Verified: one email, to that address, with the caller's key. The read runs with only Ada's account bound.
    verified(true).execute(&mut c).await.unwrap();
    let sent = send_sign_in_alert(&db, outbox.as_ref(), None, ada.id, 3, at, "k-2").await;
    assert_eq!(sent, Ok(true));
    let mails = outbox.sent();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to, "ada@acme.test");
    assert_eq!(mails[0].idempotency_key, "k-2");
    assert!(mails[0].subject.contains("Repeated failed sign-ins"));

    // The provider refuses: the caller hears it by name.
    let sent = send_sign_in_alert(&db, &Refusing, None, ada.id, 3, at, "k-3").await;
    assert_eq!(sent, Err(SendError::Mail));
}
