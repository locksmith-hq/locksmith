//! Codes from an authenticator app.

use super::*;

/// [`world`] with the agent signing key, which authenticator apps need; `mail` false leaves out the mailer.
async fn app_world(mail: bool) -> (World, Arc<Outbox>) {
    let outbox = Arc::new(Outbox::default());
    let mailer: Arc<dyn Mailer> = outbox.clone();
    let w = World::start_with(move |s| {
        let signer =
            ls_agent_token::AgentTokenSigner::from_seed(zeroize::Zeroizing::new([7u8; 32]))
                .unwrap();
        let s = s.with_agent_signer(signer);
        if mail { s.with_mailer(mailer) } else { s }
    })
    .await;
    (w, outbox)
}

/// What an authenticator app shows for `key`, `steps` of 30 seconds from now.
fn app_code(key: &str, steps: i64) -> String {
    let secret = data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap();
    let step = time::OffsetDateTime::now_utc().unix_timestamp() / 30 + steps;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret);
    let tag = aws_lc_rs::hmac::sign(&key, &step.to_be_bytes());
    let tag = tag.as_ref();
    let at = usize::from(tag[19] & 0x0f);
    let word = u32::from_be_bytes(tag[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", word % 1_000_000)
}

/// Set up `subject`'s authenticator in sign-in `n`: its setup key and recovery codes.
async fn add_app(w: &World, subject: &str, n: u32) -> (String, Vec<String>) {
    let r = w
        .as_with(subject, sid(n))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::CREATED);
    let key = r.body["setup_key"].as_str().unwrap().to_owned();
    assert!(
        r.body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Locksmith:")
    );
    let r = w
        .as_with(subject, sid(n))
        .post(
            "/v1/me/authenticator/confirm",
            json!({ "code": app_code(&key, 0) }),
        )
        .await
        .expect(StatusCode::OK);
    let codes: Vec<String> = serde_json::from_value(r.body["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    (key, codes)
}

async fn enter(w: &World, subject: &str, n: u32, code: &str) -> common::people::Reply {
    w.as_with(subject, sid(n))
        .post("/v1/me/sign-in-code/verify", json!({ "code": code }))
        .await
}

#[tokio::test]
async fn an_authenticator_app_takes_over_from_email_codes() {
    let (w, outbox) = app_world(true).await;
    let alice = w.person("alice").await;
    // A signed-in console alone is not enough to add one: a code by email first.
    let r = w
        .as_with("alice", sid(1))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:step-up-required");
    prove(&w, &outbox, "alice", 1).await;
    let (key, recovery) = add_app(&w, "alice", 1).await;
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "An authenticator app was added to your Locksmith account"
    );
    let stored: Vec<u8> = ls_control_plane::db::sql::query_scalar(
        "SELECT sealed_secret FROM authenticators WHERE user_id = $1",
    )
    .bind(alice.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    let plain = data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap();
    assert!(!stored.windows(plain.len()).any(|x| x == plain));

    // A new sign-in is asked for a code, and none is sent by email.
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let mails = outbox.sent().len();
    for path in ["/v1/me/sign-in-code", "/v1/me/sign-in-code/step-up"] {
        w.as_with("alice", sid(2))
            .post(path, json!({}))
            .await
            .expect(StatusCode::CONFLICT);
    }
    assert_eq!(outbox.sent().len(), mails);
    let r = w
        .as_with("alice", sid(2))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["authenticator"], json!(true));
    assert_eq!(r.body["can_add_authenticator"], json!(false));
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    assert_eq!(r.body["recovery_codes_left"], json!(10));

    // The code that turned it on does not work twice; the next one does, once.
    enter(&w, "alice", 2, &app_code(&key, 0))
        .await
        .expect(StatusCode::BAD_REQUEST);
    let next = app_code(&key, 1);
    let r = enter(&w, "alice", 2, &next).await.expect(StatusCode::OK);
    assert_eq!(r.body["proven"], json!(true));
    w.as_with("alice", sid(2))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    enter(&w, "alice", 3, &next)
        .await
        .expect(StatusCode::BAD_REQUEST);

    // A recovery code works once, however it is typed, and the user hears of it.
    let typed = recovery[0].to_lowercase().replace('-', " ");
    let r = enter(&w, "alice", 3, &typed).await.expect(StatusCode::OK);
    assert_eq!(r.body["recovery_codes_left"], json!(9));
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "Someone signed in to your Locksmith account with a recovery code"
    );
    enter(&w, "alice", 4, &recovery[0])
        .await
        .expect(StatusCode::BAD_REQUEST);

    // Another cannot be added over it; removing it needs a recent code and brings email back.
    w.as_with("alice", sid(3))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::CONFLICT);
    w.as_with("alice", sid(4))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::FORBIDDEN);
    let r = w
        .as_with("alice", sid(3))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["authenticator"], json!(false));
    assert_eq!(r.body["ask_every_sign_in"], json!(true));
    let emptied: bool = ls_control_plane::db::sql::query_scalar(
        "SELECT bool_and(sealed_secret IS NULL AND recovery_hashes = '{}') FROM authenticators",
    )
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert!(emptied);
    enter(&w, "alice", 4, &recovery[1])
        .await
        .expect(StatusCode::BAD_REQUEST);
    prove(&w, &outbox, "alice", 4).await;

    let log = w.account_log(alice.id).await;
    let kinds: Vec<&str> = log
        .iter()
        .map(|(k, ..)| k.as_str())
        .filter(|k| k.starts_with("auth.authenticator") || k.starts_with("auth.recovery"))
        .collect();
    assert_eq!(
        kinds,
        [
            "auth.authenticator.added",
            "auth.authenticator.passed",
            "auth.recovery_code.used",
            "auth.authenticator.removed"
        ]
    );
}

#[tokio::test]
async fn wrong_authenticator_codes_lock_it_for_a_while() {
    let (w, outbox) = app_world(true).await;
    let alice = w.person("alice").await;
    prove(&w, &outbox, "alice", 1).await;
    let (key, recovery) = add_app(&w, "alice", 1).await;
    // A code that is neither now's nor a neighbour's.
    let wrong = (0..)
        .map(|n| format!("{n:06}"))
        .find(|c| (-3..=3).all(|s| app_code(&key, s) != *c))
        .unwrap();
    for left in (1..5).rev() {
        let r = enter(&w, "alice", 2, &wrong)
            .await
            .expect(StatusCode::BAD_REQUEST);
        let detail = r.body["detail"].as_str().unwrap();
        assert!(detail.contains(&format!("{left} tr")), "{detail}");
    }
    enter(&w, "alice", 2, &wrong)
        .await
        .expect(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        outbox.sent().last().unwrap().subject,
        "Someone entered 5 wrong codes for your Locksmith account"
    );
    let outcome: String = ls_control_plane::db::sql::query_scalar(
        "SELECT outcome FROM account_events WHERE user_id = $1 AND kind = 'auth.authenticator.failed'",
    )
    .bind(alice.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(outcome, "denied");
    // Right codes are refused too until the lock ends, from any sign-in.
    for code in [app_code(&key, 1), recovery[0].clone()] {
        enter(&w, "alice", 3, &code)
            .await
            .expect(StatusCode::TOO_MANY_REQUESTS);
    }
    ls_control_plane::db::sql::query(
        "UPDATE authenticators SET tries_since = tries_since - interval '15 minutes'",
    )
    .execute(&mut w.pg.admin().await)
    .await
    .unwrap();
    enter(&w, "alice", 3, &app_code(&key, 1))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_waiting_setup_takes_no_guesses_from_another_sign_in_and_closes_after_five() {
    let (w, _) = app_world(false).await;
    let alice = w.person("alice").await;
    let start = async || {
        let r = w
            .as_with("alice", sid(1))
            .post("/v1/me/authenticator", json!({}))
            .await
            .expect(StatusCode::CREATED);
        r.body["setup_key"].as_str().unwrap().to_owned()
    };
    let confirm = async |n: u32, code: &str| {
        w.as_with("alice", sid(n))
            .post("/v1/me/authenticator/confirm", json!({ "code": code }))
            .await
    };
    let key = start().await;
    // Another sign-in of the same user cannot finish it, not even with the right code.
    confirm(2, &app_code(&key, 0))
        .await
        .expect(StatusCode::CONFLICT);
    // Five wrong codes close it, so the right one is refused too.
    let wrong = app_code(&key, 100);
    for _ in 0..5 {
        confirm(1, &wrong).await.expect(StatusCode::BAD_REQUEST);
    }
    confirm(1, &app_code(&key, 0))
        .await
        .expect(StatusCode::CONFLICT);
    let log = w.account_log(alice.id).await;
    assert!(log.iter().all(|(k, ..)| k != "auth.authenticator.added"));

    let key = start().await;
    confirm(1, &wrong).await.expect(StatusCode::BAD_REQUEST);
    confirm(1, &app_code(&key, 0)).await.expect(StatusCode::OK);
    // The wrong code of the setup does not count against the app.
    let left = enter(&w, "alice", 2, "000000").await;
    assert_eq!(left.status, StatusCode::BAD_REQUEST);
    assert!(
        left.body.to_string().contains("4 tries left"),
        "{}",
        left.body
    );
}

#[tokio::test]
async fn an_authenticator_works_without_email_and_the_server_reset_removes_it() {
    let (w, _) = app_world(false).await;
    let alice = w.person("alice").await;
    let (_, recovery) = add_app(&w, "alice", 1).await;
    // Changes that need a recent code ask for one now, though this server sends no email.
    w.as_with("alice", sid(2))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::FORBIDDEN);
    enter(&w, "alice", 2, &recovery[0])
        .await
        .expect(StatusCode::OK);
    // With no way left to get a code, removing it stops asking.
    let r = w
        .as_with("alice", sid(2))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["ask_every_sign_in"], json!(false));
    // Nor can it be turned on again, though this sign-in is still proven: the next one could get no code.
    w.as_with("alice", sid(2))
        .put(
            "/v1/me/sign-in-code/setting",
            json!({ "ask_every_sign_in": true }),
        )
        .await
        .expect(StatusCode::CONFLICT);
    w.as_with("alice", sid(3))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);

    add_app(&w, "alice", 3).await;
    w.as_with("alice", sid(4))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::FORBIDDEN);
    let reset = ls_control_plane::sign_in_reset::run(w.pg.bootstrap())
        .await
        .unwrap();
    assert_eq!((reset.users, reset.authenticators), (1, 1));
    w.as_with("alice", sid(4))
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    let removed = w
        .account_log(alice.id)
        .await
        .into_iter()
        .filter(|(k, actor, ..)| {
            k == "auth.authenticator.removed" && actor == "service:server_command"
        })
        .count();
    assert_eq!(removed, 1);
}

#[tokio::test]
async fn after_the_signing_key_is_replaced_recovery_codes_work_where_no_email_can() {
    for mail in [false, true] {
        let (w, outbox) = app_world(mail).await;
        w.person("alice").await;
        if mail {
            prove(&w, &outbox, "alice", 1).await;
        }
        let (key, recovery) = add_app(&w, "alice", 1).await;
        // What a new key does to a stored secret: it no longer opens.
        ls_control_plane::db::sql::query("UPDATE authenticators SET sealed_secret = '\\x00'")
            .execute(&mut w.pg.admin().await)
            .await
            .unwrap();
        if mail {
            // Codes come by email again, as if no app was set up.
            prove(&w, &outbox, "alice", 2).await;
            continue;
        }
        enter(&w, "alice", 2, &app_code(&key, 1))
            .await
            .expect(StatusCode::BAD_REQUEST);
        enter(&w, "alice", 2, &recovery[0])
            .await
            .expect(StatusCode::OK);
        w.as_with("alice", sid(2))
            .delete("/v1/me/authenticator")
            .await
            .expect(StatusCode::OK);
        add_app(&w, "alice", 2).await;
    }
}

/// The agent signing key also protects authenticator secrets: replacing it moves every one to the new key, so the old
/// key can be dropped and nobody sets up their app again.
#[tokio::test]
async fn replacing_the_agent_signing_key_keeps_every_authenticator() {
    let (w, outbox) = app_world(true).await;
    let mut apps = Vec::new();
    for (n, who) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        w.person(who).await;
        prove(&w, &outbox, who, n).await;
        apps.push((who, add_app(&w, who, n).await.0));
    }
    // One that was removed is left alone.
    w.as_with("carol", sid(3))
        .delete("/v1/me/authenticator")
        .await
        .expect(StatusCode::OK);
    apps.pop();
    let secrets = || async {
        let rows: Vec<Vec<u8>> = ls_control_plane::db::sql::query_scalar(
            "SELECT sealed_secret FROM authenticators WHERE removed_at IS NULL ORDER BY user_id",
        )
        .fetch_all(&mut w.pg.admin().await)
        .await
        .unwrap();
        rows
    };
    let b64 = |b: u8| data_encoding::BASE64.encode(&[b; 32]);
    let (old, new) = (b64(7), b64(8));
    let pg = &w.pg;
    let reseal = |keys: String| async move {
        let signer = ls_agent_token::AgentTokenSigner::from_base64_seed(&keys).unwrap();
        ls_control_plane::authenticator::reseal_all(
            &pg.app_db(Default::default()),
            Arc::new(signer),
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"))
    };
    let before = secrets().await;
    assert_eq!(before.len(), 2);

    // The new key is trusted but does not sign yet: nothing moves.
    assert_eq!(reseal(format!("{old},{new}")).await, 2);
    assert_eq!(secrets().await, before);
    // One that cannot move does not stop the others, and the answer says the old key must stay.
    let mut admin = pg.admin().await;
    let first: Uuid = ls_control_plane::db::sql::query_scalar(
        "SELECT user_id FROM authenticators WHERE removed_at IS NULL ORDER BY user_id LIMIT 1",
    )
    .fetch_one(&mut admin)
    .await
    .unwrap();
    for statement in [
        "CREATE FUNCTION stuck() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'stuck'; END $$".to_owned(),
        format!(
            "CREATE TRIGGER stuck BEFORE UPDATE ON authenticators FOR EACH ROW \
             WHEN (OLD.user_id = '{first}') EXECUTE FUNCTION stuck()"
        ),
    ] {
        ls_control_plane::db::sql::query(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&mut admin)
            .await
            .unwrap();
    }
    let signer = ls_agent_token::AgentTokenSigner::from_base64_seed(&format!("{new},{old}"));
    let stopped = ls_control_plane::authenticator::reseal_all(
        &pg.app_db(Default::default()),
        Arc::new(signer.unwrap()),
    )
    .await;
    assert!(stopped.is_err());
    let partly = secrets().await;
    assert_eq!(partly[0], before[0]);
    assert_ne!(partly[1], before[1]);
    ls_control_plane::db::sql::query("DROP TRIGGER stuck ON authenticators")
        .execute(&mut admin)
        .await
        .unwrap();
    // It takes over: every secret moves, once.
    assert_eq!(reseal(format!("{new},{old}")).await, 2);
    let moved = secrets().await;
    assert!(moved.iter().all(|s| !before.contains(s)));
    assert_eq!(reseal(new.clone()).await, 2);
    assert_eq!(secrets().await, moved);

    // Back to the key this server has: the new key alone opened them, and each app still shows the right codes.
    reseal(format!("{old},{new}")).await;
    for (n, (who, key)) in (4..).zip(&apps) {
        enter(&w, who, n, &app_code(key, 1))
            .await
            .expect(StatusCode::OK);
    }
}

#[tokio::test]
async fn without_the_agent_signing_key_there_is_no_authenticator() {
    let (w, outbox) = world().await;
    w.person("alice").await;
    prove(&w, &outbox, "alice", 1).await;
    w.as_with("alice", sid(1))
        .post("/v1/me/authenticator", json!({}))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
    let r = w
        .as_with("alice", sid(1))
        .get("/v1/me/sign-in-code")
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["can_add_authenticator"], json!(false));
}
