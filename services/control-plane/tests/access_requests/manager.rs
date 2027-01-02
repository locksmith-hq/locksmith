//! The user's manager is asked first.

use super::*;

/// Vic sees names only and Dana, a developer, may use the development key: what she may use she may give to Vic.
#[tokio::test]
async fn a_request_goes_to_the_users_manager_before_anyone_else() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 120)).await;
    let r = r.expect(StatusCode::CREATED);
    let request = id(&r.body);
    let dana = s.w.user_public(s.dana).await;
    assert_eq!(r.body["asked_first"], json!(dana));
    assert!(r.body["asked_first_name"].is_string());
    assert!(r.body["others_asked_at"].is_string());

    let told = s.told("dana").await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].0, "access_request.sent");
    assert_eq!(s.list("dana", "?for=approval").await, [request]);
    assert_eq!(s.list("dana", "?waiting=true").await, [request]);
    // The others may answer all the same, and are not told yet.
    for who in ["pat", "olga"] {
        assert!(s.told(who).await.is_empty(), "{who}");
        assert_eq!(s.list(who, "?for=approval").await, [request], "{who}");
    }
    s.get("nora", request).await.expect(StatusCode::NOT_FOUND);

    // She may give less time, never more.
    let longer = json!({ "decision": "approve", "minutes": 121 });
    s.act("dana", request, "decision", longer)
        .await
        .expect(StatusCode::BAD_REQUEST);
    let r = s.approve("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "active");
    assert_eq!(r.body["basis"], "manager");
    assert_eq!(
        r.body["asked_first"],
        Value::Null,
        "nobody is asked any more"
    );
    // She sees and ends what she gave, and it is no longer hers to answer.
    s.get("dana", request).await.expect(StatusCode::OK);
    assert_eq!(s.list("dana", "?for=approval").await, Vec::<Uuid>::new());
    s.act("dana", request, "end", json!({}))
        .await
        .expect(StatusCode::OK);
}

#[tokio::test]
async fn a_manager_gives_only_what_they_may_use_for_good_and_never_production() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let nobody = |r: &Reply| {
        assert_eq!(r.body["asked_first"], Value::Null, "{}", r.body);
        assert_eq!(r.body["others_asked_at"], Value::Null);
    };
    // Production: Dana may not give it, so those who may are asked at once and she does not see it.
    let r = s.ask("vic", s.for_key(s.prod, s.prod_key, 60)).await;
    let r = r.expect(StatusCode::CREATED);
    nobody(&r);
    let prod = id(&r.body);
    assert!(s.told("dana").await.is_empty());
    assert_eq!(s.told("pat").await.len(), 1);
    s.get("dana", prod).await.expect(StatusCode::NOT_FOUND);
    s.approve("dana", prod).await.expect(StatusCode::NOT_FOUND);
    // Even while she has it for a while herself.
    let r = s.ask("dana", s.for_key(s.prod, s.prod_key, 60)).await;
    s.approve("pat", id(&r.expect(StatusCode::CREATED).body))
        .await
        .expect(StatusCode::OK);
    s.approve("dana", prod).await.expect(StatusCode::NOT_FOUND);

    // A manager who is an admin of the project gives production too, as that.
    s.act("vic", prod, "withdraw", json!({}))
        .await
        .expect(StatusCode::OK);
    s.reports("vic", "pat").await;
    let r = s.ask("vic", s.for_key(s.prod, s.prod_key, 30)).await;
    let r = r.expect(StatusCode::CREATED);
    assert!(r.body["asked_first"].is_string());
    let r = s.approve("pat", id(&r.body)).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "project_admin");

    // A restricted secret takes whoever may give it to anyone.
    s.reports("vic", "dana").await;
    s.w.exec(
        "UPDATE secrets SET restricted = true WHERE org_id = $1 AND id = $2",
        &[s.org, s.dev_key],
    )
    .await;
    let whole = json!({ "project_id": s.project, "environment_id": s.dev, "minutes": 60, "reason": "set it up" });
    for body in [s.for_key(s.dev, s.dev_key, 60), whole] {
        nobody(&s.ask("vic", body).await.expect(StatusCode::CREATED));
    }
}

/// Nora has no role on the project. What she was given for a while, on a request or by an admin, is not hers to pass on;
/// a grant with no end is.
#[tokio::test]
async fn access_that_ends_is_not_passed_on() {
    let s = shop().await;
    s.reports("vic", "nora").await;
    let nora = s.w.person("nora").await.id;
    let grant = "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, request_id, expires_at) \
                 SELECT $1, $2, $3, $4, $5, CASE WHEN $6 <> $1 THEN $6 END, now() + interval '1 hour'";
    let endless = "UPDATE access_grants SET expires_at = NULL WHERE org_id = $1 AND user_id = $2 AND request_id IS NULL";
    let request = Uuid::now_v7();
    s.w.exec(grant, &[s.org, s.project, s.dev, s.dev_key, nora, request])
        .await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let r = r.expect(StatusCode::CREATED);
    assert_eq!(r.body["asked_first"], Value::Null);
    s.approve("nora", id(&r.body))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.exec(grant, &[s.org, s.project, s.dev, s.dev_key, nora, s.org])
        .await;
    s.approve("nora", id(&r.body))
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.exec(endless, &[s.org, nora]).await;
    let r = s.approve("nora", id(&r.body)).await;
    assert_eq!(r.expect(StatusCode::OK).body["basis"], "manager");
}

#[tokio::test]
async fn the_others_are_asked_when_the_manager_does_not_answer_or_leaves() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let first = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let first = id(&first.expect(StatusCode::CREATED).body);
    assert_eq!(s.told("dana").await.len(), 1);
    assert!(s.told("pat").await.is_empty());
    s.w.exec(
        "UPDATE access_requests SET ask_others_at = now() - interval '1 second' WHERE org_id = $1",
        &[s.org],
    )
    .await;
    let told = s.told("pat").await;
    assert_eq!(told.len(), 1, "{told:?}");
    // The user still asks, not Locksmith, and what is asked for is in the words.
    assert!(
        told[0].1.contains("asks for access to dev / DEV_KEY"),
        "{told:?}"
    );
    assert!(!told[0].1.contains("Locksmith asks"), "{told:?}");
    assert_eq!(s.told("olga").await.len(), 1);
    assert_eq!(s.told("dana").await.len(), 1, "she is not told again");
    assert_eq!(s.told("pat").await.len(), 1, "once");
    let r = s.get("vic", first).await;
    assert!(r.body["asked_first"].is_string());
    assert_eq!(r.body["others_asked_at"], Value::Null);
    // She may still be the one who answers.
    assert_eq!(s.list("dana", "?for=approval").await, [first]);
    let r = s
        .act("dana", first, "decision", json!({ "decision": "deny" }))
        .await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "denied");

    // Leaving hands on what waits at once.
    let whole = json!({ "project_id": s.project, "environment_id": s.dev, "minutes": 60, "reason": "set it up" });
    let r = s.ask("vic", whole).await.expect(StatusCode::CREATED);
    assert!(r.body["asked_first"].is_string());
    assert_eq!(s.told("pat").await.len(), 1);
    let dana = s.w.user_public(s.dana).await;
    s.call("olga")
        .delete(&format!("/v1/orgs/current/members/{dana}"))
        .await;
    assert_eq!(s.told("pat").await.len(), 2);
}

#[tokio::test]
async fn only_the_manager_of_now_may_answer() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let r = s.ask("vic", s.for_key(s.dev, s.dev_key, 60)).await;
    let request = id(&r.expect(StatusCode::CREATED).body);
    s.reports("vic", "nora").await;
    s.get("dana", request).await.expect(StatusCode::NOT_FOUND);
    s.approve("dana", request)
        .await
        .expect(StatusCode::NOT_FOUND);
    // Reporting to somebody gives that somebody nothing: Nora may not use it herself.
    s.approve("nora", request)
        .await
        .expect(StatusCode::NOT_FOUND);
    // Nobody is their own manager, and nobody approves their own.
    s.reports("vic", "vic").await;
    s.approve("vic", request)
        .await
        .expect(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_agents_request_reaches_its_users_manager_once_it_is_sent_on() {
    let s = shop().await;
    s.reports("vic", "dana").await;
    let vic = s.w.person("vic").await.id;
    let bot = s.w.pg.make(s.org).await.user_agent("vic-bot", vic).await;
    let body = json!({ "secret_ids": [s.dev_key], "minutes": 60, "reason": "run it" });
    let r = s.agent_asks(bot, body).await.expect(StatusCode::OK);
    assert_eq!(r.body["state"], "draft");
    let request =
        s.w.internal_id(r.body["request_id"].as_str().unwrap())
            .await;
    assert!(s.told("dana").await.is_empty());
    s.get("dana", request).await.expect(StatusCode::NOT_FOUND);
    let r = s.act("vic", request, "send", json!({})).await;
    assert!(r.expect(StatusCode::OK).body["asked_first"].is_string());
    assert_eq!(s.told("dana").await.len(), 1);
    assert!(s.told("pat").await.is_empty());
    let r = s.approve("dana", request).await.expect(StatusCode::OK);
    assert_eq!(r.body["basis"], "manager");
    assert_eq!(s.sees(bot).await, [s.dev_key]);
}
