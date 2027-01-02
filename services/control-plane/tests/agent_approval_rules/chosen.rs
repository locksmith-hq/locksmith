//! Chosen approvers, and calls that need two.

use super::*;

/// Chooses who approves agents' calls in an environment, as a build with that feature does: it replaces the two functions
/// of migration 0191. `None`: nobody was chosen.
async fn choose(w: &World, environments: &[(Uuid, &[Uuid])]) {
    let quoted = |ids: Vec<String>| {
        if ids.is_empty() {
            "SELECT NULL::uuid, NULL::uuid WHERE false".to_owned()
        } else {
            format!("VALUES {}", ids.join(", "))
        }
    };
    let places = quoted(
        environments
            .iter()
            .map(|(e, _)| format!("('{e}'::uuid, NULL::uuid)"))
            .collect(),
    );
    let users = quoted(
        environments
            .iter()
            .flat_map(|(e, users)| {
                users
                    .iter()
                    .map(move |u| format!("('{e}'::uuid, '{u}'::uuid)"))
            })
            .collect(),
    );
    let mut c = w.pg.admin().await;
    for (name, returns, body) in [
        (
            "agent_calls_routed",
            "boolean",
            format!("SELECT environment IN (SELECT x.e FROM ({places}) x (e, u))"),
        ),
        (
            "agent_call_approvers",
            "SETOF uuid",
            format!("SELECT x.u FROM ({users}) x (e, u) WHERE x.e = environment"),
        ),
    ] {
        let made = format!(
            "CREATE OR REPLACE FUNCTION {name}(environment uuid) RETURNS {returns} LANGUAGE sql STABLE AS $f$ {body} $f$"
        );
        sql::query(sqlx_core::sql_str::AssertSqlSafe(made))
            .execute(&mut c)
            .await
            .unwrap();
    }
}

fn id_of(environment: &str) -> Uuid {
    environment.rsplit('/').next().unwrap().parse().unwrap()
}

async fn approvals_of(w: &World, who: &str, org: Uuid) -> Vec<Value> {
    let r = as_in(w, who, org).get(APPROVALS).await;
    r.expect(StatusCode::OK).body["items"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn chosen_approvers_decide_in_place_of_the_agents_own_user() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    member(&w, x.id, "mia", "member").await;
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);

    // Nobody chosen: carol's own limit asks carol, and dana sees nothing.
    let (_, before) = hold(&w, x.id, bot, key, '1').await;
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    assert_eq!(
        approvals_of(&w, "carol", x.id).await[0]["chosen_approvers"],
        false
    );
    as_in(&w, "dana", x.id)
        .post(&format!("{APPROVALS}/{before}/approve"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_in(&w, "carol", x.id)
        .post(&format!("{APPROVALS}/{before}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);

    // Who is told is settled when the event is read, so before anybody is chosen.
    assert_eq!(told(&w, "dana", x.id).await, 0);

    choose(&w, &[(environment, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '2').await;
    // Dana, the owner and admin who may decide too, and carol, who may refuse, are told; nobody else is.
    for (who, times) in [
        ("dana", 1),
        ("olga", 1),
        ("adam", 1),
        ("carol", 2),
        ("mia", 0),
    ] {
        assert_eq!(told(&w, who, x.id).await, times, "{who}");
    }
    let mine = approvals_of(&w, "carol", x.id).await;
    assert_eq!(
        (&mine[0]["chosen_approvers"], &mine[0]["can_approve"]),
        (&json!(true), &json!(false))
    );
    assert!(approvals_of(&w, "mia", x.id).await.is_empty());
    for answer in ["approve", "deny"] {
        as_in(&w, "mia", x.id)
            .post(&format!("{APPROVALS}/{held}/{answer}"), json!({}))
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "dana", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(hold(&w, x.id, bot, key, '2').await.0, "pass");

    // She may refuse one too, and so may carol.
    for (call, who) in [('3', "dana"), ('4', "carol")] {
        let (_, held) = hold(&w, x.id, bot, key, call).await;
        as_in(&w, who, x.id)
            .post(&format!("{APPROVALS}/{held}/deny"), json!({}))
            .await
            .expect(StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, key, call).await.0, "denied");
    }

    // Everybody chosen has left: it does not go back to carol.
    choose(&w, &[(environment, &[])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '5').await;
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    let ok = approves(&w, "adam", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

#[tokio::test]
async fn a_chosen_approver_does_not_approve_for_their_own_agent() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let carol: Uuid = sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1")
        .bind(bot)
        .fetch_one(&mut w.pg.admin().await)
        .await
        .unwrap();
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);
    choose(&w, &[(environment, &[carol])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let r = approves(&w, "carol", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "olga", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

/// A binding can combine keys of two environments: being chosen for one says nothing of the other.
#[tokio::test]
async fn a_chosen_approver_needs_every_environment_the_call_uses() {
    let (w, x, bot, _) = start().await;
    let username = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    let password = {
        let mut m = w.pg.make(x.id).await;
        let env = m.place("live", "production").await.env;
        m.secret(env, "password").await
    };
    as_in(&w, "olga", x.id)
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "basic", "spec": {
                "secret_id": password, "origin": "https://api.stripe.com", "auth": "basic",
                "username": { "secret_id": username },
            } }),
        )
        .await
        .expect(StatusCode::CREATED);
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let first = id_of(&environment_of(&w, username).await);
    let second = id_of(&environment_of(&w, password).await);

    choose(&w, &[(first, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, username, '1').await;
    assert!(approvals_of(&w, "dana", x.id).await.is_empty());
    assert_eq!(told(&w, "dana", x.id).await, 0);
    for who in ["dana", "carol"] {
        as_in(&w, who, x.id)
            .post(&format!("{APPROVALS}/{held}/approve"), json!({}))
            .await
            .expect(StatusCode::FORBIDDEN);
    }

    choose(&w, &[(first, &[dana]), (second, &[dana])]).await;
    let ok = approves(&w, "dana", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);
}

#[tokio::test]
async fn choosing_approvers_ends_what_others_let_through() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let dana = member(&w, x.id, "dana", "member").await;
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let environment = id_of(&environment_of(&w, key).await);
    let day = json!({ "scope": "rule", "hours": 24 });
    let end = async || {
        w.pg.app_db(Default::default())
            .with_org(x.id, move |c| {
                Box::pin(async move {
                    ls_control_plane::api::end_passes_after_choosing(c, environment).await
                })
            })
            .await
            .unwrap();
    };
    // (who approves, chosen before, chosen after, whether the pass still holds)
    for (who, before, after, holds) in [
        ("carol", None, Some(vec![dana]), false),
        ("dana", Some(vec![dana]), Some(vec![dana]), true),
        ("dana", Some(vec![dana]), Some(vec![]), false),
        ("adam", Some(vec![dana]), Some(vec![]), true),
    ] {
        let set = async |chosen: &Option<Vec<Uuid>>| match chosen {
            Some(users) => choose(&w, &[(environment, users)]).await,
            None => choose(&w, &[]).await,
        };
        set(&before).await;
        let (_, held) = hold(&w, x.id, bot, key, '1').await;
        let ok = approves(&w, who, x.id, &held, day.clone()).await;
        assert_eq!(ok, StatusCode::OK, "{who}");
        set(&after).await;
        end().await;
        let now = hold(&w, x.id, bot, key, '1').await.0;
        assert_eq!(now == "pass", holds, "{who}: {now}");
        sql::query("DELETE FROM agent_approvals WHERE org_id = $1")
            .bind(x.id)
            .execute(&mut w.pg.admin().await)
            .await
            .unwrap();
    }
}

/// Every extra role holds `agents.approve`.
struct Approves;

impl ls_control_plane::authz::roles::RoleSource for Approves {
    fn keys<'a>(
        &'a self,
        _: &'a mut sql::PgConnection,
        _: Uuid,
    ) -> ls_control_plane::project_access::AccessFuture<'a, Vec<String>> {
        Box::pin(async { Ok(vec![Permission::AgentsApprove.key().to_owned()]) })
    }
}

#[tokio::test]
async fn a_role_that_approves_agents_calls_only_refuses_where_others_were_chosen() {
    let w = World::start_with(|s| {
        s.with_project_access(Arc::new(RowAccess))
            .with_mcp_check(Arc::new(FakeCheck::default()))
            .with_service_token(ServiceToken::new(secrecy::SecretString::from(TOKEN)))
            .with_role_source(Arc::new(Approves))
    })
    .await;
    let x = workspace(&w, "roles").await;
    let key = x.secrets[0];
    let carol = member(&w, x.id, "carol", "member").await;
    let dana = member(&w, x.id, "dana", "member").await;
    let mia = member(&w, x.id, "mia", "member").await;
    let bot = agent(&w, x.id, "bot", Some(carol)).await;
    w.exec(
        "INSERT INTO member_roles (org_id, user_id, role_id) VALUES ($1, $2, $3)",
        &[x.id, mia, Uuid::from_u128(1)],
    )
    .await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    assert_eq!(
        approves(&w, "mia", x.id, &held, json!({})).await,
        StatusCode::OK
    );

    let environment = id_of(&environment_of(&w, key).await);
    choose(&w, &[(environment, &[dana])]).await;
    let (_, held) = hold(&w, x.id, bot, key, '2').await;
    assert_eq!(approvals_of(&w, "mia", x.id).await[0]["can_approve"], false);
    let r = approves(&w, "mia", x.id, &held, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    as_in(&w, "mia", x.id)
        .post(&format!("{APPROVALS}/{held}/deny"), json!({}))
        .await
        .expect(StatusCode::OK);
}

/// Asks for `needed` approvals of every held call, one from each user, as a build with approval policies does: it replaces
/// the three functions of migration 0192.
async fn need(w: &World, needed: i32) {
    let mut c = w.pg.admin().await;
    for made in [
        "CREATE TABLE test_votes (approval uuid, voter uuid, note text, PRIMARY KEY (approval, voter))".to_owned(),
        "GRANT SELECT, INSERT ON test_votes TO locksmith_app".to_owned(),
        "CREATE OR REPLACE FUNCTION agent_call_may_approve(approval uuid, voter uuid) RETURNS boolean LANGUAGE sql STABLE \
         AS $f$ SELECT NOT EXISTS (SELECT 1 FROM test_votes v WHERE v.approval = $1 AND v.voter = $2) $f$"
            .to_owned(),
        format!(
            "CREATE OR REPLACE FUNCTION agent_call_approve(approval uuid, voter uuid, note text, OUT complete boolean, \
             OUT notes text) LANGUAGE sql VOLATILE AS $f$ INSERT INTO test_votes VALUES ($1, $2, $3); \
             SELECT count(*) >= {needed}, string_agg(v.note, ' ' ORDER BY v.note) FROM test_votes v WHERE v.approval = $1 $f$"
        ),
        format!(
            "CREATE OR REPLACE FUNCTION agent_call_approvals(approval uuid, OUT needed integer, OUT given integer) \
             LANGUAGE sql STABLE AS $f$ SELECT {needed}, count(*)::integer FROM test_votes v WHERE v.approval = $1 $f$"
        ),
    ] {
        sql::query(sqlx_core::sql_str::AssertSqlSafe(made))
            .execute(&mut c)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_call_that_needs_two_approvals_waits_for_both() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let limits = format!("/v1/agents/{bot}/limits");
    put(&w, "olga", x.id, &limits, asks()).await;
    need(&w, 2).await;
    let (_, one) = hold(&w, x.id, bot, key, '1').await;
    let mine = &approvals_of(&w, "adam", x.id).await[0];
    assert_eq!(
        (&mine["approvals_needed"], &mine["approvals_given"]),
        (&json!(2), &json!(0))
    );
    // Not for a while: the others would not know for how long.
    let longer = json!({ "scope": "rule", "minutes": 60 });
    let approve = async |approval: &str, body: Value| {
        let uri = format!("{APPROVALS}/{approval}/approve");
        as_in(&w, "adam", x.id).post(&uri, body).await.status
    };
    assert_eq!(approve(&one, longer).await, StatusCode::BAD_REQUEST);

    let first = as_in(&w, "adam", x.id)
        .post(
            &format!("{APPROVALS}/{one}/approve"),
            json!({ "note": "Checked the amount." }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        (
            &first["state"],
            &first["approvals_given"],
            &first["can_approve"]
        ),
        (&json!("open"), &json!(1), &json!(false))
    );
    assert_ne!(hold(&w, x.id, bot, key, '1').await.0, "pass");
    // One user is one approval.
    let again = approves(&w, "adam", x.id, &one, json!({})).await;
    assert_eq!(again, StatusCode::FORBIDDEN);
    let last = as_in(&w, "olga", x.id)
        .post(
            &format!("{APPROVALS}/{one}/approve"),
            json!({ "note": "Fine." }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    // What the others wrote is kept with the last note.
    assert_eq!(
        (&last["state"], &last["decision_note"]),
        (&json!("approved"), &json!("Checked the amount. Fine."))
    );
    assert_eq!(hold(&w, x.id, bot, key, '1').await.0, "pass");

    // A connection is approved for an hour at most, and one refusal is enough.
    put(&w, "olga", x.id, &limits, asks_kinds()).await;
    let r = held(&w, x.id, bot, key, &database(), '2').await;
    let login = r.body["approval_id"].as_str().unwrap().to_owned();
    for (minutes, says) in [(240, StatusCode::BAD_REQUEST), (60, StatusCode::OK)] {
        let body = json!({ "scope": "rule", "minutes": minutes });
        assert_eq!(approve(&login, body).await, says);
    }
    let no = as_in(&w, "olga", x.id)
        .post(&format!("{APPROVALS}/{login}/deny"), json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(no["state"], "denied");
}
