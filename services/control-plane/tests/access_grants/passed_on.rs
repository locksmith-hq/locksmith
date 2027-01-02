//! Access that was passed on, and requests that add to it.

use super::*;

/// What a user passes on to an agent identity from a grant of their own ends with that grant; what someone gives by
/// their role stays.
#[tokio::test]
async fn what_was_passed_on_ends_with_the_access_it_came_from() {
    let t = Team::new(true).await;
    let ci = t.agent_identity("ci").await;
    let (project, env) = (t.project, t.dev_env);
    let to_bob = |target: Value| {
        let mut body = json!({ "user_id": t.bob_p, "project_id": project, "environment_id": env });
        body.as_object_mut()
            .unwrap()
            .extend(target.as_object().unwrap().clone());
        body
    };
    let key = |secret: Uuid| json!({ "agents": [ci], "targets": [{ "project_id": project, "environment_id": env, "secret_id": secret }] });
    let whole =
        json!({ "agents": [ci], "targets": [{ "project_id": project, "environment_id": env }] });
    let (w, org) = (&t.w, t.org);
    let withdraw = |grant: Uuid| {
        let path = format!("/v1/access-grants/{grant}");
        async move {
            w.as_("olga")
                .org(org)
                .delete(&path)
                .await
                .expect(StatusCode::NO_CONTENT);
        }
    };

    // One key: it ends when bob's grant is withdrawn, leaves the lists, and works again when bob gets it back.
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.api_key })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    t.give_many("bob", key(t.api_key))
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    withdraw(given).await;
    assert!(t.gateway_sees(ci).await.is_empty());
    assert!(t.grants(ci).await.is_empty());
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.api_key })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);

    // An owner gives the same key: it no longer depends on bob.
    t.give_many("olga", key(t.api_key))
        .await
        .expect(StatusCode::CREATED);
    withdraw(given).await;
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);

    // A whole environment, for a while: it ends at that moment, and what the agent has of its own stays.
    let given = t.give("olga", to_bob(json!({}))).await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    t.give_many("bob", whole).await.expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));
    let mut c = t.w.pg.admin().await;
    sql::query("UPDATE access_grants SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(given)
        .execute(&mut c)
        .await
        .unwrap();
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    assert!(
        t.items("olga", "/v1/agent-scope-grants").await.is_empty(),
        "a grant that ended with its giver is not listed"
    );

    // One that ended does not stand in the way of giving the key again on the agent's own page.
    let given = t
        .give("olga", to_bob(json!({ "secret_id": t.db_url })))
        .await;
    let given = id(&given.expect(StatusCode::CREATED).body);
    let own = format!("/v1/agents/{ci}/grants");
    let body = json!({ "secret_id": t.db_url, "mode": "relay" });
    let bob = t.w.as_("bob").org(t.org).post(&own, body.clone()).await;
    bob.expect(StatusCode::CREATED);
    withdraw(given).await;
    assert_eq!(t.gateway_sees(ci).await, [t.api_key]);
    let olga = t.w.as_("olga").org(t.org).post(&own, body).await;
    olga.expect(StatusCode::CREATED);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));

    // By role: bob joins the project as a developer, gives a key and leaves the workspace. The agent keeps it.
    let later = id(&t
        .secret("olga", env, "LATER")
        .await
        .expect(StatusCode::CREATED)
        .body);
    t.project_role(t.bob, "developer").await;
    t.give_many("bob", key(later))
        .await
        .expect(StatusCode::CREATED);
    let leave = format!("/v1/orgs/current/members/{}", t.bob_p);
    t.w.as_("olga")
        .org(t.org)
        .delete(&leave)
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        t.gateway_sees(ci).await,
        sorted(vec![t.api_key, t.db_url, later])
    );
}

/// What ended with its giver opens nothing else either: the agent leaves the project for the MCP access rules. And a
/// user who only holds a grant cannot make an agent's lasting grant end with theirs.
#[tokio::test]
async fn an_environment_passed_on_ends_for_mcp_rules_too_and_never_replaces_one_that_lasts() {
    use common::mcp;
    let t = Team::new(true).await;
    let ci = t.agent_identity("ci").await;
    let server = mcp::connect(&t.w, t.org, mcp::open_server("repo")).await;
    mcp::rule(
        &t.w,
        t.org,
        server,
        json!({ "subject_kind": "project", "subject_id": t.project, "tools": "all", "effect": "allow" }),
    )
    .await;
    let target = json!({ "project_id": t.project, "environment_id": t.dev_env });
    let whole = json!({ "agents": [ci], "targets": [target] });
    let to_bob =
        json!({ "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env });
    // The agents of the project, and whether the project's rule opens the server to `ci`.
    let mcp_access = || async {
        let get = async |path: String| {
            let r = t.w.as_("olga").org(t.org).get(&path).await;
            r.expect(StatusCode::OK).body
        };
        let map = get(format!("/v1/mcp-access/map?project_id={}", t.project)).await;
        let own = get(format!("/v1/mcp-access/agents/{ci}")).await;
        (
            map["agents"].as_array().unwrap().len(),
            own["servers"][0]["reachable"].as_bool().unwrap(),
        )
    };
    let withdraw = async |grant: Uuid| {
        let path = format!("/v1/access-grants/{grant}");
        let r = t.w.as_("olga").org(t.org).delete(&path).await;
        r.expect(StatusCode::NO_CONTENT);
    };

    let before = mcp_access().await;
    assert_eq!(before.0, 0);
    let given = id(&t
        .give("olga", to_bob.clone())
        .await
        .expect(StatusCode::CREATED)
        .body);
    t.give_many("bob", whole.clone())
        .await
        .expect(StatusCode::CREATED);
    assert_eq!(mcp_access().await, (1, true));
    withdraw(given).await;
    assert_eq!(mcp_access().await, before);

    // Olga gives the environment for good; bob, given it again, gives it on: hers stays as it is.
    t.give_many("olga", whole.clone())
        .await
        .expect(StatusCode::CREATED);
    let lasting = t.items("olga", "/v1/agent-scope-grants").await;
    assert_eq!(lasting.len(), 1);
    let given = id(&t
        .give("olga", to_bob)
        .await
        .expect(StatusCode::CREATED)
        .body);
    let again = t.give_many("bob", whole).await.expect(StatusCode::CREATED);
    assert_eq!(again.body["unchanged"], 1, "{}", again.body);
    withdraw(given).await;
    assert_eq!(t.items("olga", "/v1/agent-scope-grants").await, lasting);
    assert_eq!(t.gateway_sees(ci).await, sorted(vec![t.api_key, t.db_url]));
    assert_eq!(mcp_access().await, (1, true));
}

#[tokio::test]
async fn access_given_to_one_agent_is_that_agents_alone() {
    let t = Team::new(true).await;
    let (asked, other) = (t.connect("bob").await, t.connect("bob").await);
    let grant = t
        .given_by_request(Some(t.api_key), Some(asked), "1 hour")
        .await;

    // The agent that asked uses the key, until the grant's end. Its user and their other agent get nothing.
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, asked).await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["secret_id"], json!(t.api_key));
    assert!(told[0]["expires_at"].is_string(), "{told:?}");
    assert_eq!(t.gateway_sees(other).await, Vec::<Uuid>::new());
    t.names("bob", t.dev_env)
        .await
        .expect(StatusCode::NOT_FOUND);
    let members =
        t.w.as_("olga")
            .org(t.org)
            .get("/v1/orgs/current/members")
            .await
            .expect(StatusCode::OK);
    assert!(
        !members.body.to_string().contains("payments"),
        "bob opens no project by it"
    );

    // Bob sees whose it is, and nobody changes it into something that lasts.
    let mine =
        t.w.as_("bob")
            .org(t.org)
            .get("/v1/access-grants")
            .await
            .expect(StatusCode::OK);
    assert_eq!(item_ids(&mine.body), [grant]);
    assert_eq!(mine.body["items"][0]["agent_id"], json!(asked));
    assert_eq!(mine.body["items"][0]["from_request"], true);
    t.w.as_("olga")
        .org(t.org)
        .patch(
            &format!("/v1/access-grants/{grant}"),
            json!({ "expires_at": null }),
        )
        .await
        .expect(StatusCode::CONFLICT);

    // The agent's page shows it, and bob ends it there. Nothing else of the agent changes.
    assert_eq!(t.grants(asked).await, [t.api_key]);
    t.w.as_("bob")
        .org(t.org)
        .delete(&format!("/v1/agents/{asked}/grants/{grant}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(t.gateway_sees(asked).await, Vec::<Uuid>::new());
    assert!(t.follows(asked).await);
    let removed = t.w.ledger(t.org).await.into_iter().map(|e| e.0);
    assert_eq!(removed.filter(|k| k == "access_grant.removed").count(), 1);

    // A whole environment, for one agent: each of its keys, a new one too, and none once it has ended.
    let grant = t.given_by_request(None, Some(asked), "1 hour").await;
    assert_eq!(
        t.gateway_sees(asked).await,
        sorted(vec![t.api_key, t.db_url])
    );
    assert_eq!(t.gateway_sees(other).await, Vec::<Uuid>::new());
    t.end_now("access_grants", grant).await;
    assert_eq!(t.gateway_sees(asked).await, Vec::<Uuid>::new());
}

#[tokio::test]
async fn an_agent_keeps_its_own_limits_and_end_on_a_key_it_was_given_alone() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    // A grant of its own that ends later than the request: useless while bob may not use the key.
    let own = t.agent_from_request(agent, t.api_key, "5 hours").await;
    assert_eq!(t.gateway_sees(agent).await, Vec::<Uuid>::new());
    t.given_by_request(Some(t.api_key), Some(agent), "1 hour")
        .await;
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, agent).await;
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0]["grant_id"], json!(own));
    let ends = time::OffsetDateTime::parse(
        told[0]["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(ends < time::OffsetDateTime::now_utc() + time::Duration::hours(2));
}

#[tokio::test]
async fn access_from_a_request_adds_to_what_lasts_and_takes_nothing_away_when_it_ends() {
    let t = Team::new(true).await;

    // A user: the lasting grant and the one from a request stand side by side.
    let lasting = json!({
        "user_id": t.bob_p, "project_id": t.project, "environment_id": t.dev_env, "secret_id": t.api_key,
    });
    let first = t.given_by_request(Some(t.api_key), None, "1 hour").await;
    let given = t.give("olga", lasting).await.expect(StatusCode::CREATED);
    assert_ne!(id(&given.body), first);
    assert_eq!(given.body["from_request"], false);
    let agent = t.connect("bob").await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    t.end_now("access_grants", first).await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);

    // An agent that follows its user: the end of what a request gave it does not keep the key away.
    let own = t.agent_from_request(agent, t.api_key, "1 hour").await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    t.end_now("agent_grants", own).await;
    assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    // The console says the same: the ended one, and the key it has through its user.
    assert_eq!(t.grants(agent).await, [t.api_key, t.api_key]);
    // Removed, it goes alone, live or ended.
    let live = t.agent_from_request(agent, t.api_key, "1 hour").await;
    for grant in [own, live] {
        t.w.as_("olga")
            .org(t.org)
            .delete(&format!("/v1/agents/{agent}/grants/{grant}"))
            .await
            .expect(StatusCode::NO_CONTENT);
        assert!(t.follows(agent).await);
        assert_eq!(t.gateway_sees(agent).await, [t.api_key]);
    }

    // An agent identity: one entry for the key while it holds two grants, by the one that lasts.
    let robot = t.agent_identity("robot").await;
    let asked = t.agent_from_request(robot, t.api_key, "1 hour").await;
    let standing =
        t.w.as_("olga")
            .org(t.org)
            .post(
                &format!("/v1/agents/{robot}/grants"),
                json!({ "secret_id": t.api_key }),
            )
            .await
            .expect(StatusCode::CREATED);
    let by = async || {
        let told = t.w.gateway_told(SERVICE_TOKEN, t.org, robot).await;
        assert!(told.len() < 2, "{told:?}");
        told.first()
            .map(|g| g["grant_id"].as_str().unwrap().parse::<Uuid>().unwrap())
    };
    assert_eq!(by().await, Some(id(&standing.body)));
    t.w.as_("olga")
        .org(t.org)
        .delete(&format!("/v1/agents/{robot}/grants/{}", id(&standing.body)))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(by().await, Some(asked));
    t.end_now("agent_grants", asked).await;
    assert_eq!(by().await, None);
}

#[tokio::test]
async fn a_request_for_one_key_leaves_the_limits_of_a_lasting_grant_on_its_environment() {
    let t = Team::new(true).await;
    let robot = t.agent_identity("robot").await;
    let given = t
        .give_many(
            "olga",
            json!({
                "agents": [robot], "targets": [{ "project_id": t.project, "environment_id": t.dev_env }],
            }),
        )
        .await
        .expect(StatusCode::CREATED);
    let whole = id(&given.body["scope_grants"][0]);
    t.w.exec(
        "UPDATE agent_grants SET limits = '{\"v\": 1, \"rules\": [{\"effect\": \"deny\", \"methods\": [\"DELETE\"]}]}' WHERE id = $1",
        &[whole],
    )
    .await;
    let limits = async || {
        let told = t.w.gateway_told(SERVICE_TOKEN, t.org, robot).await;
        assert_eq!(told.len(), 2, "each key once: {told:?}");
        let on_key = told.iter().find(|g| g["secret_id"] == json!(t.api_key));
        on_key.unwrap().clone()
    };
    let before = limits().await;
    assert_eq!(before["grant_id"], json!(whole));
    t.agent_from_request(robot, t.api_key, "1 hour").await;
    assert_eq!(limits().await, before);
}

#[tokio::test]
async fn access_given_to_one_agent_is_to_use_and_revives_no_other_grant() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    t.w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, environment_id, secret_id, mode, scope) \
         SELECT org_id, $1, project_id, environment_id, id, 'delegate', '{\"actions\": [\"s3:GetObject\"], \"resources\": [\"*\"]}' \
         FROM secrets WHERE id = $2",
        &[agent, t.api_key],
    )
    .await;
    assert_eq!(t.gateway_sees(agent).await, Vec::<Uuid>::new());
    t.given_by_request(Some(t.api_key), Some(agent), "1 hour")
        .await;
    let told = t.w.gateway_told(SERVICE_TOKEN, t.org, agent).await;
    let modes: Vec<&Value> = told.iter().map(|g| &g["mode"]).collect();
    assert_eq!(modes, [&json!("relay")]);
}

#[tokio::test]
async fn a_request_never_leaves_access_without_an_end_or_an_agent_that_writes() {
    let t = Team::new(true).await;
    let agent = t.connect("bob").await;
    let mut c = t.w.pg.admin().await;
    for (what, columns, values) in [
        ("no end", "request_id", "gen_random_uuid()"),
        (
            "an agent with no request",
            "agent_id, expires_at",
            "$4, now() + interval '1 hour'",
        ),
        (
            "an agent that writes",
            "agent_id, request_id, expires_at, can_write",
            "$4, gen_random_uuid(), now() + interval '1 hour', true",
        ),
    ] {
        let made = sql::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "INSERT INTO access_grants (org_id, project_id, user_id, {columns}) \
             SELECT $1, $2, $3, {values} WHERE $4::uuid IS NOT NULL"
        )))
        .bind(t.org)
        .bind(t.project)
        .bind(t.bob)
        .bind(agent)
        .execute(&mut c)
        .await;
        assert!(made.is_err(), "{what}");
    }
}
