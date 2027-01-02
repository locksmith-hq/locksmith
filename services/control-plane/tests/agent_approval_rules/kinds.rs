//! Each kind of access, and limits of an environment.

use super::*;

/// Limits that ask before every kind of access, and let every HTTP call through.
pub(super) fn asks_kinds() -> Value {
    json!({ "limits": { "v": 2, "rules": [], "git": "approve_push", "databases": "approve", "cloud": "approve",
                        "mcp": "rules" } })
}

pub(super) fn push(changes: &[&str]) -> Value {
    let updates: Vec<Value> = changes
        .iter()
        .map(|c| json!({ "ref": "refs/heads/main", "old": "a".repeat(40), "new": "b".repeat(40), "change": c }))
        .collect();
    json!({ "method": "PUSH", "host": "github.com", "path": "/acme/widgets",
            "action": { "kind": "git_push", "updates": updates, "options": ["ci.skip"] } })
}

pub(super) fn database() -> Value {
    json!({ "method": "CONNECT", "host": "db.example.com", "path": "/app",
            "action": { "kind": "database", "database": "app", "role": "app_rw" } })
}

fn ssh() -> Value {
    json!({ "method": "CONNECT", "host": "web-1.example.com", "path": "/",
            "action": { "kind": "ssh", "user": "deploy", "port": 22 } })
}

pub(super) fn cloud() -> Value {
    json!({ "method": "ASSUME", "host": "sts.amazonaws.com", "path": "/arn:aws:iam::123456789012:role/deploy",
            "action": { "kind": "cloud_credentials", "provider": "aws", "region": "us-east-1", "duration_secs": 900,
                        "role": "arn:aws:iam::123456789012:role/deploy", "allows": ["s3:GetObject"] } })
}

/// The gateway holds something of the agent that `preview` says.
pub(super) async fn held(
    w: &World,
    org: Uuid,
    agent: Uuid,
    secret: Uuid,
    preview: &Value,
    call: char,
) -> common::people::Reply {
    gateway(w, org)
        .post(
            "/internal/v1/gateway/relay-approvals",
            json!({ "agent_id": agent, "secret_id": secret, "rule_sha256": "a".repeat(64),
                    "payload_sha256": call.to_string().repeat(64), "target_sha256": "b".repeat(64),
                    "preview": preview }),
        )
        .await
}

#[tokio::test]
async fn each_kind_of_access_is_approved_on_its_own_terms() {
    let (w, x, bot, _) = start().await;
    let agents = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &agents, asks_kinds()).await;
    let key = x.secrets[0];
    let production = async |on: bool| {
        w.exec(
            if on {
                "UPDATE environments e SET production = true FROM secrets k WHERE k.id = $1 AND e.id = k.environment_id"
            } else {
                "UPDATE environments e SET production = false FROM secrets k WHERE k.id = $1 AND e.id = k.environment_id"
            },
            &[key],
        )
        .await;
    };
    let mut call = '0';
    // What it is, in production or not, and whether it can be approved once and for a while.
    for (preview, kind, in_production, once, a_while) in [
        (push(&["update"]), "git_push", false, true, false),
        (push(&["delete"]), "git_push", true, true, false),
        (database(), "database", false, false, true),
        (database(), "database", true, false, true),
        (ssh(), "ssh", false, false, true),
        (ssh(), "ssh", true, false, true),
        (cloud(), "cloud_credentials", false, true, true),
        (cloud(), "cloud_credentials", true, true, false),
    ] {
        production(in_production).await;
        for (scope, allowed) in [("call", once), ("rule", a_while)] {
            // Every action is another one, so that no earlier answer decides it.
            call = char::from_u32(call as u32 + 1).unwrap();
            // One hash digit is not enough for them all, and the row goes away after each.
            let call = char::from_digit((call as u32 - '0' as u32) % 16, 16).unwrap();
            let r = held(&w, x.id, bot, key, &preview, call).await;
            let id = r.expect(StatusCode::OK).body["approval_id"].clone();
            let Some(id) = id.as_str() else {
                panic!("not held: {kind} {call}")
            };
            let list = as_in(&w, "carol", x.id)
                .get(&format!("{APPROVALS}?state=open"))
                .await
                .expect(StatusCode::OK);
            let shown = &list.body["items"][0];
            assert_eq!(shown["kind"], kind);
            assert_eq!(shown["can_approve_once"], once, "{kind}");
            assert_eq!(shown["can_approve_for_a_while"], a_while, "{kind}");
            assert_eq!(shown["preview"]["action"]["kind"], kind);
            let body = match scope {
                "rule" => json!({ "scope": "rule", "minutes": 15 }),
                _ => json!({ "scope": "call" }),
            };
            let r = as_in(&w, "carol", x.id)
                .post(&format!("{APPROVALS}/{id}/approve"), body)
                .await;
            let want = if allowed {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            assert_eq!(r.status, want, "{kind} {scope}: {}", r.body);
            let after = held(&w, x.id, bot, key, &preview, call).await;
            let outcome = if allowed { "pass" } else { "waiting" };
            assert_eq!(after.body["outcome"], outcome, "{kind} {scope}");
            // Take it away for the next one.
            w.exec("DELETE FROM agent_approvals WHERE org_id = $1", &[x.id])
                .await;
        }
    }
}

#[tokio::test]
async fn a_user_is_kept_from_what_an_admins_limit_on_that_kind_holds() {
    let (w, x, bot, grant) = start().await;
    let agents = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &agents, asks_kinds()).await;
    let git = json!({ "limits": { "v": 2, "rules": [{ "effect": "allow" }], "git": "approve_push",
                                  "databases": "allow", "cloud": "allow", "mcp": "rules" } });
    put(&w, "adam", x.id, &grant, git).await;
    let key = x.secrets[0];
    let id = |r: common::people::Reply| r.body["approval_id"].as_str().unwrap().to_owned();
    // The admin asks about pushes: carol can't let one through.
    let one = id(held(&w, x.id, bot, key, &push(&["update"]), '1').await);
    let r = approves(&w, "carol", x.id, &one, json!({})).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let r = approves(&w, "adam", x.id, &one, json!({})).await;
    assert_eq!(r, StatusCode::OK);
    // Databases are her own limit.
    let two = id(held(&w, x.id, bot, key, &database(), '2').await);
    let while_ = json!({ "scope": "rule", "minutes": 15 });
    let r = approves(&w, "carol", x.id, &two, while_).await;
    assert_eq!(r, StatusCode::OK);
}

#[tokio::test]
async fn an_action_that_says_nothing_clear_is_refused() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let mut long = push(&["update"]);
    long["action"]["updates"][0]["ref"] = "r".repeat(256).into();
    let mut hidden = push(&["update"]);
    hidden["action"]["updates"][0]["ref"] = "refs/heads/a\nb".into();
    let mut commit = push(&["update"]);
    commit["action"]["updates"][0]["new"] = "HEAD".into();
    let mut nameless = database();
    nameless["action"]["database"] = "".into();
    let mut userless = ssh();
    userless["action"]["user"] = "".into();
    let mut role = cloud();
    role["action"]["allows"] = vec!["s3:*"; 21].into();
    let mut unknown = cloud();
    unknown["action"]["kind"] = "shell".into();
    for bad in [
        push(&[]),
        push(&["update"; 21]),
        long,
        hidden,
        commit,
        nameless,
        userless,
        role,
        unknown,
    ] {
        let r = held(&w, x.id, bot, key, &bad, '1').await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn limits_of_version_2_name_every_kind() {
    let (w, x, bot, grant) = start().await;
    // Her agent reaches what she does.
    let developer = "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT s.org_id, s.project_id, p.connected_by, 'developer' FROM secrets s, agent_profiles p \
         WHERE s.id = $1 AND p.agent_id = $2";
    let mut c = w.pg.admin().await;
    sql::query(developer)
        .bind(x.secrets[0])
        .bind(bot)
        .execute(&mut c)
        .await
        .unwrap();
    let agents = format!("/v1/agents/{bot}/limits");
    for path in [&agents, &grant] {
        put(&w, "olga", x.id, path, asks_kinds()).await;
        for bad in [
            json!({ "limits": { "v": 2, "rules": [], "git": "allow" } }),
            json!({ "limits": { "v": 1, "rules": [], "git": "allow" } }),
            json!({ "limits": { "v": 3, "rules": [] } }),
        ] {
            let r = as_in(&w, "olga", x.id).put(path, bad).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        }
    }
    let r = gateway(&w, x.id)
        .get(&format!("/internal/v1/agents/{bot}/grants"))
        .await
        .expect(StatusCode::OK);
    // The agent's own, then those of the grant on this key.
    let mut keys = r.body["items"].as_array().unwrap().iter();
    let key = keys.find(|k| k["secret_id"] == json!(x.secrets[0]));
    let limits = &key.unwrap()["limits"];
    assert_eq!(limits[0]["git"], "approve_push", "{}", r.body);
    assert_eq!(limits[1]["databases"], "approve", "{}", r.body);
}

/// The path of the environment of the workspace's first key.
pub(super) async fn environment_of(w: &World, secret: Uuid) -> String {
    let mut c = w.pg.admin().await;
    let (project, environment): (Uuid, Uuid) =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    format!("/v1/projects/{project}/environments/{environment}")
}

fn environment_limits(rules: Value, agent_identities: bool) -> Value {
    json!({ "agent_limits": {
        "limits": { "v": 2, "rules": rules, "git": "allow", "databases": "allow", "cloud": "allow", "mcp": "rules" },
        "agent_identities": agent_identities,
    } })
}

/// The ids and limits the gateway holds `agent` to for `secret`.
async fn held_to(w: &World, org: Uuid, agent: Uuid, secret: Uuid) -> Vec<Value> {
    let r = gateway(w, org)
        .get(&format!("/internal/v1/agents/{agent}/grants"))
        .await
        .expect(StatusCode::OK);
    let items = r.body["items"].as_array().unwrap();
    let key = items
        .iter()
        .find(|i| i["secret_id"] == json!(secret))
        .unwrap();
    key["limit_grants"].as_array().unwrap().clone()
}

#[tokio::test]
async fn limits_of_an_environment_hold_for_every_agent_in_it() {
    let (w, x, bot, _) = start().await;
    let key = x.secrets[0];
    let path = environment_of(&w, key).await;
    let carol: Uuid = sql::query_scalar("SELECT owner_user_id FROM agents WHERE id = $1")
        .bind(bot)
        .fetch_one(&mut w.pg.admin().await)
        .await
        .unwrap();
    sql::query(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, project_id, $2, 'developer' FROM secrets WHERE id = $1",
    )
    .bind(key)
    .bind(carol)
    .execute(&mut w.pg.admin().await)
    .await
    .unwrap();
    let environment = json!(path.rsplit('/').next().unwrap());
    let ask = json!([{ "effect": "approve" }]);
    // Before it, carol lets her own agent through for a day.
    let own = format!("/v1/agents/{bot}/limits");
    put(&w, "carol", x.id, &own, asks()).await;
    let (_, held) = hold(&w, x.id, bot, key, '1').await;
    let day = json!({ "scope": "rule", "hours": 24 });
    let ok = approves(&w, "carol", x.id, &held, day.clone()).await;
    assert_eq!(ok, StatusCode::OK);
    assert_eq!(hold(&w, x.id, bot, key, '2').await.0, "pass");
    assert_eq!(held_to(&w, x.id, bot, key).await.len(), 0);

    // Only whoever manages the project sets it.
    as_in(&w, "carol", x.id)
        .patch(&path, environment_limits(ask.clone(), false))
        .await
        .expect(StatusCode::FORBIDDEN);
    let set = as_in(&w, "adam", x.id)
        .patch(&path, environment_limits(ask.clone(), false))
        .await
        .expect(StatusCode::OK);
    assert_eq!(set.body["agent_limits"]["limits"]["rules"], ask);
    assert_eq!(set.body["agent_limits"]["agent_identities"], false);
    let said: Option<String> = sql::query_scalar(
        "SELECT concat_ws(' ', attrs #>> '{change,code}', attrs #>> '{limit_git,code}', attrs #>> '{limit_mcp,code}') \
         FROM audit_events WHERE org_id = $1 AND kind = 'environment.changed' ORDER BY seq DESC LIMIT 1",
    )
    .bind(x.id)
    .fetch_one(&mut w.pg.admin().await)
    .await
    .unwrap();
    assert_eq!(said.as_deref(), Some("agent_limits allow rules"));

    // Her approval is over, her agent is held to it, and she can't approve past it or take it off.
    assert_eq!(
        held_to(&w, x.id, bot, key).await,
        std::slice::from_ref(&environment)
    );
    let (outcome, held) = hold(&w, x.id, bot, key, '2').await;
    assert_eq!(outcome, "waiting");
    let r = approves(&w, "carol", x.id, &held, day).await;
    assert_eq!(r, StatusCode::FORBIDDEN);
    let ok = approves(&w, "adam", x.id, &held, json!({})).await;
    assert_eq!(ok, StatusCode::OK);

    // An agent made later is held to it too; an agent identity only once the setting says so.
    let later = agent(&w, x.id, "later", Some(carol)).await;
    let identity = agent(&w, x.id, "identity", None).await;
    for a in [later, identity] {
        as_in(&w, "olga", x.id)
            .post(
                &format!("/v1/agents/{a}/grants"),
                json!({ "secret_id": key, "mode": "relay" }),
            )
            .await
            .expect(StatusCode::CREATED);
    }
    assert_eq!(
        held_to(&w, x.id, later, key).await,
        std::slice::from_ref(&environment)
    );
    assert_eq!(held_to(&w, x.id, identity, key).await.len(), 0);
    as_in(&w, "adam", x.id)
        .patch(&path, environment_limits(ask, true))
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, identity, key).await, [environment]);

    // Taken off, it holds nobody; a change to something else leaves it as it was.
    as_in(&w, "adam", x.id)
        .patch(&path, json!({ "description": "Payments" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, later, key).await.len(), 1);
    as_in(&w, "adam", x.id)
        .patch(
            &path,
            json!({ "agent_limits": { "limits": null, "agent_identities": true } }),
        )
        .await
        .expect(StatusCode::OK);
    assert_eq!(held_to(&w, x.id, later, key).await.len(), 0);
}

/// The gateway checks the limits of every key a binding combines, and the agent may name any of them.
#[tokio::test]
async fn naming_the_other_key_of_a_binding_does_not_get_past_its_limits() {
    for on_a_grant in [false, true] {
        let (w, x, bot, _) = start().await;
        let username = x.secrets[0];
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
        let grant = as_in(&w, "olga", x.id)
            .post(
                &format!("/v1/agents/{bot}/grants"),
                json!({ "secret_id": password, "mode": "relay" }),
            )
            .await
            .expect(StatusCode::CREATED);
        put(
            &w,
            "carol",
            x.id,
            &format!("/v1/agents/{bot}/limits"),
            asks(),
        )
        .await;
        let (_, held) = hold(&w, x.id, bot, username, '1').await;
        let day = json!({ "scope": "rule", "hours": 24 });
        let ok = approves(&w, "carol", x.id, &held, day.clone()).await;
        assert_eq!(ok, StatusCode::OK);
        assert_eq!(hold(&w, x.id, bot, username, '2').await.0, "pass");

        if on_a_grant {
            let id = grant.body["id"].as_str().unwrap();
            let path = format!("/v1/agents/{bot}/grants/{id}/limits");
            put(&w, "adam", x.id, &path, asks()).await;
        } else {
            as_in(&w, "adam", x.id)
                .patch(
                    &environment_of(&w, password).await,
                    environment_limits(json!([{ "effect": "approve" }]), false),
                )
                .await
                .expect(StatusCode::OK);
        }
        let (outcome, held) = hold(&w, x.id, bot, username, '3').await;
        assert_eq!(outcome, "waiting", "on a grant: {on_a_grant}");
        let r = approves(&w, "carol", x.id, &held, day).await;
        assert_eq!(r, StatusCode::FORBIDDEN, "on a grant: {on_a_grant}");
        let ok = approves(&w, "adam", x.id, &held, json!({})).await;
        assert_eq!(ok, StatusCode::OK);
    }
}

#[tokio::test]
async fn limits_of_an_environment_name_every_kind_of_access() {
    let (w, x, _, _) = start().await;
    let path = environment_of(&w, x.secrets[0]).await;
    for limits in [
        json!({ "v": 1, "rules": [] }),
        json!({ "v": 2, "rules": [] }),
    ] {
        as_in(&w, "adam", x.id)
            .patch(
                &path,
                json!({ "agent_limits": { "limits": limits, "agent_identities": true } }),
            )
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    // Left out is not taken off.
    let r = as_in(&w, "adam", x.id)
        .patch(
            &path,
            json!({ "agent_limits": { "agent_identities": true } }),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.body);
}

#[tokio::test]
async fn a_new_projects_production_asks_before_changes_for_users_agents() {
    let w = world().await;
    let x = workspace(&w, "fresh").await;
    let p = as_in(&w, "olga", x.id)
        .post("/v1/projects", json!({ "name": "shop" }))
        .await
        .expect(StatusCode::CREATED);
    let envs = as_in(&w, "olga", x.id)
        .get(&format!(
            "/v1/projects/{}/environments",
            p.body["id"].as_str().unwrap()
        ))
        .await
        .expect(StatusCode::OK);
    let envs = envs.body["items"].as_array().unwrap();
    assert!(envs.iter().any(|e| e["production"] == true));
    for e in envs {
        let limits = &e["agent_limits"];
        if e["production"] == true {
            assert_eq!(limits["limits"]["git"], "approve_push");
            assert_eq!(limits["agent_identities"], false);
        } else {
            assert_eq!(*limits, json!({ "limits": null, "agent_identities": true }));
        }
    }
}
