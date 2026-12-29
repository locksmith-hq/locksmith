//! A member whose extra role (`member_roles`) lets them act on other users, agents and MCP servers, and what stops
//! them from ending up with more than the role gives: the rules inside the handlers, after the permission check.

mod common;

use std::sync::Arc;

use axum::http::{Method, StatusCode};
use common::mcp::*;
use common::people::{Reply, World};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::authz::Permission;
use ls_control_plane::authz::roles::RoleSource;
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::project_access::AccessFuture;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

/// Roles whose id is the list of what they hold: a bit for each place in `Permission::ALL`.
struct BitRoles;

impl RoleSource for BitRoles {
    fn keys<'a>(&'a self, _: &'a mut PgConnection, role: Uuid) -> AccessFuture<'a, Vec<String>> {
        Box::pin(async move {
            Ok(Permission::ALL
                .into_iter()
                .enumerate()
                .filter(|(place, _)| role.as_u128() & (1 << place) != 0)
                .map(|(_, p)| p.key().to_owned())
                .collect())
        })
    }
}

/// Gives `user` a role that holds `permissions`, in place of the one they have.
async fn give(w: &World, org: Uuid, user: Uuid, permissions: &[Permission]) {
    let bits = permissions.iter().fold(0, |bits, p| {
        bits | 1u128 << Permission::ALL.iter().position(|q| q == p).unwrap()
    });
    w.exec(
        "INSERT INTO member_roles (org_id, user_id, role_id) VALUES ($1, $2, $3) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET role_id = $3",
        &[org, user, Uuid::from_u128(bits)],
    )
    .await;
}

/// Olga's workspace, with mia a member who holds `permissions`.
async fn start(permissions: &[Permission]) -> (World, Org, Uuid) {
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(Arc::new(RowAccess))
            .with_mcp_check(Arc::new(FakeCheck::default()))
            .with_role_source(Arc::new(BitRoles))
    })
    .await;
    let x = workspace(&w, "rules").await;
    let mia = member(&w, x.id, "mia", "member").await;
    give(&w, x.id, mia, permissions).await;
    (w, x, mia)
}

async fn user_path(w: &World, user: Uuid) -> String {
    format!("/v1/orgs/current/members/{}", w.user_public(user).await)
}

#[track_caller]
fn refused(r: &Reply) {
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

async fn scalar<T>(w: &World, statement: &'static str, id: Uuid) -> T
where
    T: Send + Unpin + for<'r> sqlx_core::decode::Decode<'r, sqlx_postgres::Postgres>,
    T: sqlx_core::types::Type<sqlx_postgres::Postgres>,
{
    let mut c = w.pg.admin().await;
    sql::query_scalar(statement)
        .bind(id)
        .fetch_one(&mut c)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------------------------------------------
// Users

#[tokio::test]
async fn removing_a_user_reaches_only_members_who_hold_nothing_more() {
    let (w, x, _) = start(&[Permission::MembersRemove]).await;
    let olga = w.person("olga").await.id;
    let ada = member(&w, x.id, "ada", "admin").await;
    let max = member(&w, x.id, "max", "member").await;
    let ned = member(&w, x.id, "ned", "member").await;
    give(&w, x.id, max, &[Permission::AuditView]).await;
    for who in [olga, ada, max] {
        let path = user_path(&w, who).await;
        refused(&as_in(&w, "mia", x.id).delete(&path).await);
        // Nor does it change a role, up or down.
        for role in ["owner", "admin", "member"] {
            refused(
                &as_in(&w, "mia", x.id)
                    .patch(&path, json!({ "role": role }))
                    .await,
            );
        }
    }
    let ned = user_path(&w, ned).await;
    refused(
        &as_in(&w, "mia", x.id)
            .patch(&ned, json!({ "role": "admin" }))
            .await,
    );
    let gone = as_in(&w, "mia", x.id).delete(&ned).await;
    gone.expect(StatusCode::NO_CONTENT);
    // Once mia holds what max does, max is within reach.
    let mia = w.person("mia").await.id;
    give(
        &w,
        x.id,
        mia,
        &[Permission::MembersRemove, Permission::AuditView],
    )
    .await;
    let max = user_path(&w, max).await;
    let gone = as_in(&w, "mia", x.id).delete(&max).await;
    gone.expect(StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn an_invite_gives_the_member_role_and_nothing_else() {
    let (w, x, _) = start(&[Permission::MembersInvite]).await;
    let team = group_of(&w, x.id, "team", &[]).await;
    let team = w.public_id("groups", team).await;
    let invites = "/v1/orgs/current/invites";
    let mia = || as_in(&w, "mia", x.id);
    for body in [
        json!({ "email": "a@example.com", "role": "admin" }),
        json!({ "email": "a@example.com", "role": "owner" }),
        json!({ "email": "a@example.com", "role": "member", "groups": [team] }),
    ] {
        refused(&mia().post(invites, body).await);
    }
    let made = mia()
        .post(
            invites,
            json!({ "email": "a@example.com", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let plain = made.body["invite"]["id"].as_str().unwrap().to_owned();
    mia()
        .delete(&format!("{invites}/{plain}"))
        .await
        .expect(StatusCode::NO_CONTENT);

    // Olga's invites that give more stay hers: an admin's, and a member's with a group.
    for (email, role) in [("b@example.com", "admin"), ("c@example.com", "member")] {
        let made = as_in(&w, "olga", x.id)
            .post(invites, json!({ "email": email, "role": role }))
            .await
            .expect(StatusCode::CREATED);
        let id = made.body["invite"]["id"].as_str().unwrap().to_owned();
        if role == "member" {
            let key = w.internal_id(&id).await;
            w.exec(
                "UPDATE invites SET access = jsonb_build_object('groups', jsonb_build_array($2)) WHERE id = $1",
                &[key, Uuid::now_v7()],
            )
            .await;
        }
        let path = format!("{invites}/{id}");
        refused(&mia().delete(&path).await);
        as_in(&w, "olga", x.id)
            .delete(&path)
            .await
            .expect(StatusCode::NO_CONTENT);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Blocks

#[tokio::test]
async fn blocking_agents_reaches_only_members_who_hold_nothing_more() {
    let (w, x, _) = start(&[Permission::AgentsStop]).await;
    let olga = w.person("olga").await.id;
    let ada = member(&w, x.id, "ada", "admin").await;
    let max = member(&w, x.id, "max", "member").await;
    let ned = member(&w, x.id, "ned", "member").await;
    give(&w, x.id, max, &[Permission::AuditView]).await;
    let hour = json!({ "duration": "1h" });
    for (who, reached) in [(olga, false), (ada, false), (max, false), (ned, true)] {
        let all = format!("{}/agent-block", user_path(&w, who).await);
        let one = agent(&w, x.id, &who.to_string(), Some(who)).await;
        for path in [all, format!("/v1/agents/{one}/block")] {
            let r = as_in(&w, "mia", x.id).put(&path, hour.clone()).await;
            let want = if reached {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(r.status, want, "{path} {}", r.body);
        }
    }
    // An agent identity is nobody's.
    let ci = agent(&w, x.id, "ci", None).await;
    as_in(&w, "mia", x.id)
        .put(&format!("/v1/agents/{ci}/block"), hour)
        .await
        .expect(StatusCode::OK);
}

/// Today's members too: an admin's block on a member's agent could be replaced by the member's own shorter one, and
/// that one lifted.
#[tokio::test]
async fn blocking_again_never_shortens_or_takes_over_someone_elses_block() {
    let (w, x, mia) = start(&[Permission::AgentsStop]).await;
    let ned = member(&w, x.id, "ned", "member").await;
    let mine = agent(&w, x.id, "mine", Some(mia)).await;
    let block = |v: &str| json!({ "duration": v });
    let paths = [
        format!("/v1/agents/{mine}/block"),
        format!("{}/agent-block", user_path(&w, ned).await),
    ];
    for path in &paths {
        let olga = || as_in(&w, "olga", x.id);
        let mia = || as_in(&w, "mia", x.id);
        olga()
            .put(path, block("indefinite"))
            .await
            .expect(StatusCode::OK);
        let r = mia().put(path, block("1h")).await.expect(StatusCode::OK);
        assert_eq!(r.body, json!({ "blocked": true, "until": null }));
        refused(&mia().delete(path).await);
        // Longer is allowed, and it stays olga's to lift.
        let r = olga().put(path, block("1h")).await.expect(StatusCode::OK);
        let short = r.body["until"].as_str().unwrap().to_owned();
        let r = mia().put(path, block("24h")).await.expect(StatusCode::OK);
        assert!(r.body["until"].as_str().unwrap() > short.as_str());
        refused(&mia().delete(path).await);
        olga().delete(path).await.expect(StatusCode::OK);
        // Her own she sets, shortens and lifts.
        mia().put(path, block("24h")).await.expect(StatusCode::OK);
        let r = mia().put(path, block("1h")).await.expect(StatusCode::OK);
        assert!(r.body["until"].is_string());
        mia().delete(path).await.expect(StatusCode::OK);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Agents

fn limits() -> Value {
    json!({ "limits": { "v": 1, "rules": [{ "effect": "allow", "methods": ["GET"] }] } })
}

#[tokio::test]
async fn managing_agents_covers_agent_identities_and_leaves_an_admins_limits() {
    let (w, x, _) = start(&[Permission::AgentsManage]).await;
    let ned = member(&w, x.id, "ned", "member").await;
    let neds = agent(&w, x.id, "neds", Some(ned)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let mia = || as_in(&w, "mia", x.id);
    let path = format!("/v1/agents/{neds}");
    refused(&mia().delete(&path).await);
    refused(&mia().put(&format!("{path}/limits"), limits()).await);
    refused(
        &mia()
            .post(&format!("{path}/enrollment-secret"), json!({}))
            .await,
    );

    let path = format!("/v1/agents/{ci}");
    let by_admin = "SELECT limits_by_admin FROM agents WHERE id = $1";
    mia()
        .put(&format!("{path}/limits"), limits())
        .await
        .expect(StatusCode::OK);
    assert!(!scalar::<bool>(&w, by_admin, ci).await);
    as_in(&w, "olga", x.id)
        .put(&format!("{path}/limits"), limits())
        .await
        .expect(StatusCode::OK);
    assert!(scalar::<bool>(&w, by_admin, ci).await);
    refused(
        &mia()
            .put(&format!("{path}/limits"), json!({ "limits": null }))
            .await,
    );
    mia().delete(&path).await.expect(StatusCode::NO_CONTENT);
}

/// Whoever gets an agent's new secret, or has a workload trusted as it, can use all it may use.
#[tokio::test]
async fn signing_in_as_an_agent_takes_being_able_to_give_all_it_has() {
    let (w, x, mia_id) = start(&[Permission::AgentsManage]).await;
    let mia = || as_in(&w, "mia", x.id);
    let trust = |agent: Uuid, name: &str| {
        json!({
            "name": name, "issuer_kind": "github", "audience": "locksmith", "agent_id": agent,
            "conditions": [
                { "claim": "repository", "pattern": "acme/app" },
                { "claim": "ref", "pattern": "refs/heads/main" },
            ],
        })
    };
    let both = async |agent: Uuid, name: &str, want: [StatusCode; 2]| {
        let secret = format!("/v1/agents/{agent}/enrollment-secret");
        let r = mia().post(&secret, json!({})).await;
        assert_eq!(r.status, want[0], "{name} {}", r.body);
        let r = mia()
            .post("/v1/workload-identities", trust(agent, name))
            .await;
        assert_eq!(r.status, want[1], "{name} {}", r.body);
    };
    let yes = [StatusCode::OK, StatusCode::CREATED];
    let no = [StatusCode::FORBIDDEN; 2];

    let bare = agent(&w, x.id, "bare", None).await;
    both(bare, "bare", yes).await;

    // A grant on a project mia is not in.
    let ci = agent(&w, x.id, "ci", None).await;
    as_in(&w, "olga", x.id)
        .post(
            &format!("/v1/agents/{ci}/grants"),
            json!({ "secret_id": x.secrets[0], "mode": "relay" }),
        )
        .await
        .expect(StatusCode::CREATED);
    both(ci, "ci", no).await;
    // As a developer there she could give it herself.
    let project: Uuid = scalar(
        &w,
        "SELECT project_id FROM secrets WHERE id = $1",
        x.secrets[0],
    )
    .await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'developer')",
        &[x.id, project, mia_id],
    )
    .await;
    both(ci, "ci", yes).await;
    // A whole project includes production, now or later: only its manager gives that.
    w.exec(
        "INSERT INTO agent_grants (org_id, agent_id, project_id, mode) VALUES ($1, $2, $3, 'relay')",
        &[x.id, ci, project],
    )
    .await;
    both(ci, "ci-2", no).await;

    // An MCP rule of its own.
    let server = connect(&w, x.id, open_server("docs")).await;
    let bot = agent(&w, x.id, "bot", None).await;
    let allow =
        json!({ "subject_kind": "agent", "subject_id": bot, "tools": "all", "effect": "allow" });
    rule(&w, x.id, server, allow).await;
    both(bot, "bot", no).await;

    // An agent somebody connected is never hers to sign in as.
    let ned = member(&w, x.id, "ned", "member").await;
    let neds = agent(&w, x.id, "neds", Some(ned)).await;
    both(neds, "neds", no).await;
    // The ledger names who set the trust up.
    let by: String = w
        .ledger(x.id)
        .await
        .into_iter()
        .find(|e| e.0 == "workload_identity.created")
        .unwrap()
        .1;
    assert!(by.contains(&mia_id.to_string()), "{by}");
}

// ---------------------------------------------------------------------------------------------------------------
// MCP rules

fn on(kind: &str, id: Option<Uuid>, effect: &str) -> Value {
    let mut v = json!({ "subject_kind": kind, "tools": "all", "effect": effect });
    if let Some(id) = id {
        v["subject_id"] = json!(id);
    }
    v
}

#[tokio::test]
async fn mcp_rules_never_give_tools_to_who_writes_them() {
    let (w, x, mia) = start(&[Permission::McpRules]).await;
    let server = connect(&w, x.id, open_server("docs")).await;
    let ned = member(&w, x.id, "ned", "member").await;
    let mine = agent(&w, x.id, "mine", Some(mia)).await;
    let neds = agent(&w, x.id, "neds", Some(ned)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let hers = project(&w, x.id, "hers").await;
    let other = project(&w, x.id, "other").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, 'viewer')",
        &[x.id, hers, mia],
    )
    .await;
    let yours = [
        ("everyone", None),
        ("user_agents", None),
        ("user", Some(mia)),
        ("project", Some(hers)),
        ("agent", Some(mine)),
    ];
    let others = [
        ("agent_identities", None),
        ("user", Some(ned)),
        ("project", Some(other)),
        ("agent", Some(neds)),
        ("agent", Some(ci)),
    ];
    for (kind, id) in yours {
        refused(&add_rule(&w, "mia", x.id, server, on(kind, id, "allow")).await);
        // A deny only takes away, and lifting one gives.
        let r = add_rule(&w, "mia", x.id, server, on(kind, id, "deny")).await;
        let made = r.expect(StatusCode::CREATED).body["id"].clone();
        let path = format!("{}/{}", rules_uri(server), made.as_str().unwrap());
        let lifted = as_in(&w, "mia", x.id).delete(&path).await;
        // One she put on her own agent she may take back, as any member may.
        let want = if kind == "agent" {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(lifted.status, want, "{kind} {}", lifted.body);
    }
    for (kind, id) in others {
        for effect in ["allow", "approve", "deny"] {
            let r = add_rule(&w, "mia", x.id, server, on(kind, id, effect)).await;
            r.expect(StatusCode::CREATED);
        }
    }
    // Who may enroll agents can become one of them.
    give(
        &w,
        x.id,
        mia,
        &[Permission::McpRules, Permission::AgentsManage],
    )
    .await;
    for (kind, id) in [("agent_identities", None), ("agent", Some(ci))] {
        refused(&add_rule(&w, "mia", x.id, server, on(kind, id, "allow")).await);
    }
}

/// Answering an access request is no way around that: mia says yes for other agents, and never for one she registered.
#[tokio::test]
async fn mcp_rules_answer_no_request_of_an_agent_they_registered() {
    let (w, x, mia) = start(&[Permission::McpRules]).await;
    let server = connect(&w, x.id, open_server("mail")).await;
    let hers = agent(&w, x.id, "mias-robot", None).await;
    let set_by = "UPDATE agents SET created_by = $2 WHERE id = $1";
    w.exec(set_by, &[hers, mia]).await;
    let robot = agent(&w, x.id, "robot", None).await;
    decisions(&w, x.id, server, robot, json!([seen("purge", 'a')])).await;
    review(&w, x.id, server, "purge", "destructive").await;

    let mut asked = Vec::new();
    for who in [hers, robot] {
        let r = gateway(&w, x.id)
            .post(
                "/internal/v1/gateway/access-requests",
                json!({ "agent_id": who, "mcp_server": "mail", "risk_max": "destructive", "minutes": 60,
                        "reason": "clean up" }),
            )
            .await
            .expect(StatusCode::OK);
        let id = r.body["request_id"].as_str().unwrap().to_owned();
        asked.push(format!("/v1/access-requests/{}", w.internal_id(&id).await));
    }
    let can = async |who: &str, request: &str| {
        let r = as_in(&w, who, x.id).get(request).await;
        let body = r.expect(StatusCode::OK).body;
        (body["can_approve"] == true, body["can_deny"] == true)
    };
    assert_eq!(can("mia", &asked[0]).await, (false, true));
    assert_eq!(can("mia", &asked[1]).await, (true, true));
    assert_eq!(can("olga", &asked[0]).await, (true, true));
    let yes = json!({ "decision": "approve" });
    let answer = format!("{}/decision", asked[0]);
    let r = as_in(&w, "mia", x.id).post(&answer, yes.clone()).await;
    refused(&r);
    assert!(r.text.contains("your own agents"), "{}", r.text);
    // Whoever manages every agent identity stands behind all of them.
    let both = [Permission::McpRules, Permission::AgentsManage];
    give(&w, x.id, mia, &both).await;
    assert_eq!(can("mia", &asked[1]).await, (false, true));
    give(&w, x.id, mia, &[Permission::McpRules]).await;
    let answer = format!("{}/decision", asked[1]);
    let r = as_in(&w, "mia", x.id).post(&answer, yes).await;
    assert_eq!(r.expect(StatusCode::OK).body["state"], "active");
}

#[tokio::test]
async fn a_server_default_opens_no_further_for_who_sets_it() {
    let (w, x, mia) = start(&[Permission::McpRules]).await;
    let server = connect(&w, x.id, open_server("docs")).await;
    let path = format!("{SERVERS}/{server}");
    let set = |user: &str, identities: &str| {
        let tiers = |read: &str| json!({ "read": read, "write": "hide", "destructive": "hide" });
        json!({ "default_access": { "user_agents": tiers(user), "agent_identities": tiers(identities) } })
    };
    let patch = async |who: &'static str, body: Value| {
        as_in(&w, who, x.id)
            .send(Method::PATCH, &path, Some(body))
            .await
    };
    refused(&patch("mia", set("allow", "hide")).await);
    patch("mia", set("hide", "allow"))
        .await
        .expect(StatusCode::OK);
    patch("olga", set("allow", "allow"))
        .await
        .expect(StatusCode::OK);
    // Closing it is hers, opening it again is not.
    patch("mia", set("approve", "allow"))
        .await
        .expect(StatusCode::OK);
    refused(&patch("mia", set("allow", "allow")).await);

    // A member of the server's steward group was chosen for this server, and keeps all of it.
    let stewards = group_of(&w, x.id, "stewards", &[mia]).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, stewards],
    )
    .await;
    patch("mia", set("allow", "allow"))
        .await
        .expect(StatusCode::OK);
    add_rule(&w, "mia", x.id, server, on("everyone", None, "allow"))
        .await
        .expect(StatusCode::CREATED);
}
