//! What a removed member leaves behind.

use super::*;

/// The org's agent count toward its plan limit.
async fn agents_used(w: &World, org: Uuid) -> Value {
    let r = w.anonymous().dev(org).get("/v1/entitlements").await;
    r.expect(StatusCode::OK).body["usage"]["agents"].clone()
}

/// Trial 7 (L2): once a member is removed, the agents they connected leave every list: the
/// Agents page, the sessions (so the Home page's live counts) and the MCP clients, and they stop
/// counting toward the plan's agent limit. An agent identity
/// and the agents of people still in the workspace stay. The session page still opens by id.
#[tokio::test]
async fn a_removed_members_agents_leave_the_agent_session_and_client_lists() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let noah = w.person("noah").await;
    let mia = w.person("mia").await;
    w.plant(bob.org, noah.id, "member").await;
    w.plant(bob.org, mia.id, "admin").await;
    let noahs = agent(&w, bob.org, "Noah's Claude").await;
    let old = agent(&w, bob.org, "Noah's Cursor").await;
    let mias = agent(&w, bob.org, "Mia's Claude").await;
    let ci = agent(&w, bob.org, "ci").await;
    {
        let mut c = w.pg.admin().await;
        for (agent, person) in [(noahs, noah.id), (mias, mia.id)] {
            sql::query(
                "INSERT INTO agent_profiles (org_id, agent_id, connected_by, connected_at) \
                 VALUES ($1, $2, $3, now())",
            )
            .bind(bob.org)
            .bind(agent)
            .bind(person)
            .execute(&mut c)
            .await
            .unwrap();
        }
        // Connected before profiles existed: its person comes from its sign-in code.
        sql::query(
            "INSERT INTO agent_oauth_codes (org_id, agent_id, code_hash, client_id, redirect_uri, \
             code_challenge, created_by, expires_at) \
             VALUES ($1, $2, repeat('b', 64), 'c', 'cursor://cb', repeat('A', 43), $3, now())",
        )
        .bind(bob.org)
        .bind(old)
        .bind(noah.id)
        .execute(&mut c)
        .await
        .unwrap();
        // Agent data model v2: migration 0103 gave such agents their owner from that code.
        sql::query("UPDATE agents SET kind = 'user', owner_user_id = $2 WHERE id = $1")
            .bind(old)
            .bind(noah.id)
            .execute(&mut c)
            .await
            .unwrap();
        for (agent, name) in [
            (noahs, "noah-client"),
            (mias, "mia-client"),
            (ci, "ci-client"),
        ] {
            let id = agent.to_string();
            sql::query(
                "INSERT INTO mcp_clients (org_id, layer, client_id, principal, client_name) \
                 VALUES ($1, 'agent', $2, $2, $3)",
            )
            .bind(bob.org)
            .bind(&id)
            .bind(name)
            .execute(&mut c)
            .await
            .unwrap();
        }
    }
    let noahs_session = fresh(&w, (bob.org, noahs), "mcp").await;
    fresh(&w, (bob.org, old), "http").await;
    fresh(&w, (bob.org, mias), "mcp").await;
    fresh(&w, (bob.org, ci), "http").await;

    let names = |body: &Value, field: &str| -> Vec<String> {
        let mut v: Vec<String> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i[field].as_str().unwrap().to_owned())
            .collect();
        v.sort();
        v
    };
    let org = bob.org;
    let lists = |who: &'static str| {
        let w = &w;
        async move {
            let as_ = || w.as_(who).org(org);
            let agents = as_().get("/v1/agents").await.expect(StatusCode::OK).body;
            let live = as_().get(SESSIONS).await.expect(StatusCode::OK).body;
            let clients = as_()
                .get("/v1/mcp/clients")
                .await
                .expect(StatusCode::OK)
                .body;
            (
                names(&agents, "name"),
                names(&live, "agent_name"),
                names(&clients, "client_name"),
            )
        }
    };

    assert_eq!(agents_used(&w, org).await, 4);

    // While Noah is a member, his agents are listed with everyone else's.
    let (agents, live, clients) = lists("bob").await;
    let all = ["Mia's Claude", "Noah's Claude", "Noah's Cursor", "ci"];
    assert_eq!(agents, all);
    assert_eq!(live, all);
    assert_eq!(clients, ["ci-client", "mia-client", "noah-client"]);

    w.exec(
        "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
        &[bob.org, noah.id],
    )
    .await;

    // Removed: his agents, their live sessions and their clients leave the owner's and an
    // admin's lists alike. The agent identity and Mia's agent stay.
    for who in ["bob", "mia"] {
        let (agents, live, clients) = lists(who).await;
        assert_eq!(agents, ["Mia's Claude", "ci"], "{who}");
        assert_eq!(live, ["Mia's Claude", "ci"], "{who}");
        assert_eq!(clients, ["ci-client", "mia-client"], "{who}");
    }

    assert_eq!(
        agents_used(&w, org).await,
        2,
        "his agents no longer use up the limit"
    );

    // The session page still opens a session of his by its id.
    let public = w.public_id("agent_sessions", noahs_session).await;
    let one = w.as_("bob").get(&format!("{SESSIONS}/{public}")).await;
    assert_eq!(
        one.expect(StatusCode::OK).body["agent_name"],
        "Noah's Claude"
    );
}

/// The person an agent was connected by (its profile), planted as the superuser.
pub(super) async fn connected_by(w: &World, org: Uuid, agent: Uuid, person: Uuid) {
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO agent_profiles (org_id, agent_id, connected_by, connected_at) \
         VALUES ($1, $2, $3, now())",
    )
    .bind(org)
    .bind(agent)
    .bind(person)
    .execute(&mut c)
    .await
    .unwrap();
}

/// The person an agent was connected by, known only from its first sign-in code (connected
/// before profiles existed), planted as the superuser.
async fn signed_in_by(w: &World, org: Uuid, agent: Uuid, person: Uuid) {
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO agent_oauth_codes (org_id, agent_id, code_hash, client_id, redirect_uri, \
         code_challenge, created_by, expires_at) \
         VALUES ($1, $2, repeat('c', 64), 'c', 'cursor://cb', repeat('A', 43), $3, now())",
    )
    .bind(org)
    .bind(agent)
    .bind(person)
    .execute(&mut c)
    .await
    .unwrap();
    // Agent data model v2: migration 0103 gave such agents their owner from that code.
    sql::query("UPDATE agents SET kind = 'user', owner_user_id = $2 WHERE id = $1")
        .bind(agent)
        .bind(person)
        .execute(&mut c)
        .await
        .unwrap();
}

/// A grant of a new secret to `agent`, planted as the superuser.
async fn grant_one(w: &World, org: Uuid, agent: Uuid) {
    let mut m = w.pg.make(org).await;
    let env = m.place("p", "e").await.env;
    let secret = m.secret(env, "one").await;
    m.grant(agent, secret).await;
}

/// Owner decision 2026-12-14: removing a member deletes the agents they connected, with their
/// sessions and grants (kept in `deleted_rows`), and writes an `agent.deleted` event per agent
/// that names the member. Agent identities and other people's agents stay. Adding the person again
/// does not bring them back. Leaving does the same.
#[tokio::test]
async fn removing_a_member_deletes_their_agents_and_sessions() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let noah = w.person("noah").await;
    let mia = w.person("mia").await;
    let org = bob.org;
    w.plant(org, noah.id, "member").await;
    w.plant(org, mia.id, "member").await;
    let noahs = agent(&w, org, "Noah's Claude").await;
    let mias = agent(&w, org, "Mia's Claude").await;
    let ci = agent(&w, org, "ci").await;
    connected_by(&w, org, noahs, noah.id).await;
    connected_by(&w, org, mias, mia.id).await;
    // Connected before profiles existed: found through its first sign-in code.
    let old = agent(&w, org, "Noah's Cursor").await;
    signed_in_by(&w, org, old, noah.id).await;
    grant_one(&w, org, noahs).await;
    let noahs_session = fresh(&w, (org, noahs), "mcp").await;
    fresh(&w, (org, ci), "http").await;

    let public = w.user_public(noah.id).await;
    w.as_("bob")
        .org(org)
        .delete(&format!("/v1/orgs/current/members/{public}"))
        .await
        .expect(StatusCode::NO_CONTENT);

    assert_eq!(w.count("agents", org, &format!("id = '{noahs}'")).await, 0);
    assert_eq!(
        w.count("agent_sessions", org, &format!("agent_id = '{noahs}'"))
            .await,
        0
    );
    assert_eq!(w.count("agents", org, "true").await, 2, "Mia's and ci stay");
    assert_eq!(
        w.count(
            "deleted_rows",
            org,
            &format!("table_name = 'agents' AND deleted_rows.row ->> 'id' = '{noahs}'")
        )
        .await,
        1,
        "the agent is kept until the purge"
    );
    assert_eq!(
        w.count(
            "deleted_rows",
            org,
            &format!(
                "table_name = 'agent_sessions' AND deleted_rows.row ->> 'id' = '{noahs_session}'"
            )
        )
        .await,
        1
    );
    let mut c = w.pg.admin().await;
    assert_eq!(w.count("agents", org, &format!("id = '{old}'")).await, 0);
    assert_eq!(
        w.count("agent_grants", org, &format!("agent_id = '{noahs}'"))
            .await,
        0
    );
    let events: Vec<(String, String)> = sql::query_as(
        "SELECT target, attrs::text FROM audit_events \
         WHERE org_id = $1 AND kind = 'agent.deleted' ORDER BY at, seq",
    )
    .bind(org)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(events.len(), 2, "{events:?}");
    for (target, attrs) in &events {
        assert!(attrs.contains(&noah.id.to_string()), "{events:?}");
        let grants = if *target == format!("agent:{noahs}") {
            "1"
        } else {
            assert_eq!(*target, format!("agent:{old}"), "{events:?}");
            "0"
        };
        let attrs: Value = serde_json::from_str(attrs).unwrap();
        assert_eq!(
            attrs["grants_revoked"]["int"].to_string(),
            grants,
            "{events:?}"
        );
    }

    // Added again: he starts with no agents.
    w.plant(org, noah.id, "member").await;
    let agents = w.as_("bob").org(org).get("/v1/agents").await;
    let body = agents.expect(StatusCode::OK).body;
    let names: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert!(!names.contains(&"Noah's Claude"), "{names:?}");

    // Leaving deletes the leaver's agents too.
    let public = w.user_public(mia.id).await;
    w.as_("mia")
        .org(org)
        .delete(&format!("/v1/orgs/current/members/{public}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(w.count("agents", org, &format!("id = '{mias}'")).await, 0);
    assert_eq!(w.count("agents", org, "true").await, 1, "only ci stays");
}

/// Migration 0096 deletes the agents of members removed before removal deleted them, and keeps
/// agent identities and the agents of people still in the workspace.
#[tokio::test]
async fn the_upgrade_deletes_agents_left_by_removed_members() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let noah = w.person("noah").await;
    let org = bob.org;
    w.plant(org, noah.id, "member").await;
    let noahs = agent(&w, org, "Noah's Claude").await;
    let bobs = agent(&w, org, "Bob's Claude").await;
    agent(&w, org, "ci").await;
    connected_by(&w, org, noahs, noah.id).await;
    connected_by(&w, org, bobs, bob.id).await;
    let old = agent(&w, org, "Noah's Cursor").await;
    signed_in_by(&w, org, old, noah.id).await;
    // Removed as before this change: the membership goes, the agent stays.
    w.exec(
        "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
        &[org, noah.id],
    )
    .await;
    assert_eq!(w.count("agents", org, "true").await, 4);

    let mut c = w.pg.admin().await;
    for stmt in ["BEGIN", "SET LOCAL ROLE locksmith_owner"] {
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    for stmt in include_str!("../../migrations/0096_delete_removed_members_agents.sql")
        .split(';')
        .map(|s| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|s| !s.trim().is_empty())
    {
        // A test-only leak: the query API takes static SQL text.
        let stmt: &'static str = Box::leak(stmt.into_boxed_str());
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    sql::query("COMMIT").execute(&mut c).await.unwrap();

    assert_eq!(w.count("agents", org, &format!("id = '{noahs}'")).await, 0);
    assert_eq!(w.count("agents", org, &format!("id = '{old}'")).await, 0);
    assert_eq!(w.count("agents", org, "true").await, 2, "Bob's and ci stay");
}
