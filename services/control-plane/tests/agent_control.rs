//! Agent sessions, revoke, block, the org-wide pause and agent profiles as a person uses them
//! from the console. Rows the gateway would report are planted as the superuser.

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const SESSIONS: &str = "/v1/agent-sessions";
const PAUSE: &str = "/v1/orgs/current/agent-pause";
const MISSING: &str = "00000000-0000-4000-8000-000000000000";

/// An org nobody belongs to (used with the dev header) with one agent.
async fn org_with_agent(w: &World, name: &str) -> (Uuid, Uuid) {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let org: Uuid = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    (org, agent(w, org, &format!("{name}-agent")).await)
}

async fn agent(w: &World, org: Uuid, name: &str) -> Uuid {
    let mut c = w.pg.admin().await;
    sql::query_scalar(
        "INSERT INTO agents (org_id, name) VALUES ($1, $2) \
         RETURNING id",
    )
    .bind(org)
    .bind(name)
    .fetch_one(&mut c)
    .await
    .unwrap()
}

/// A session as the token mint and the gateway would record it: last seen `ago` seconds ago, opened `started` seconds
/// ago with one 15-minute token, used for `kind` (the agent MCP endpoint).
async fn session(
    w: &World,
    at: (Uuid, Uuid),
    jti: Uuid,
    kind: &str,
    ago: f64,
    started: f64,
) -> Uuid {
    let mut c = w.pg.admin().await;
    sql::query_scalar(
        "INSERT INTO agent_sessions (org_id, agent_id, token_jti, used, started_at, last_seen_at, expires_at) \
         VALUES ($1, $2, $3, ARRAY[$4 || ':agent'], now() - make_interval(secs => $6), \
                 now() - make_interval(secs => $5), now() - make_interval(secs => $6) + interval '15 minutes') \
         RETURNING id",
    )
    .bind(at.0)
    .bind(at.1)
    .bind(jti)
    .bind(kind)
    .bind(ago)
    .bind(started)
    .fetch_one(&mut c)
    .await
    .unwrap()
}

async fn fresh(w: &World, at: (Uuid, Uuid), kind: &str) -> Uuid {
    session(w, at, Uuid::new_v4(), kind, 0.0, 0.0).await
}

/// The org's listed sessions, each `id` (a public id) swapped for the row's uuid so tests compare it with the rows
/// they planted.
async fn listed(w: &World, org: Uuid) -> Vec<Value> {
    let r = w.anonymous().dev(org).get(SESSIONS).await;
    let mut items = r.expect(StatusCode::OK).body["items"]
        .as_array()
        .unwrap()
        .clone();
    for item in &mut items {
        let public = item["id"].as_str().unwrap().to_owned();
        assert!(public.starts_with("se_"), "{public}");
        item["id"] = json!(w.internal_id(&public).await.to_string());
    }
    items
}

/// The ids of the listed sessions in `state`, sorted.
fn ids(items: &[Value], state: &str) -> Vec<String> {
    let mut ids: Vec<String> = items
        .iter()
        .filter(|s| s["state"] == state)
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

fn sorted(ids: &[Uuid]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(Uuid::to_string).collect();
    ids.sort();
    ids
}

fn time(v: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(v.as_str().unwrap(), &Rfc3339).unwrap()
}

/// The org's ledger as `(kind, actor, target, attrs)` without the type tags of the attributes.
async fn events(w: &World, org: Uuid) -> Vec<(String, String, Option<String>, Value)> {
    let ledger = w.ledger(org).await.into_iter();
    ledger
        .map(|(kind, actor, target, attrs)| {
            let stored: serde_json::Map<String, Value> = serde_json::from_str(&attrs).unwrap();
            let plain = stored.into_iter().map(|(name, tagged)| {
                let value = tagged.as_object().and_then(|o| o.values().next().cloned());
                (name, value.unwrap())
            });
            (kind, actor, target, Value::Object(plain.collect()))
        })
        .collect()
}

#[tokio::test]
async fn sessions_of_the_last_day_are_listed_as_live_expired_or_revoked_without_a_token_id() {
    let w = World::start().await;
    let x = org_with_agent(&w, "list-x").await;
    let y = org_with_agent(&w, "list-y").await;
    let live = fresh(&w, x, "mcp").await;
    // Between calls for a few minutes, its token still valid: still live.
    let idle = session(&w, x, Uuid::new_v4(), "http", 300.0, 400.0).await;
    // Its 15-minute token has run out: ended.
    let expired = session(&w, x, Uuid::new_v4(), "http", 600.0, 1200.0).await;
    let revoked = fresh(&w, x, "mcp").await;
    w.exec(
        "UPDATE agent_sessions SET revoked_at = now() WHERE id = $1",
        &[revoked],
    )
    .await;
    // Last seen two days ago: not listed.
    session(&w, x, Uuid::new_v4(), "http", 172_800.0, 172_800.0).await;
    fresh(&w, y, "pg").await;

    let items = listed(&w, x.0).await;
    assert_eq!(items.len(), 4);
    assert_eq!(ids(&items, "live"), sorted(&[live, idle]));
    assert_eq!(ids(&items, "expired"), sorted(&[expired]));
    assert_eq!(ids(&items, "revoked"), sorted(&[revoked]));
    let find = |id: Uuid| items.iter().find(|s| s["id"] == id.to_string()).unwrap();
    let first = find(live);
    assert_eq!(first["agent_id"], x.1.to_string());
    assert_eq!(first["agent_name"], "list-x-agent");
    assert_eq!(first["used"], json!([{ "kind": "mcp", "slug": "agent" }]));
    assert_eq!(first["credential_kind"], Value::Null);
    assert_eq!(first["ended_at"], Value::Null);
    let old = find(expired);
    assert_eq!(old["ended_at"], old["expires_at"]);
    let lifetime = time(&old["expires_at"]) - time(&old["started_at"]);
    assert_eq!(lifetime.whole_seconds(), 900);
    assert!(find(revoked)["ended_at"].is_string());
    let mut keys: Vec<&str> = first
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "agent_id",
            "agent_name",
            "blocked",
            "calls",
            "credential_kind",
            "ended_at",
            "expires_at",
            "id",
            "ip",
            "last_seen_at",
            "started_at",
            "state",
            "used",
            "user_agent"
        ]
    );
    assert!(!serde_json::to_string(&items).unwrap().contains("jti"));
    w.anonymous()
        .get(SESSIONS)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_call_count_is_shown_to_everyone_and_the_address_only_to_owners_and_admins() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(bob.org, carol.id, "member").await;
    let at = (bob.org, agent(&w, bob.org, "calls").await);
    // Carol registered it: a member sees only the sessions of their own agents.
    w.exec(
        "UPDATE agents SET created_by = $1 WHERE id = $2",
        &[carol.id, at.1],
    )
    .await;
    let id = fresh(&w, at, "http").await;
    w.exec(
        "UPDATE agent_sessions SET calls = 7, ip = '203.0.113.7', user_agent = 'claude-code/2.1' \
         WHERE id = $1",
        &[id],
    )
    .await;
    let seen = json!({ "calls": 7, "ip": "203.0.113.7", "user_agent": "claude-code/2.1" });
    let hidden = json!({ "calls": 7, "ip": null, "user_agent": null });
    let pick = |r: common::people::Reply| {
        let s = &r.expect(StatusCode::OK).body["items"][0];
        json!({ "calls": s["calls"], "ip": s["ip"], "user_agent": s["user_agent"] })
    };
    // The dev service (no person) and the owner see the address; a member does not.
    assert_eq!(pick(w.anonymous().dev(bob.org).get(SESSIONS).await), seen);
    assert_eq!(pick(w.as_("bob").get(SESSIONS).await), seen);
    assert_eq!(
        pick(w.as_("carol").org(bob.org).get(SESSIONS).await),
        hidden
    );
    w.plant(bob.org, carol.id, "admin").await;
    assert_eq!(pick(w.as_("carol").org(bob.org).get(SESSIONS).await), seen);
}

#[tokio::test]
async fn revoking_a_session_revokes_its_token_is_recorded_and_refuses_what_is_not_ours() {
    let w = World::start().await;
    let x = org_with_agent(&w, "rev-x").await;
    let y = org_with_agent(&w, "rev-y").await;
    let one = fresh(&w, x, "mcp").await;
    let keep = fresh(&w, x, "pg").await;
    let theirs = fresh(&w, y, "mcp").await;

    let revoke = async |id: &str| {
        let path = format!("{SESSIONS}/{id}/revoke");
        w.anonymous().dev(x.0).post(&path, Value::Null).await.status
    };
    let (theirs_p, one_p) = (
        w.public_id("agent_sessions", theirs).await,
        w.public_id("agent_sessions", one).await,
    );
    assert_eq!(revoke(&theirs_p).await, StatusCode::NOT_FOUND);
    assert_eq!(revoke("se_00000000000000").await, StatusCode::NOT_FOUND);
    assert_eq!(revoke(MISSING).await, StatusCode::NOT_FOUND);
    assert_eq!(revoke("not-a-uuid").await, StatusCode::NOT_FOUND);
    // The internal uuid names nothing.
    assert_eq!(revoke(&one.to_string()).await, StatusCode::NOT_FOUND);
    assert_eq!(revoke(&one_p).await, StatusCode::NO_CONTENT);
    assert_eq!(revoke(&one_p).await, StatusCode::NOT_FOUND);

    let left = listed(&w, x.0).await;
    assert_eq!(ids(&left, "live"), sorted(&[keep]));
    assert_eq!(ids(&left, "revoked"), sorted(&[one]));
    assert_eq!(ids(&listed(&w, y.0).await, "live"), sorted(&[theirs]));
    assert_eq!(
        events(&w, x.0).await,
        [(
            "session.revoked".to_owned(),
            "service:dev_auth".to_owned(),
            Some(format!("agent:{}", x.1)),
            json!({ "session_id": one }),
        )]
    );
}

#[tokio::test]
async fn revoke_all_ends_every_live_session_of_the_org_and_records_the_count() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let x = (bob.org, agent(&w, bob.org, "all").await);
    let y = org_with_agent(&w, "all-y").await;
    fresh(&w, x, "mcp").await;
    // Idle, token still valid: live.
    session(&w, x, Uuid::new_v4(), "http", 300.0, 400.0).await;
    // Token run out: left alone.
    let expired = session(&w, x, Uuid::new_v4(), "http", 600.0, 1200.0).await;
    fresh(&w, y, "mcp").await;

    let all = format!("{SESSIONS}/revoke-all");
    let r = w.as_("bob").post(&all, Value::Null).await;
    assert_eq!(r.expect(StatusCode::OK).body, json!({ "revoked": 2 }));
    let left = listed(&w, x.0).await;
    assert!(ids(&left, "live").is_empty());
    assert_eq!(ids(&left, "revoked").len(), 2);
    assert_eq!(ids(&left, "expired"), sorted(&[expired]));
    assert_eq!(ids(&listed(&w, y.0).await, "live").len(), 1);
    // The signed-in person is the actor.
    let recorded: Vec<_> = events(&w, x.0).await;
    let last = recorded.last().unwrap();
    assert_eq!(
        last,
        &(
            "session.revoked".to_owned(),
            format!("user:{}", bob.id),
            Some(format!("org:{}", bob.org)),
            json!({ "sessions_revoked": 2 }),
        )
    );
}

#[tokio::test]
async fn pausing_and_resuming_every_agent_is_recorded_once_per_change() {
    let w = World::start().await;
    let x = org_with_agent(&w, "pause-x").await;
    let y = org_with_agent(&w, "pause-y").await;
    let get = async |org: Uuid| w.anonymous().dev(org).get(PAUSE).await.body["paused"].clone();
    let put = async |body: Value| w.anonymous().dev(x.0).put(PAUSE, body).await;
    assert_eq!(
        w.anonymous().dev(x.0).get(PAUSE).await.body,
        json!({ "paused": false, "held_by": [], "can_resume": false })
    );
    for _ in 0..2 {
        let r = put(json!({ "paused": true })).await;
        let body = r.expect(StatusCode::OK).body;
        assert_eq!(body["paused"], true);
        assert_eq!(body["can_resume"], true);
        assert_eq!(body["held_by"][0]["key"], "admin.agents");
    }
    assert_eq!(get(x.0).await, true);
    assert_eq!(get(y.0).await, false);
    assert_eq!(
        w.count(
            "workspace_holds",
            x.0,
            "key = 'admin.agents' AND lifted_at IS NULL AND org_id = $1"
        )
        .await,
        1
    );
    let resumed = put(json!({ "paused": false }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(resumed["paused"], false);
    // The pause is the workspace's `admin.agents` hold: each change is recorded as the hold and as
    // the pause people know.
    let org = Some(format!("org:{}", x.0));
    let by = "service:dev_auth".to_owned();
    assert_eq!(
        events(&w, x.0).await,
        [
            (
                "workspace.held".to_owned(),
                by.clone(),
                org.clone(),
                json!({ "hold": "admin.agents", "stops": "agents" }),
            ),
            (
                "agents.paused".to_owned(),
                by.clone(),
                org.clone(),
                json!({})
            ),
            (
                "workspace.released".to_owned(),
                by.clone(),
                org.clone(),
                json!({ "hold": "admin.agents" }),
            ),
            ("agents.resumed".to_owned(), by, org, json!({})),
        ]
    );

    for bad in [
        json!({ "paused": "yes" }),
        json!({ "paused": true, "x": 1 }),
    ] {
        put(bad).await.expect(StatusCode::BAD_REQUEST);
    }
    let nobody = w.anonymous().put(PAUSE, json!({ "paused": true })).await;
    nobody.expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn blocking_an_agent_holds_its_live_sessions_and_each_change_is_recorded() {
    let w = World::start().await;
    let x = org_with_agent(&w, "block-x").await;
    let y = org_with_agent(&w, "block-y").await;
    let live = fresh(&w, x, "mcp").await;
    let other = fresh(&w, y, "mcp").await;
    let path = format!("/v1/agents/{}/block", x.1);
    let put = async |body: Value| w.anonymous().dev(x.0).put(&path, body).await;

    let hour = put(json!({ "duration": "1h" }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(hour.body["blocked"], true);
    let ends = (time(&hour.body["until"]) - OffsetDateTime::now_utc()).whole_minutes();
    assert!((55..=65).contains(&ends), "{ends}");
    // Refused, not ended: its token is on no revoked list, so it works again when the block ends.
    let held = listed(&w, x.0).await;
    assert_eq!(ids(&held, "live"), sorted(&[live]));
    assert!(held.iter().all(|s| s["blocked"] == (s["state"] == "live")));
    assert_eq!(
        w.count("agent_sessions", x.0, "revoked_at IS NOT NULL")
            .await,
        0
    );
    assert_eq!(ids(&listed(&w, y.0).await, "live"), sorted(&[other]));

    let ever = put(json!({ "duration": "indefinite" })).await;
    assert_eq!(
        ever.expect(StatusCode::OK).body,
        json!({ "blocked": true, "until": null })
    );
    assert_eq!(
        w.count("agents", x.0, "blocked_until = 'infinity'").await,
        1
    );

    for _ in 0..2 {
        let r = w.anonymous().dev(x.0).delete(&path).await;
        assert_eq!(
            r.expect(StatusCode::OK).body,
            json!({ "blocked": false, "until": null })
        );
    }
    let back = listed(&w, x.0).await;
    assert_eq!(ids(&back, "live"), sorted(&[live]));
    assert!(back.iter().all(|s| s["blocked"] == false));
    assert_eq!(
        events(&w, x.0).await,
        ["agent.blocked", "agent.blocked", "agent.unblocked"].map(|kind| (
            kind.to_owned(),
            "service:dev_auth".to_owned(),
            Some(format!("agent:{}", x.1)),
            json!({}),
        ))
    );

    let theirs = format!("/v1/agents/{}/block", y.1);
    let r = w
        .anonymous()
        .dev(x.0)
        .put(&theirs, json!({ "duration": "1h" }));
    r.await.expect(StatusCode::NOT_FOUND);
    let missing = format!("/v1/agents/{MISSING}/block");
    let r = w.anonymous().dev(x.0).delete(&missing).await;
    r.expect(StatusCode::NOT_FOUND);
    put(json!({ "duration": "2h" }))
        .await
        .expect(StatusCode::BAD_REQUEST);

    // A time of one's own: in the future, at most a year away, and not together with a duration.
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
    let stamp = |t: OffsetDateTime| t.format(&Rfc3339).unwrap();
    let at = now + time::Duration::hours(3);
    let custom = put(json!({ "until": stamp(at) })).await;
    assert_eq!(time(&custom.expect(StatusCode::OK).body["until"]), at);
    for bad in [
        json!({ "until": stamp(now - time::Duration::minutes(1)) }),
        json!({ "until": stamp(now + time::Duration::days(400)) }),
        json!({ "until": "tomorrow" }),
        json!({ "duration": "1h", "until": stamp(at) }),
        json!({}),
    ] {
        let r = put(bad).await.expect(StatusCode::BAD_REQUEST);
        assert_eq!(r.body["type"], "urn:locksmith:problem:validation");
    }
    let nobody = w.anonymous().put(&path, json!({ "duration": "1h" })).await;
    nobody.expect(StatusCode::UNAUTHORIZED);
}

/// Blocking a user's agents holds the sessions of every agent they own, and no one else's, until it ends.
#[tokio::test]
async fn blocking_a_members_agents_holds_their_sessions_until_it_ends() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let noah = w.person("noah").await;
    let org = bob.org;
    w.plant(org, noah.id, "member").await;
    let noahs = agent(&w, org, "Noah's Claude").await;
    let ci = agent(&w, org, "ci").await;
    {
        let mut c = w.pg.admin().await;
        sql::query("UPDATE agents SET kind = 'user', owner_user_id = $2 WHERE id = $1")
            .bind(noahs)
            .bind(noah.id)
            .execute(&mut c)
            .await
            .unwrap();
    }
    let his = fresh(&w, (org, noahs), "mcp").await;
    let other = fresh(&w, (org, ci), "http").await;
    let path = format!(
        "/v1/orgs/current/members/{}/agent-block",
        w.user_public(noah.id).await
    );
    let held = async || {
        let items = listed(&w, org).await;
        assert_eq!(ids(&items, "live"), sorted(&[his, other]));
        let of: Vec<Value> = items.into_iter().filter(|s| s["blocked"] == true).collect();
        ids(&of, "live")
    };
    let body = json!({ "duration": "1h" });
    let r = w.as_("bob").org(org).put(&path, body).await;
    r.expect(StatusCode::OK);
    assert_eq!(held().await, sorted(&[his]));
    let r = w.as_("bob").org(org).delete(&path).await;
    r.expect(StatusCode::OK);
    assert!(held().await.is_empty());
    assert_eq!(
        w.count("agent_sessions", org, "revoked_at IS NOT NULL")
            .await,
        0
    );
}

#[tokio::test]
async fn a_profile_says_who_connected_an_agent_from_what_and_hides_addresses_from_members() {
    let w = World::start().await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(bob.org, carol.id, "member").await;
    let claude = agent(&w, bob.org, "Claude Code").await;
    let ci = agent(&w, bob.org, "ci").await;
    let old = agent(&w, bob.org, "Cursor 2").await;
    {
        let mut c = w.pg.admin().await;
        sql::query(
            "INSERT INTO agent_profiles (org_id, agent_id, connected_by, connected_at, \
             connect_timezone, connect_user_agent, connect_ip, connect_location, \
             oauth_client_name, oauth_redirect_uri, mcp_client_name, mcp_client_version, \
             mcp_capabilities, mcp_user_agent, mcp_ip, mcp_initialized_at, first_seen_at, \
             last_seen_at, calls, last_ip, last_user_agent) \
             VALUES ($1, $2, $3, now(), 'Asia/Jerusalem', 'Mozilla/5.0 (test)', '203.0.113.9', \
             'Tel Aviv, IL', 'Claude Code (locksmith)', 'http://localhost:53124/callback', \
             'claude-code', '2.1.0', '{roots,sampling}', 'claude-code/2.1', '203.0.113.9', now(), \
             now(), now(), 12, '203.0.113.10', 'claude-code/2.1')",
        )
        .bind(bob.org)
        .bind(claude)
        .bind(bob.id)
        .execute(&mut c)
        .await
        .unwrap();
        // An agent connected before profiles existed: its person comes from its sign-in code.
        sql::query(
            "INSERT INTO agent_oauth_codes (org_id, agent_id, code_hash, client_id, redirect_uri, \
             code_challenge, created_by, expires_at) \
             VALUES ($1, $2, repeat('a', 64), 'c', 'cursor://cb', repeat('A', 43), $3, now())",
        )
        .bind(bob.org)
        .bind(old)
        .bind(carol.id)
        .execute(&mut c)
        .await
        .unwrap();
        // Agent data model v2: migration 0103 gave such agents their owner from that code.
        sql::query("UPDATE agents SET kind = 'user', owner_user_id = $2 WHERE id = $1")
            .bind(old)
            .bind(carol.id)
            .execute(&mut c)
            .await
            .unwrap();
    }
    w.exec(
        "UPDATE agents SET blocked_until = 'infinity' WHERE id = $1",
        &[ci],
    )
    .await;

    let mine = w.as_("bob").get("/v1/agent-profiles").await;
    let mine = mine.expect(StatusCode::OK).body;
    assert_eq!(mine["network"], true);
    assert_eq!(mine["items"].as_array().unwrap().len(), 3);
    // Listed by name, in the database's collation: found here by name.
    let named = |list: &Value, name: &str| -> Value {
        let items = list["items"].as_array().unwrap().iter();
        items
            .clone()
            .find(|p| p["agent_name"] == name)
            .unwrap()
            .clone()
    };
    let p = &named(&mine, "Claude Code");
    assert_eq!(p["agent_id"], claude.to_string());
    assert_eq!(p["type"], "person");
    assert_eq!(p["credential"], "oauth");
    assert_eq!(
        p["person"],
        json!({ "user_id": w.user_public(bob.id).await, "email": "bob@acme.test" })
    );
    assert_eq!(p["product"], "Claude Code");
    assert_eq!(p["logo"], "claude");
    assert_eq!(p["mcp"]["name"], "claude-code");
    assert_eq!(p["mcp"]["capabilities"], json!(["roots", "sampling"]));
    assert_eq!(p["mcp"]["ip"], "203.0.113.9");
    assert_eq!(
        p["registration"],
        json!({
            "name": "Claude Code (locksmith)", "uri": null, "software_id": null,
            "software_version": null, "returns_to": "this computer",
        })
    );
    assert_eq!(p["connected"]["timezone"], "Asia/Jerusalem");
    assert_eq!(p["connected"]["user_agent"], "Mozilla/5.0 (test)");
    assert_eq!(p["connected"]["location"], "Tel Aviv, IL");
    assert_eq!(p["block"], Value::Null);
    assert_eq!(p["usage"]["calls"], 12);
    assert_eq!(p["usage"]["last_ip"], "203.0.113.10");

    let before = &named(&mine, "Cursor 2");
    assert_eq!(before["type"], "person");
    assert_eq!(before["person"]["user_id"], w.user_public(carol.id).await);
    assert_eq!(before["product"], "Cursor");
    assert_eq!(before["logo"], "cursor");
    for part in ["mcp", "registration", "connected", "block"] {
        assert_eq!(before[part], Value::Null, "{part}");
    }
    assert_eq!(before["usage"]["calls"], 0);

    let service = &named(&mine, "ci");
    assert_eq!(service["type"], "agent_identity");
    assert_eq!(service["credential"], "enrollment_secret");
    assert_eq!(service["person"], Value::Null);
    assert_eq!(service["product"], Value::Null);
    assert_eq!(service["block"], json!({ "until": null }));

    // A member reads the same profiles without addresses, User-Agents or the location.
    let theirs = w.as_("carol").org(bob.org).get("/v1/agent-profiles").await;
    let theirs = theirs.expect(StatusCode::OK).body;
    assert_eq!(theirs["network"], false);
    let p = &named(&theirs, "Claude Code");
    assert_eq!(p["product"], "Claude Code");
    assert_eq!(p["connected"]["timezone"], "Asia/Jerusalem");
    for (part, field) in [
        ("mcp", "ip"),
        ("mcp", "user_agent"),
        ("connected", "ip"),
        ("connected", "user_agent"),
        ("connected", "location"),
        ("usage", "last_ip"),
        ("usage", "last_user_agent"),
    ] {
        assert_eq!(p[part][field], Value::Null, "{part}.{field}");
    }
    let text = serde_json::to_string(&theirs).unwrap();
    assert!(!text.contains("203.0.113"), "{text}");
    w.anonymous()
        .get("/v1/agent-profiles")
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

/// Place a hold on `org` as a service would (billing, security), or as an admin did.
async fn hold(w: &World, org: Uuid, key: &str, stops: &[&str]) {
    let mut c = w.pg.admin().await;
    sql::query(
        "INSERT INTO workspace_holds (org_id, key, stops, reason, placed_by) \
         VALUES ($1, $2, $3, $4, 'service:test')",
    )
    .bind(org)
    .bind(key)
    .bind(stops.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    .bind(format!("Held by {key}."))
    .execute(&mut c)
    .await
    .unwrap();
}

#[tokio::test]
async fn resume_lets_agents_work_under_any_admin_hold_and_says_what_else_stops_them() {
    let w = World::start().await;
    let x = org_with_agent(&w, "resume-x").await;
    let put = async |body: Value| w.anonymous().dev(x.0).put(PAUSE, body).await;
    // An admin freeze stops changes and agents: Resume lets agents work and keeps the freeze.
    let freeze = w
        .anonymous()
        .dev(x.0)
        .put(
            "/v1/orgs/current/holds/admin.freeze",
            json!({ "stops": ["agents", "changes"], "reason": "Incident review." }),
        )
        .await;
    freeze.expect(StatusCode::OK);
    let before = w.anonymous().dev(x.0).get(PAUSE).await.body;
    assert_eq!(before["paused"], true);
    assert_eq!(before["can_resume"], true);
    let after = put(json!({ "paused": false }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        after,
        json!({ "paused": false, "held_by": [], "can_resume": false })
    );
    let holds = w
        .anonymous()
        .dev(x.0)
        .get("/v1/orgs/current/holds")
        .await
        .body;
    assert_eq!(holds["items"].as_array().unwrap().len(), 1);
    assert_eq!(holds["items"][0]["key"], "admin.freeze");
    assert_eq!(holds["items"][0]["stops"], json!(["changes"]));
    // A service's hold is not the admin's to lift: Resume changes nothing and says why.
    put(json!({ "paused": true })).await.expect(StatusCode::OK);
    hold(&w, x.0, "billing.suspension", &["agents", "relay"]).await;
    let state = w.anonymous().dev(x.0).get(PAUSE).await.body;
    assert_eq!(state["can_resume"], false);
    assert_eq!(state["held_by"].as_array().unwrap().len(), 2);
    let refused = put(json!({ "paused": false })).await;
    assert_eq!(refused.status, StatusCode::LOCKED, "{}", refused.body);
    assert_eq!(refused.body["detail"], "Held by billing.suspension.");
    let still = w.anonymous().dev(x.0).get(PAUSE).await.body;
    assert_eq!(still["held_by"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn only_owners_and_admins_pause_or_resume_and_a_member_hears_403_first() {
    let w = World::start().await;
    let owner = w.person("olivia").await;
    let member = w.person("mia").await;
    w.plant(owner.org, member.id, "member").await;
    for body in [json!({ "paused": true }), json!({ "paused": "yes" })] {
        let r = w.as_("mia").org(owner.org).put(PAUSE, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
}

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
async fn connected_by(w: &World, org: Uuid, agent: Uuid, person: Uuid) {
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
    let mut c = w.pg.admin().await;
    let project: Uuid =
        sql::query_scalar("INSERT INTO projects (org_id, name) VALUES ($1, 'p') RETURNING id")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    let env: Uuid = sql::query_scalar(
        "INSERT INTO environments (org_id, project_id, name) VALUES ($1, $2, 'e') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let secret: Uuid = sql::query_scalar(
        "INSERT INTO secrets (org_id, project_id, environment_id, name) \
         VALUES ($1, $2, $3, 'one') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .bind(env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    sql::query("INSERT INTO agent_grants (org_id, agent_id, secret_id) VALUES ($1, $2, $3)")
        .bind(org)
        .bind(agent)
        .bind(secret)
        .execute(&mut c)
        .await
        .unwrap();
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
    for stmt in include_str!("../migrations/0096_delete_removed_members_agents.sql")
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

/// Agent data model v2, slice V5 (review): limits an owner or admin put on an agent, or on one of its grants, can't
/// be changed or taken off by the agent's own user; limits that user set stay theirs to change.
#[tokio::test]
async fn limits_an_admin_set_are_the_admins_to_change() {
    let w = World::start().await;
    let owner = w.person("olivia").await;
    let member = w.person("mia").await;
    w.plant(owner.org, member.id, "member").await;
    let agent = agent(&w, owner.org, "mias-agent").await;
    w.exec(
        "UPDATE agents SET kind = 'user', owner_user_id = $2 WHERE id = $1",
        &[agent, member.id],
    )
    .await;
    let uri = format!("/v1/agents/{agent}/limits");
    let only_get = json!({"limits": {"v": 1, "rules": [{"methods": ["GET"], "effect": "allow"}]}});
    let off = json!({ "limits": null });

    // The user's own limits are theirs to change.
    let r = w
        .as_("mia")
        .org(owner.org)
        .put(&uri, only_get.clone())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = w.as_("mia").org(owner.org).put(&uri, off.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // Once the owner sets them, the user can neither loosen nor take them off.
    let r = w
        .as_("olivia")
        .org(owner.org)
        .put(&uri, only_get.clone())
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    for body in [
        off.clone(),
        json!({"limits": {"v": 1, "rules": [{"effect": "allow"}]}}),
    ] {
        let r = w.as_("mia").org(owner.org).put(&uri, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    let r = w.as_("olivia").org(owner.org).put(&uri, off).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body["limits"].is_null(), "{}", r.body);
    let r = w.as_("mia").org(owner.org).put(&uri, only_get).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}
