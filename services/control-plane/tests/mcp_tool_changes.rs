//! What a server does when one of its tools changes (owner decision 2026-12-24): a changed description, a schema that
//! can refuse old calls, or a changed or added hint holds everyone's calls until a review, unless an admin lets some
//! or all of them run.

mod common;

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use serde_json::{Value, json};
use uuid::Uuid;

const TOOL: &str = "find";

/// `find` as the gateway lists it, with these properties and required names.
fn find(hash: char, properties: Value, required: Value) -> Value {
    let mut t = seen(TOOL, hash);
    t["input_schema"] = json!({ "type": "object", "properties": properties, "required": required });
    t["read_only_hint"] = json!(true);
    t
}

fn plain() -> Value {
    find('a', json!({ "q": { "type": "string" } }), json!(["q"]))
}

fn broken() -> Value {
    find(
        'a',
        json!({ "q": { "type": "string" }, "repo": { "type": "string" } }),
        json!(["q", "repo"]),
    )
}

/// A server with `find` reviewed as a query, open to everyone.
async fn docs(w: &World, org: Uuid, agent: Uuid) -> Uuid {
    let server = connect(w, org, open_server("docs")).await;
    decisions(w, org, server, agent, json!([plain()])).await;
    review(w, org, server, TOOL, "read").await;
    rule(
        w,
        org,
        server,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
    )
    .await;
    server
}

/// The gateway lists `tool` for `agent`: the decision and whether the change is why.
async fn ask(w: &World, org: Uuid, server: Uuid, agent: Uuid, tool: &Value) -> (String, bool) {
    let answer = decisions(w, org, server, agent, json!([tool])).await;
    let t = &answer["tools"][0];
    (
        t["decision"].as_str().unwrap().to_owned(),
        t["held_for_change"].as_bool().unwrap(),
    )
}

fn runs() -> (String, bool) {
    ("allow".to_owned(), false)
}

fn waits() -> (String, bool) {
    ("approve".to_owned(), true)
}

async fn stored(w: &World, org: Uuid, server: Uuid) -> Value {
    as_in(w, "olga", org)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body["items"][0]
        .clone()
}

fn settings(description: &str, schema: &str, hints: &str, exceptions: Value) -> Value {
    json!({ "when_tool_changes": { "description": description, "schema": schema, "hints": hints,
                                   "exceptions": exceptions } })
}

async fn set(w: &World, who: &str, org: Uuid, server: Uuid, body: Value) -> common::people::Reply {
    as_in(w, who, org)
        .patch(&format!("{SERVERS}/{server}"), body)
        .await
}

#[tokio::test]
async fn a_breaking_schema_and_a_changed_or_added_hint_hold_calls_until_a_review() {
    let w = world().await;
    let x = workspace(&w, "changes").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = docs(&w, x.id, ci).await;
    let new = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        new["when_tool_changes"],
        json!({ "description": "hold", "schema": "hold", "hints": "hold", "exceptions": [] })
    );
    assert_eq!(ask(&w, x.id, server, ci, &plain()).await, runs());

    // A parameter nobody has to send breaks no call, and a gateway that sends no schema changes nothing.
    let wider = find(
        'a',
        json!({ "q": { "type": "string" }, "page": { "type": "integer" } }),
        json!(["q"]),
    );
    assert_eq!(ask(&w, x.id, server, ci, &wider).await, runs());
    let mut silent = plain();
    silent.as_object_mut().unwrap().remove("input_schema");
    assert_eq!(ask(&w, x.id, server, ci, &silent).await, runs());
    assert_eq!(
        stored(&w, x.id, server).await["schema_changed_at"],
        Value::Null
    );

    // A parameter taken away and another now required: held, and the review sees which.
    assert_eq!(ask(&w, x.id, server, ci, &broken()).await, waits());
    let t = stored(&w, x.id, server).await;
    assert_eq!(
        t["schema_changes"],
        json!(["page: removed", "repo: now required"])
    );
    assert_eq!(
        t["parameter_changes"],
        json!([
            { "name": "page", "change": "removed", "required": null, "was_required": false, "details": [] },
            { "name": "repo", "change": "added", "required": true, "was_required": null, "details": [] },
        ])
    );
    assert_eq!(t["risk"], "read", "the review stays on the tool");
    assert_ne!(t["reviewed_at"], Value::Null);
    // Going back is no way around the review.
    assert_eq!(ask(&w, x.id, server, ci, &plain()).await, waits());
    ask(&w, x.id, server, ci, &broken()).await;
    review(&w, x.id, server, TOOL, "read").await;
    assert_eq!(ask(&w, x.id, server, ci, &broken()).await, runs());

    // The server adds a hint it did not give before.
    let mut hinted = broken();
    hinted["destructive_hint"] = json!(true);
    assert_eq!(ask(&w, x.id, server, ci, &hinted).await, waits());
    hinted["read_only_hint"] = json!(false);
    ask(&w, x.id, server, ci, &hinted).await;
    let t = stored(&w, x.id, server).await;
    assert_eq!(t["previous_read_only_hint"], true, "as last reviewed");
    assert_eq!(t["previous_destructive_hint"], Value::Null);
    assert_eq!(t["read_only_hint"], false);
    assert_ne!(t["hints_changed_at"], Value::Null);
    review(&w, x.id, server, TOOL, "read").await;
    assert_eq!(ask(&w, x.id, server, ci, &hinted).await, runs());

    // A schema the store cannot take is refused whole.
    for bad in [
        json!([1]),
        json!({ "a": "\u{0}" }),
        json!({ "a": "x".repeat(20_001) }),
    ] {
        let mut t = plain();
        t["input_schema"] = bad;
        gateway(&w, x.id)
            .post(
                &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
                json!({ "agent_id": ci, "tools": [t] }),
            )
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn an_admin_chooses_what_holds_and_whose_calls_wait() {
    let w = world().await;
    let x = workspace(&w, "choose").await;
    let ana = member(&w, x.id, "ana", "member").await;
    let ben = member(&w, x.id, "ben", "member").await;
    let anas = agent(&w, x.id, "anas", Some(ana)).await;
    let anas_other = agent(&w, x.id, "anas-other", Some(ana)).await;
    let bens = agent(&w, x.id, "bens", Some(ben)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = docs(&w, x.id, ci).await;

    // Schema changes run for everyone, except ana's agents; one of hers runs again.
    let saved = set(
        &w,
        "olga",
        x.id,
        server,
        settings(
            "hold",
            "run",
            "hold",
            json!([
                { "subject_kind": "user", "subject_id": ana, "description": "hold", "schema": "hold", "hints": "hold" },
                { "subject_kind": "agent", "subject_id": anas_other, "description": "run", "schema": "run", "hints": "run" },
            ]),
        ),
    )
    .await
    .expect(StatusCode::OK)
    .body;
    let kept = &saved["when_tool_changes"];
    assert_eq!(kept["schema"], "run");
    assert_eq!(kept["exceptions"][0]["subject_kind"], "user");
    let shown = kept["exceptions"][0]["subject_id"].as_str().unwrap();
    assert!(shown.starts_with("usr_"), "{shown}");
    for (agent, want) in [
        (ci, runs()),
        (bens, runs()),
        (anas, waits()),
        (anas_other, runs()),
    ] {
        assert_eq!(ask(&w, x.id, server, agent, &broken()).await, want);
    }
    // The description still holds everyone but the agent let through.
    let mut reworded = broken();
    reworded["description_sha256"] = json!(sha('b'));
    for (agent, want) in [
        (ci, waits()),
        (bens, waits()),
        (anas, waits()),
        (anas_other, runs()),
    ] {
        assert_eq!(ask(&w, x.id, server, agent, &reworded).await, want);
    }

    // What the API showed can be sent back as it is, and an exception goes with its subject.
    set(
        &w,
        "olga",
        x.id,
        server,
        json!({ "when_tool_changes": kept }),
    )
    .await
    .expect(StatusCode::OK);
    // Another change to the server leaves the settings alone.
    let after = set(&w, "olga", x.id, server, json!({ "display_name": "Docs" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(&after["when_tool_changes"], kept);
    w.exec(
        "DELETE FROM memberships WHERE org_id = $1 AND user_id = $2",
        &[x.id, ana],
    )
    .await;
    let left = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}"))
        .await
        .expect(StatusCode::OK)
        .body;
    let left = left["when_tool_changes"]["exceptions"]
        .as_array()
        .unwrap()
        .clone();
    assert!(left.iter().all(|e| e["subject_kind"] != "user"), "{left:?}");
}

#[tokio::test]
async fn only_admins_change_it_and_a_member_does_not_see_who_is_named() {
    let w = world().await;
    let x = workspace(&w, "who").await;
    let ana = member(&w, x.id, "ana", "member").await;
    let sam = member(&w, x.id, "sam", "member").await;
    let anas = agent(&w, x.id, "anas", Some(ana)).await;
    let server = docs(&w, x.id, anas).await;
    let stewards = group_of(&w, x.id, "stewards", &[sam]).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, stewards],
    )
    .await;
    let exception = |kind: &str, id: Value| json!({ "subject_kind": kind, "subject_id": id, "description": "run", "schema": "run", "hints": "run" });
    let open = settings(
        "run",
        "run",
        "run",
        json!([exception("agent", json!(anas))]),
    );
    // Neither a member, whose own agent it would free, nor a steward.
    for who in ["ana", "sam"] {
        set(&w, who, x.id, server, open.clone())
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    set(&w, "olga", x.id, server, open)
        .await
        .expect(StatusCode::OK);
    let seen_by = async |who: &str| {
        as_in(&w, who, x.id)
            .get(&format!("{SERVERS}/{server}"))
            .await
            .expect(StatusCode::OK)
            .body["when_tool_changes"]["exceptions"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(seen_by("ana").await, 0);
    assert_eq!(seen_by("sam").await, 1);

    for bad in [
        json!([exception("everyone", Value::Null)]),
        json!([exception("agent", Value::Null)]),
        json!([exception("user_agents", json!(anas))]),
        json!([exception("agent", json!(Uuid::now_v7()))]),
        json!([exception("user", json!("usr_nobody"))]),
        json!([
            exception("agent", json!(anas)),
            exception("agent", json!(anas))
        ]),
        Value::Array(
            (0..51)
                .map(|_| exception("user_agents", Value::Null))
                .collect(),
        ),
    ] {
        let r = set(
            &w,
            "olga",
            x.id,
            server,
            settings("hold", "hold", "hold", bad.clone()),
        )
        .await;
        assert!(r.status.is_client_error(), "{bad}");
    }
}

#[tokio::test]
async fn a_change_holds_an_owners_agent_too_and_an_old_pass_does_not_cover_it() {
    let w = world().await;
    let x = workspace(&w, "owner").await;
    let olga = w.person("olga").await.id;
    let olgas = agent(&w, x.id, "olgas", Some(olga)).await;
    let server = docs(&w, x.id, olgas).await;
    assert_eq!(ask(&w, x.id, server, olgas, &plain()).await, runs());
    assert_eq!(ask(&w, x.id, server, olgas, &broken()).await, waits());

    let held = async |args: char| {
        gateway(&w, x.id)
            .post(
                &format!("/internal/v1/gateway/mcp-servers/{server}/held-calls"),
                json!({ "agent_id": olgas, "tool": TOOL, "args_sha256": sha(args), "args_preview": {} }),
            )
            .await
            .expect(StatusCode::OK)
            .body
    };
    let first = held('b').await;
    assert_eq!(first["outcome"], "waiting", "{first}");
    // Someone lets the tool through for an hour, and the server then changes it once more.
    w.exec(
        "UPDATE mcp_requests SET state = 'approved', decided_at = now(), approve_scope = 'tool', \
           pass_until = now() + interval '1 hour' WHERE org_id = $1",
        &[x.id],
    )
    .await;
    assert_eq!(held('b').await["outcome"], "pass");
    let mut again = broken();
    again["description_sha256"] = json!(sha('c'));
    ask(&w, x.id, server, olgas, &again).await;
    assert_eq!(held('b').await["outcome"], "waiting");

    // Reviewed, her agent runs as before.
    review(&w, x.id, server, TOOL, "read").await;
    assert_eq!(held('b').await["outcome"], "pass");
}

#[tokio::test]
async fn a_changed_skill_waits_for_a_review_whatever_the_settings_say() {
    let w = world().await;
    let x = workspace(&w, "skills").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = docs(&w, x.id, ci).await;
    set(
        &w,
        "olga",
        x.id,
        server,
        settings("run", "run", "run", json!([])),
    )
    .await
    .expect(StatusCode::OK);
    let skill = |hash| seen("skill.report", hash);
    ask(&w, x.id, server, ci, &skill('a')).await;
    review(&w, x.id, server, "skill.report", "read").await;
    assert_eq!(ask(&w, x.id, server, ci, &skill('a')).await, runs());
    assert_eq!(
        ask(&w, x.id, server, ci, &skill('b')).await,
        ("hide".to_owned(), true)
    );
}

/// The gateway's list began before a review and is written after it: the review never saw the change, so it is held.
#[tokio::test]
async fn a_review_made_while_a_change_waits_to_be_written_does_not_cover_it() {
    use ls_control_plane::db::sql;
    let w = world().await;
    let x = workspace(&w, "race").await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = docs(&w, x.id, ci).await;
    let mut c = w.pg.admin().await;
    let mut watch = w.pg.admin().await;

    sql::query("BEGIN").execute(&mut c).await.unwrap();
    sql::query("SELECT 1 FROM mcp_server_tools WHERE server_id = $1 FOR UPDATE")
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
    let mut changed = broken();
    changed["description_sha256"] = json!("b".repeat(64));
    changed["read_only_hint"] = json!(false);
    let review = async {
        loop {
            let waiting: bool =
                sql::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted)")
                    .fetch_one(&mut watch)
                    .await
                    .unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        sql::query(
            "UPDATE mcp_server_tools SET reviewed_at = clock_timestamp() WHERE server_id = $1",
        )
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
        sql::query("COMMIT").execute(&mut c).await.unwrap();
    };
    let (answer, ()) = tokio::join!(ask(&w, x.id, server, ci, &changed), review);
    assert_eq!(answer, waits());

    let (description, schema, hints): (bool, bool, bool) = sql::query_as(
        "SELECT changed_at > reviewed_at, schema_changed_at > reviewed_at, hints_changed_at > reviewed_at \
           FROM mcp_server_tools WHERE server_id = $1",
    )
    .bind(server)
    .fetch_one(&mut watch)
    .await
    .unwrap();
    assert!(
        description && schema && hints,
        "each change is newer than the review"
    );
}
