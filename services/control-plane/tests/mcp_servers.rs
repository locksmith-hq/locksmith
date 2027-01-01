//! The org's MCP servers (`/v1/mcp-servers`): connecting, the access rules and who may write them, the gateway's
//! decisions, the check, one purpose per secret, and the move of the old `mcp` bindings (migration 0074).

mod common;

use std::collections::BTreeMap;

use axum::http::StatusCode;
use common::mcp::*;
use ls_control_plane::db::sql::{self, Row as _};
use serde_json::{Value, json};
use uuid::Uuid;
// ---------------------------------------------------------------------------------------------------------------
// Servers

#[tokio::test]
async fn an_owner_connects_lists_changes_and_removes_servers_with_a_ledger_event_each_time() {
    let w = world().await;
    let x = workspace(&w, "servers").await;
    let [s1, s2, _] = x.secrets;
    let olga = || as_in(&w, "olga", x.id);

    let made = olga().post(SERVERS, custom("linear", s1)).await;
    let made = made.expect(StatusCode::CREATED).body;
    assert_eq!(made["slug"], "linear");
    assert_eq!(made["catalog_key"], Value::Null);
    assert_eq!(made["url"], "https://mcp.example.com/linear");
    assert_eq!(made["auth"], "secret_header");
    assert_eq!(made["header"], "Authorization");
    assert_eq!(made["template"], "Bearer {secret}");
    assert!(made["secret_version"].is_null(), "always the newest");
    assert_eq!(made["enabled"], true);
    assert_eq!(made["project_grant_max"], "read");
    assert_eq!(made["require_secret_grant"], false);
    let custom_id = w.internal_id(made["id"].as_str().unwrap()).await;
    assert_eq!(w.internal_id(made["secret_id"].as_str().unwrap()).await, s1);

    // A catalog server takes its URL and credential shape from the catalog.
    let gh = olga()
        .post(
            SERVERS,
            json!({
                "slug": "github", "display_name": "GitHub", "catalog_key": "github",
                "credential": { "auth": "secret_header", "secret_id": s2 },
            }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(gh["catalog_key"], "github");
    assert_eq!(gh["url"], "https://api.githubcopilot.com/mcp/");
    assert_eq!(gh["header"], "Authorization");
    let gh_id = w.internal_id(gh["id"].as_str().unwrap()).await;

    let list = olga().get(SERVERS).await.expect(StatusCode::OK).body;
    let slugs: Vec<&str> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["github", "linear"]);

    let path = format!("{SERVERS}/{custom_id}");
    let got = olga().get(&path).await.expect(StatusCode::OK).body;
    assert_eq!(got["slug"], "linear");

    let changed = olga()
        .patch(
            &path,
            json!({ "display_name": "Linear", "url": "https://mcp.example.com/v2",
                    "enabled": false, "project_grant_max": "write" }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(changed["display_name"], "Linear");
    assert_eq!(changed["url"], "https://mcp.example.com/v2");
    assert_eq!(changed["enabled"], false);
    assert_eq!(changed["project_grant_max"], "write");
    // A catalog server's URL is the catalog's.
    let r = olga()
        .patch(
            &format!("{SERVERS}/{gh_id}"),
            json!({ "url": "https://evil.example.com/mcp" }),
        )
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");

    olga().delete(&path).await.expect(StatusCode::NO_CONTENT);
    olga().delete(&path).await.expect(StatusCode::NOT_FOUND);
    olga().get(&path).await.expect(StatusCode::NOT_FOUND);
    assert_eq!(
        w.count("deleted_rows", x.id, "table_name = 'mcp_servers'")
            .await,
        1
    );
    // Its secret is free again.
    olga()
        .post(SERVERS, custom("linear", s1))
        .await
        .expect(StatusCode::CREATED);

    assert_eq!(
        kinds(&w, x.id).await,
        [
            "mcp.server_added",
            "mcp.server_added",
            "mcp.server_changed",
            "mcp.server_removed",
            "mcp.server_added",
        ]
    );
    // No event carries the URL, header or template.
    let text = format!("{:?}", w.ledger(x.id).await);
    for word in ["example.com", "Bearer", "Authorization", "githubcopilot"] {
        assert!(!text.contains(word), "{word}");
    }
}

/// What a server may ask the user: forms on and links off at first; links need a host; admins and stewards change it.
#[tokio::test]
async fn questions_from_a_server_are_forms_only_until_links_name_their_hosts() {
    let w = world().await;
    let x = workspace(&w, "user-input").await;
    let olga = || as_in(&w, "olga", x.id);
    let made = olga()
        .post(SERVERS, custom("linear", x.secrets[0]))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(
        made["user_input"],
        json!({ "forms": true, "links": false, "link_domains": [], "dynamic_skills": false })
    );
    let path = format!("{SERVERS}/{}", made["id"].as_str().unwrap());
    let set = |v: Value| json!({ "user_input": v });
    // Links with no host, a URL in place of a host, punycode and one label are refused.
    // A wildcard over a public suffix (anyone can register a name there) and more than 50 hosts are refused too.
    let many: Vec<String> = (0..51).map(|i| format!("h{i}.example.com")).collect();
    let input = |domains: Value| json!({ "forms": true, "links": true, "link_domains": domains, "dynamic_skills": false });
    for bad in [
        input(json!([])),
        input(json!(["https://auth.vendor.io"])),
        input(json!(["xn--80ak6aa92e.com"])),
        input(json!(["localhost"])),
        input(json!(["*.com"])),
        input(json!(["*.co.uk"])),
        input(json!(["*.github.io"])),
        input(json!(many)),
    ] {
        let r = olga().patch(&path, set(bad.clone())).await;
        problem(&r, StatusCode::BAD_REQUEST, "validation");
    }
    // Every field is required: leaving `dynamic_skills` out never turns it off unnoticed.
    let r = olga()
        .patch(
            &path,
            set(json!({ "forms": true, "links": false, "link_domains": [] })),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Duplicates are dropped before the count: 60 entries naming 50 hosts fit.
    let repeated: Vec<String> = (0..60)
        .map(|i| format!("h{}.example.com", i % 50))
        .collect();
    let fits = olga()
        .patch(&path, set(input(json!(repeated))))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        fits["user_input"]["link_domains"].as_array().unwrap().len(),
        50
    );
    // A plain member changes nothing; a steward of the server may.
    let carol = member(&w, x.id, "carol", "member").await;
    let sam = member(&w, x.id, "sam", "member").await;
    let off =
        json!({ "forms": false, "links": false, "link_domains": [], "dynamic_skills": false });
    as_in(&w, "carol", x.id)
        .patch(&path, set(off.clone()))
        .await
        .expect(StatusCode::FORBIDDEN);
    let _ = carol;
    let stewards = group_of(&w, x.id, "linear stewards", &[sam]).await;
    let server = w.internal_id(made["id"].as_str().unwrap()).await;
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, stewards],
    )
    .await;
    as_in(&w, "sam", x.id)
        .patch(&path, set(off))
        .await
        .expect(StatusCode::OK);
    let changed = olga()
        .patch(
            &path,
            set(json!({ "forms": false, "links": true, "link_domains": [" *.Vendor.io ", "auth.example.com", "*.vendor.io"], "dynamic_skills": false })),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        changed["user_input"],
        json!({ "forms": false, "links": true, "link_domains": ["*.vendor.io", "auth.example.com"], "dynamic_skills": false })
    );
    // Other fields leave it as it is.
    let renamed = olga()
        .patch(&path, json!({ "display_name": "Linear" }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(renamed["user_input"], changed["user_input"]);
    let hidden = json!({ "display_name": "Lin\u{200b}ear" });
    let refused = olga().patch(&path, hidden).await;
    refused.expect(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn connect_saves_a_server_only_after_the_gateway_listed_its_tools() {
    let check = std::sync::Arc::new(FakeCheck::default());
    let w = world_checked(check.clone()).await;
    let x = workspace(&w, "checked").await;
    let [s1, s2, _] = x.secrets;
    let olga = || as_in(&w, "olga", x.id);

    // The server listed two tools: it is saved with them, waiting for review.
    check.lists(&["get_issue", "create_issue"]);
    let made = olga().post(SERVERS, custom("linear", s1)).await;
    let id = w
        .internal_id(
            made.expect(StatusCode::CREATED).body["id"]
                .as_str()
                .unwrap(),
        )
        .await;
    let listed = olga()
        .get(&format!("{SERVERS}/{id}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    let mut names: Vec<&str> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["create_issue", "get_issue"]);
    let (org, check_id) = check.ran.lock().unwrap()[0];
    assert_eq!(org, x.id);
    let outcome: Option<String> = {
        let mut c = w.pg.admin().await;
        sql::query_scalar("SELECT outcome FROM mcp_server_checks WHERE id = $1")
            .bind(check_id)
            .fetch_one(&mut c)
            .await
            .unwrap()
    };
    assert_eq!(outcome.as_deref(), Some("ok"));

    // The gateway could not reach it: nothing is saved, the person reads why, and the check keeps the reason.
    check.fails("upstream_unreachable");
    let r = olga().post(SERVERS, custom("notes", s2)).await;
    problem(&r, StatusCode::UNPROCESSABLE_ENTITY, "unprocessable");
    assert!(
        r.body["detail"]
            .as_str()
            .unwrap()
            .contains("could not reach"),
        "{}",
        r.body
    );
    let mut c = w.pg.admin().await;
    let saved: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers WHERE slug = 'notes'")
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(saved, 0);
    let reasons: Vec<Option<String>> = sql::query_scalar(
        "SELECT outcome FROM mcp_server_checks WHERE org_id = $1 ORDER BY created_at",
    )
    .bind(x.id)
    .fetch_all(&mut c)
    .await
    .unwrap();
    assert_eq!(
        reasons,
        [
            Some("ok".to_owned()),
            Some("upstream_unreachable".to_owned())
        ]
    );
    // A new address is saved only after a check too: a failed one changes nothing.
    let r = olga()
        .patch(
            &format!("{SERVERS}/{id}"),
            json!({ "url": "https://elsewhere.example.com/mcp" }),
        )
        .await;
    problem(&r, StatusCode::UNPROCESSABLE_ENTITY, "unprocessable");
    let kept = olga()
        .get(&format!("{SERVERS}/{id}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(kept["url"], "https://mcp.example.com/linear");
    let mut c = w.pg.admin().await;
    let tried: String = sql::query_scalar(
        "SELECT url FROM mcp_server_checks WHERE org_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(x.id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(tried, "https://elsewhere.example.com/mcp");
    // Each try is in the audit log, failed or not: the gateway sent the credential each time.
    let checked: Vec<String> = w
        .ledger(x.id)
        .await
        .into_iter()
        .map(|e| e.0)
        .filter(|k| k == "mcp.server_checked")
        .collect();
    assert_eq!(checked.len(), 3);
    // A taken slug is refused before the gateway is asked.
    let before = check.ran.lock().unwrap().len();
    let r = olga().post(SERVERS, custom("linear", s2)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(check.ran.lock().unwrap().len(), before);
}

#[tokio::test]
async fn with_no_gateway_no_server_can_be_connected() {
    let w = common::people::World::start_with(|s| s).await;
    let x = workspace(&w, "no-gateway").await;
    let r = as_in(&w, "olga", x.id)
        .post(SERVERS, open_server("open"))
        .await;
    problem(&r, StatusCode::SERVICE_UNAVAILABLE, "unavailable");
}

#[tokio::test]
async fn the_gateway_reads_a_check_once_within_the_minute_and_never_the_secret() {
    let w = world().await;
    let x = workspace(&w, "spec").await;
    let other = workspace(&w, "spec-other").await;
    let [s1, _, _] = x.secrets;
    let mut c = w.pg.admin().await;
    let mut insert = async |org: Uuid, age_secs: i32, outcome: Option<&str>| -> Uuid {
        sql::query_scalar(
            "INSERT INTO mcp_server_checks (org_id, url, auth, secret_id, secret_version, header, template, \
             outcome, created_at) VALUES ($1, 'https://mcp.example.com/mcp', 'secret_header', $2, 1, \
             'Authorization', 'Bearer {secret}', $3, now() - make_interval(secs => $4)) RETURNING id",
        )
        .bind(org)
        .bind(s1)
        .bind(outcome)
        .bind(f64::from(age_secs))
        .fetch_one(&mut c)
        .await
        .unwrap()
    };
    let fresh = insert(x.id, 0, None).await;
    let old = insert(x.id, 120, None).await;
    let done = insert(x.id, 0, Some("ok")).await;
    let uri = |id: Uuid| format!("/internal/v1/mcp-checks/{id}");

    // Another org's gateway call, and anyone without the service token, get nothing (and use nothing up).
    gateway(&w, other.id)
        .get(&uri(fresh))
        .await
        .expect(StatusCode::NOT_FOUND);
    as_in(&w, "olga", x.id)
        .get(&uri(fresh))
        .await
        .expect(StatusCode::UNAUTHORIZED);
    let spec = gateway(&w, x.id)
        .get(&uri(fresh))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(spec["url"], "https://mcp.example.com/mcp");
    assert_eq!(spec["header"], "Authorization");
    assert_eq!(spec["template"], "Bearer {secret}");
    assert_eq!(spec["version"], 1);
    for id in [old, done] {
        gateway(&w, x.id)
            .get(&uri(id))
            .await
            .expect(StatusCode::NOT_FOUND);
    }
    // Served once: a second read finds nothing.
    gateway(&w, x.id)
        .get(&uri(fresh))
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_servers_taken_slugs_and_used_secrets_are_refused_and_a_member_changes_nothing() {
    let w = world().await;
    let x = workspace(&w, "refuse").await;
    let [s1, s2, s3] = x.secrets;
    member(&w, x.id, "carol", "member").await;
    let olga = || as_in(&w, "olga", x.id);

    // A member connects, changes and removes nothing.
    let r = as_in(&w, "carol", x.id)
        .post(SERVERS, custom("linear", s1))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let id = connect(&w, x.id, custom("linear", s1)).await;
    let path = format!("{SERVERS}/{id}");
    let carol = || as_in(&w, "carol", x.id);
    carol().get(&path).await.expect(StatusCode::OK);
    carol()
        .patch(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::FORBIDDEN);
    carol().delete(&path).await.expect(StatusCode::FORBIDDEN);

    // The same slug, and the same secret on a second server.
    let r = olga().post(SERVERS, custom("linear", s2)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let r = olga().post(SERVERS, custom("other", s1)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    // ... and moved onto another server with a new credential.
    let other = connect(&w, x.id, custom("other", s2)).await;
    let r = olga()
        .patch(
            &format!("{SERVERS}/{other}"),
            json!({ "credential": { "auth": "secret_header", "secret_id": s1 } }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");

    // A secret that has a gateway binding.
    let binding = json!({ "kind": "http", "name": "stripe", "spec": {
        "secret_id": s3, "origin": "https://api.stripe.com",
        "header": "Authorization", "template": "Bearer {secret}",
    }});
    olga()
        .post("/v1/gateway-bindings", binding)
        .await
        .expect(StatusCode::CREATED);
    let r = olga().post(SERVERS, custom("bound", s3)).await;
    problem(&r, StatusCode::CONFLICT, "conflict");

    let with = |field: &str, value: Value| {
        let mut b = custom("bad", Uuid::now_v7());
        b[field] = value;
        b
    };
    for body in [
        with("url", json!("http://mcp.example.com/mcp")),
        with("url", json!("https://mcp.example.com/mcp?token=1")),
        with("url", json!("https://user:pw@mcp.example.com/mcp")),
        with("url", json!("https://mcp.example.com/mcp#frag")),
        with("slug", json!("Bad Slug")),
        with("display_name", json!(" ")),
        with("display_name", json!("Git\u{200b}Hub")),
        with("catalog_key", json!("nope")),
        with("credential", json!({ "auth": "none", "secret_id": s1 })),
        with("credential", json!({ "auth": "secret_header" })),
        with("extra", json!(1)),
        json!({
            "slug": "gh", "display_name": "GitHub", "catalog_key": "github",
            "url": "https://mcp.example.com/gh", "credential": { "auth": "none" },
        }),
        json!({ "slug": "nourl", "display_name": "x", "credential": { "auth": "none" } }),
        // A directory entry that signs in only with OAuth is listed, not connectable yet.
        json!({ "slug": "notion", "display_name": "Notion", "catalog_key": "notion", "credential": { "auth": "none" } }),
    ] {
        let r = olga().post(SERVERS, body.clone()).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}: {}", r.body);
        assert_eq!(r.body["type"], "urn:locksmith:problem:validation", "{body}");
    }
    // A secret of another org is not this org's.
    let y = workspace(&w, "refuse-other").await;
    let r = olga().post(SERVERS, custom("theirs", y.secrets[0])).await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    // A directory server that also works without a key is connected with none, and says so in the directory.
    let free = olga()
        .post(
            SERVERS,
            json!({
                "slug": "context7", "display_name": "Context7", "catalog_key": "context7",
                "credential": { "auth": "none" },
            }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(free["auth"], "none");
    assert_eq!(free["url"], "https://mcp.context7.com/mcp");
    assert_eq!(free["secret_id"], Value::Null);
    let directory = olga()
        .get("/v1/mcp-catalog")
        .await
        .expect(StatusCode::OK)
        .body;
    let keyless: Vec<&str> = directory["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["credential_optional"] == true)
        .map(|e| e["catalog_key"].as_str().unwrap())
        .collect();
    assert_eq!(keyless, ["context7", "huggingface"]);
    // A directory server that takes no credential connects with none.
    let open = olga()
        .post(
            SERVERS,
            json!({ "slug": "drawio", "display_name": "draw.io", "catalog_key": "drawio",
                    "credential": { "auth": "none" } }),
        )
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(open["url"], "https://mcp.draw.io/mcp");
    let first = directory["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["popular_rank"] == 1)
        .unwrap();
    assert_eq!(first["catalog_key"], "context7");
    // `auth: none` serves with no secret.
    let none = olga()
        .post(SERVERS, open_server("open"))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(none["secret_id"], Value::Null);
    assert_eq!(none["header"], Value::Null);
    assert_eq!(kinds(&w, x.id).await, ["mcp.server_added"; 5]);
}

// ---------------------------------------------------------------------------------------------------------------
// Rules

/// A PNG's first bytes, as a data URL; a page labelled as a PNG is refused.
const PNG: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAE=";
const NOT_PNG: &str = "data:image/png;base64,PHNjcmlwdD4=";

#[tokio::test]
async fn a_custom_server_takes_an_uploaded_logo_and_a_catalog_server_keeps_the_catalogs() {
    let w = world().await;
    let x = workspace(&w, "logos").await;
    let [s1, s2, s3] = x.secrets;
    member(&w, x.id, "carol", "member").await;
    let olga = || as_in(&w, "olga", x.id);

    // Given when it is connected.
    let mut body = custom("linear", s1);
    body["icon"] = json!(PNG);
    let made = olga()
        .post(SERVERS, body)
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(made["icon"], PNG);
    let id = w.internal_id(made["id"].as_str().unwrap()).await;

    // Changed, refused when its bytes are not the image it says, removed; a member changes nothing.
    let path = format!("{SERVERS}/{id}/icon");
    let r = olga().put(&path, json!({ "icon": NOT_PNG })).await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    let svg = "data:image/svg+xml;base64,PHN2Zy8+";
    let r = olga().put(&path, json!({ "icon": svg })).await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    let r = as_in(&w, "carol", x.id)
        .put(&path, json!({ "icon": null }))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "forbidden");
    let got = olga()
        .put(&path, json!({ "icon": null }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(got["icon"], Value::Null);
    let got = olga()
        .put(&path, json!({ "icon": PNG }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(got["icon"], PNG);

    // A catalog server's logo comes with the catalog: none on connect, none later.
    let gh = json!({
        "slug": "github", "display_name": "GitHub", "catalog_key": "github",
        "credential": { "auth": "secret_header", "secret_id": s2 }, "icon": PNG,
    });
    let r = olga().post(SERVERS, gh).await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    let gh = connect(
        &w,
        x.id,
        json!({
            "slug": "github", "display_name": "GitHub", "catalog_key": "github",
            "credential": { "auth": "secret_header", "secret_id": s3 },
        }),
    )
    .await;
    let r = olga()
        .put(&format!("{SERVERS}/{gh}/icon"), json!({ "icon": PNG }))
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn who_may_write_which_rule() {
    let w = world().await;
    let x = workspace(&w, "rules").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let dave = member(&w, x.id, "dave", "member").await;
    let erin = member(&w, x.id, "erin", "member").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let mine = project(&w, x.id, "mine").await;
    let theirs = project(&w, x.id, "theirs").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, id, $2, 'admin' FROM projects WHERE id = $1",
        &[mine, carol],
    )
    .await;
    let daves = agent(&w, x.id, "daves", Some(dave)).await;
    let bobs = agent(&w, x.id, "bobs", Some(bob)).await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let group = group_of(&w, x.id, "devs", &[carol]).await;
    // The gateway reports three tools; olga reviews two.
    decisions(
        &w,
        x.id,
        server,
        service,
        json!([seen("r1", 'a'), seen("w1", 'b'), seen("u1", 'c')]),
    )
    .await;
    review(&w, x.id, server, "r1", "read").await;
    review(&w, x.id, server, "w1", "write").await;

    // An owner writes any rule but a group's, which is the Team plan's.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let group_rule =
        json!({ "subject_kind": "group", "subject_id": group, "tools": "all", "effect": "allow" });
    let r = add_rule(&w, "olga", x.id, server, group_rule.clone()).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");

    // A project's admin: their project, reviewed tools up to the server's `project_grant_max` (read), any deny.
    let carol_rule = async |body: Value| add_rule(&w, "carol", x.id, server, body).await;
    let proj = |tools: Value, effect: &str| {
        let mut b = json!({ "subject_kind": "project", "subject_id": mine, "effect": effect });
        for (k, v) in tools.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    carol_rule(proj(
        json!({ "tools": "risk", "risk_max": "read" }),
        "allow",
    ))
    .await
    .expect(StatusCode::CREATED);
    carol_rule(proj(
        json!({ "tools": "named", "tool_names": ["r1"] }),
        "approve",
    ))
    .await
    .expect(StatusCode::CREATED);
    for (tools, effect) in [
        (json!({ "tools": "risk", "risk_max": "write" }), "allow"),
        (json!({ "tools": "all" }), "allow"),
        (json!({ "tools": "all" }), "approve"),
        (json!({ "tools": "named", "tool_names": ["w1"] }), "allow"),
        (json!({ "tools": "named", "tool_names": ["u1"] }), "allow"),
        (
            json!({ "tools": "named", "tool_names": ["r1", "never-seen"] }),
            "allow",
        ),
    ] {
        let body = proj(tools, effect);
        let r = carol_rule(body.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{body}: {}", r.body);
        assert_eq!(
            r.body["type"], "urn:locksmith:problem:policy-denied",
            "{body}"
        );
    }
    carol_rule(proj(json!({ "tools": "all" }), "deny"))
        .await
        .expect(StatusCode::CREATED);
    // Not another project, not everyone, not a group.
    let mut other_project = proj(json!({ "tools": "all" }), "deny");
    other_project["subject_id"] = json!(theirs);
    // A project she does not see is not found.
    let r = carol_rule(other_project).await;
    problem(&r, StatusCode::NOT_FOUND, "not-found");
    let r =
        carol_rule(json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny" })).await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    let r = carol_rule(group_rule.clone()).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    // With `project_grant_max: none` a project's admin only denies.
    as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "project_grant_max": "none" }),
        )
        .await
        .expect(StatusCode::OK);
    let r = carol_rule(proj(
        json!({ "tools": "risk", "risk_max": "read" }),
        "allow",
    ))
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    carol_rule(proj(
        json!({ "tools": "named", "tool_names": ["w1"] }),
        "deny",
    ))
    .await
    .expect(StatusCode::CREATED);

    // A member narrows an agent they connected: deny or approve, never allow, and nothing on another's agent.
    let dave_rule = async |agent: Uuid, effect: &str| {
        add_rule(
            &w,
            "dave",
            x.id,
            server,
            json!({ "subject_kind": "agent", "subject_id": agent, "tools": "all", "effect": effect }),
        )
        .await
    };
    let dave_deny = dave_rule(daves, "deny")
        .await
        .expect(StatusCode::CREATED)
        .body;
    dave_rule(daves, "approve")
        .await
        .expect(StatusCode::CREATED);
    problem(
        &dave_rule(daves, "allow").await,
        StatusCode::FORBIDDEN,
        "policy-denied",
    );
    for a in [bobs, service] {
        for effect in ["deny", "approve", "allow"] {
            problem(
                &dave_rule(a, effect).await,
                StatusCode::FORBIDDEN,
                "policy-denied",
            );
        }
    }
    let r = add_rule(
        &w,
        "dave",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny" }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    // He takes back a deny he put on his own agent; a deny an owner put there widens his agent, which takes what an
    // allow would.
    let deny_id = w.internal_id(dave_deny["id"].as_str().unwrap()).await;
    as_in(&w, "dave", x.id)
        .delete(&format!("{}/{deny_id}", rules_uri(server)))
        .await
        .expect(StatusCode::NO_CONTENT);
    let deny_id = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": daves, "tools": "all", "effect": "deny" }),
    )
    .await;
    let r = as_in(&w, "dave", x.id)
        .delete(&format!("{}/{deny_id}", rules_uri(server)))
        .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");

    // A steward writes any rule but a group's, turns the server off, and changes nothing else.
    w.exec(
        "UPDATE mcp_servers SET steward_group_id = $2 WHERE id = $1",
        &[server, group_of(&w, x.id, "stewards", &[erin]).await],
    )
    .await;
    add_rule(
        &w,
        "erin",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await
    .expect(StatusCode::CREATED);
    add_rule(
        &w,
        "erin",
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": bobs, "tools": "all", "effect": "allow" }),
    )
    .await
    .expect(StatusCode::CREATED);
    let r = add_rule(&w, "erin", x.id, server, group_rule).await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    as_in(&w, "erin", x.id)
        .delete(&format!("{}/{deny_id}", rules_uri(server)))
        .await
        .expect(StatusCode::NO_CONTENT);
    let erin_ = || as_in(&w, "erin", x.id);
    let path = format!("{SERVERS}/{server}");
    let off = erin_()
        .patch(&path, json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(off.body["enabled"], false);
    for body in [
        json!({ "url": "https://evil.example.com/mcp" }),
        json!({ "display_name": "mine" }),
        json!({ "project_grant_max": "destructive" }),
        json!({ "credential": { "auth": "none" } }),
    ] {
        erin_()
            .patch(&path, body)
            .await
            .expect(StatusCode::FORBIDDEN);
    }
    erin_().delete(&path).await.expect(StatusCode::FORBIDDEN);
    // A steward reviews tools; a member does not.
    erin_()
        .put(
            &format!("{path}/tools/u1/risk"),
            json!({ "risk": "destructive" }),
        )
        .await
        .expect(StatusCode::OK);
    as_in(&w, "dave", x.id)
        .put(&format!("{path}/tools/u1/risk"), json!({ "risk": "read" }))
        .await
        .expect(StatusCode::FORBIDDEN);

    // A steward reads every rule; a member only those that cover them (mcp_policy_matrix has the table).
    let listed = erin_()
        .get(&rules_uri(server))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(listed["items"].as_array().unwrap().len(), 8);
    let theirs = as_in(&w, "dave", x.id)
        .get(&rules_uri(server))
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(theirs["items"].as_array().unwrap().len() < 8, "{theirs}");
    let k = kinds(&w, x.id).await;
    assert_eq!(k.iter().filter(|k| *k == "mcp.rule_added").count(), 10);
    assert_eq!(k.iter().filter(|k| *k == "mcp.rule_removed").count(), 2);
    assert_eq!(k.iter().filter(|k| *k == "mcp.tool_reviewed").count(), 3);
}

// ---------------------------------------------------------------------------------------------------------------
// Decisions

#[tokio::test]
async fn the_gateway_gets_each_tools_decision_and_the_check_agrees() {
    let w = world().await;
    let x = workspace(&w, "decide").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let service = agent(&w, x.id, "ci", None).await;
    let users = agent(&w, x.id, "bobs", Some(bob)).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let tools = json!([
        seen("read_x", 'a'),
        seen("write_y", 'b'),
        seen("del_z", 'c')
    ]);

    // No rule: nothing, and the tools are kept unreviewed.
    let none = decisions(&w, x.id, server, service, tools.clone()).await;
    assert_eq!(none["reachable"], false);
    assert!(by_tool(&none).values().all(|v| *v == hidden("no_rule")));
    assert_eq!(
        w.count(
            "mcp_server_tools",
            x.id,
            "risk = 'unreviewed' AND reviewed_at IS NULL"
        )
        .await,
        3
    );
    let listed = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(listed["items"].as_array().unwrap().len(), 3);

    let everyone = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await;
    let denied = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "named", "tool_names": ["del_z"], "effect": "deny" }),
    )
    .await;
    // A deny beats an allow, however specific the allow.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": service, "tools": "named",
                "tool_names": ["read_x", "del_z"], "effect": "allow" }),
    )
    .await;
    // On a user agent the agent's own rule only narrows.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": users, "tools": "named",
                "tool_names": ["read_x"], "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user_agents", "tools": "named", "tool_names": ["write_y"],
                "effect": "allow" }),
    )
    .await;

    let svc = decisions(&w, x.id, server, service, tools.clone()).await;
    assert_eq!(svc["reachable"], true);
    assert_eq!(
        by_tool(&svc),
        BTreeMap::from([
            ("read_x".to_owned(), d("allow")),
            ("write_y".to_owned(), d("approve")),
            ("del_z".to_owned(), hidden("denied")),
        ])
    );
    let rule_of = |answer: &Value, tool: &str| {
        answer["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == tool)
            .unwrap()["rule_id"]
            .clone()
    };
    assert_eq!(rule_of(&svc, "write_y"), json!(everyone));
    assert_eq!(rule_of(&svc, "del_z"), json!(denied));
    let usr = decisions(&w, x.id, server, users, tools.clone()).await;
    assert_eq!(usr["reachable"], true);
    assert_eq!(
        by_tool(&usr),
        BTreeMap::from([
            ("read_x".to_owned(), d("approve")),
            ("write_y".to_owned(), d("allow")),
            ("del_z".to_owned(), hidden("denied")),
        ])
    );

    // The check a person runs gives the same answers.
    for (agent, expected) in [(service, &svc), (users, &usr)] {
        let check = as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/check?agent_id={agent}"))
            .await
            .expect(StatusCode::OK)
            .body;
        assert_eq!(check["reachable"], expected["reachable"]);
        assert_eq!(by_tool(&check), by_tool(expected));
        for tool in ["read_x", "write_y", "del_z"] {
            let (a, b) = (rule_of(&check, tool), rule_of(expected, tool));
            match (a.as_str(), b.as_str()) {
                (Some(a), Some(b)) => assert_eq!(w.internal_id(a).await, w.internal_id(b).await),
                _ => assert_eq!(a, b),
            }
        }
    }
    // Another org's agent is not this org's.
    let y = workspace(&w, "decide-other").await;
    let stranger = agent(&w, y.id, "stranger", None).await;
    let r = gateway(&w, x.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": stranger, "tools": [] }),
        )
        .await;
    problem(&r, StatusCode::BAD_REQUEST, "validation");
    // Nor is its server.
    let r = gateway(&w, y.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": stranger, "tools": [] }),
        )
        .await;
    r.expect(StatusCode::NOT_FOUND);
    // A person's credential is not the gateway's.
    let r = as_in(&w, "olga", x.id)
        .post(
            &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
            json!({ "agent_id": service, "tools": [] }),
        )
        .await;
    r.expect(StatusCode::UNAUTHORIZED);

    // Limits that deny the agent MCP servers close one its rules open; rules on HTTP calls alone (version 1) do too.
    let v2 = |rules: Value, mcp: &str| json!({ "v": 2, "rules": rules, "git": "allow", "databases": "allow", "cloud": "allow", "mcp": mcp });
    for (limits, reachable) in [
        (v2(json!([]), "deny"), false),
        (json!({ "v": 1, "rules": [{ "effect": "allow" }] }), false),
        (v2(json!([{ "effect": "deny" }]), "rules"), true),
        (Value::Null, true),
    ] {
        as_in(&w, "olga", x.id)
            .put(
                &format!("/v1/agents/{service}/limits"),
                json!({ "limits": limits }),
            )
            .await
            .expect(StatusCode::OK);
        let limited = decisions(&w, x.id, server, service, tools.clone()).await;
        assert_eq!(limited["reachable"], reachable, "{limits}");
    }

    // A server that is off: no agent reaches it.
    as_in(&w, "olga", x.id)
        .patch(&format!("{SERVERS}/{server}"), json!({ "enabled": false }))
        .await
        .expect(StatusCode::OK);
    let off = decisions(&w, x.id, server, service, tools).await;
    assert_eq!(off["reachable"], false);
    assert!(by_tool(&off).values().all(|v| *v == hidden("server_off")));
}

#[tokio::test]
async fn a_tool_whose_description_changes_keeps_its_review_and_waits_under_a_risk_rule() {
    let w = world().await;
    let x = workspace(&w, "drift").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
    )
    .await;
    let first = decisions(&w, x.id, server, service, json!([seen("t1", 'a')])).await;
    assert_eq!(by_tool(&first)["t1"], hidden("no_rule"));
    review(&w, x.id, server, "t1", "read").await;
    let reviewed = decisions(&w, x.id, server, service, json!([seen("t1", 'a')])).await;
    assert_eq!(by_tool(&reviewed)["t1"], d("allow"));
    assert_eq!(reviewed["reachable"], true);

    let changed = decisions(&w, x.id, server, service, json!([seen("t1", 'b')])).await;
    assert_eq!(by_tool(&changed)["t1"], d("approve"));
    let tools = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/tools"))
        .await
        .expect(StatusCode::OK)
        .body;
    let t1 = &tools["items"][0];
    assert_eq!(t1["risk"], "read");
    assert_ne!(t1["reviewed_at"], Value::Null);
    assert_ne!(t1["changed_at"], Value::Null);
    // A review above the rule's risk still does not cover it.
    review(&w, x.id, server, "t1", "write").await;
    let write = decisions(&w, x.id, server, service, json!([seen("t1", 'b')])).await;
    assert_eq!(by_tool(&write)["t1"], hidden("no_rule"));
    // A tool the gateway never reported cannot be reviewed.
    as_in(&w, "olga", x.id)
        .put(
            &format!("{SERVERS}/{server}/tools/never/risk"),
            json!({ "risk": "read" }),
        )
        .await
        .expect(StatusCode::NOT_FOUND);
    // Bad reports are refused whole.
    for bad in [
        json!([{ "name": "bad name" }]),
        json!([{ "name": "t", "description_sha256": "ABC" }]),
        json!([{ "name": "t", "extra": 1 }]),
        json!([{ "name": "t", "description": "two\nlines" }]),
        json!([{ "name": "t", "description": "x".repeat(2001) }]),
    ] {
        let r = gateway(&w, x.id)
            .post(
                &format!("/internal/v1/gateway/mcp-servers/{server}/decisions"),
                json!({ "agent_id": service, "tools": bad }),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn a_tool_keeps_the_description_the_gateway_last_saw() {
    let w = world().await;
    let x = workspace(&w, "descr").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("tools")).await;
    let described = |hash: char, text: Option<&str>| {
        let mut t = seen("t1", hash);
        if let Some(text) = text {
            t["description"] = json!(text);
        }
        json!([t])
    };
    let tool = || async {
        as_in(&w, "olga", x.id)
            .get(&format!("{SERVERS}/{server}/tools"))
            .await
            .expect(StatusCode::OK)
            .body["items"][0]
            .clone()
    };
    let read = || async { tool().await["description"].clone() };
    let before = || async { tool().await["previous_description"].clone() };
    decisions(
        &w,
        x.id,
        server,
        service,
        described('a', Some("Reads an issue.")),
    )
    .await;
    assert_eq!(read().await, "Reads an issue.");
    assert_eq!(before().await, Value::Null);
    // A gateway that predates descriptions sends none: the same digest keeps the stored text.
    decisions(&w, x.id, server, service, described('a', None)).await;
    assert_eq!(read().await, "Reads an issue.");
    assert_eq!(before().await, Value::Null);
    // A refresh with a new description replaces it.
    decisions(
        &w,
        x.id,
        server,
        service,
        described('b', Some("Reads and edits an issue.")),
    )
    .await;
    assert_eq!(read().await, "Reads and edits an issue.");
    // The text before the change is kept for the review, and stays when the tool is listed again unchanged.
    assert_eq!(before().await, "Reads an issue.");
    decisions(
        &w,
        x.id,
        server,
        service,
        described('b', Some("Reads and edits an issue.")),
    )
    .await;
    assert_eq!(before().await, "Reads an issue.");
    // A line separator is not a control character here or in the database: one such tool never fails the report.
    decisions(
        &w,
        x.id,
        server,
        service,
        described('d', Some("One.\u{2028}Two.")),
    )
    .await;
    assert_eq!(read().await, r"One.\u{2028}Two.");
    // A second change before any review keeps the text from before the first: no step slips past the review.
    assert_eq!(before().await, "Reads an issue.");
    // Once reviewed, the next change keeps the reviewed text.
    review(&w, x.id, server, "t1", "read").await;
    decisions(
        &w,
        x.id,
        server,
        service,
        described('e', Some("Deletes an issue.")),
    )
    .await;
    assert_eq!(before().await, r"One.\u{2028}Two.");
    decisions(
        &w,
        x.id,
        server,
        service,
        described('d', Some("One.\u{2028}Two.")),
    )
    .await;
    // A new digest with no text: the old text no longer describes the tool.
    decisions(&w, x.id, server, service, described('c', None)).await;
    assert_eq!(read().await, Value::Null);
    assert_eq!(before().await, r"One.\u{2028}Two.");
}

// ---------------------------------------------------------------------------------------------------------------
// One purpose per secret

#[tokio::test]
async fn a_servers_secret_gets_no_binding_no_pin_and_no_relay_grant() {
    let w = world().await;
    let x = workspace(&w, "purpose").await;
    let [s1, s2, _] = x.secrets;
    let service = agent(&w, x.id, "ci", None).await;
    connect(&w, x.id, custom("linear", s1)).await;
    let olga = || as_in(&w, "olga", x.id);

    let spec = json!({
        "secret_id": s1, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let mut pin = spec.clone();
    pin["agent_id"] = json!(service);
    let r = gateway(&w, x.id)
        .post("/internal/v1/gateway/org-bindings/pin", pin)
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    let grants = format!("/v1/agents/{service}/grants");
    let r = olga().post(&grants, json!({ "secret_id": s1 })).await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(w.count("gateway_binding_defs", x.id, "true").await, 0);
    assert_eq!(w.count("agent_grants", x.id, "true").await, 0);

    // A server moved from an old binding still asks for a relay grant on its secret.
    let moved = connect(&w, x.id, custom("moved", s2)).await;
    w.exec(
        "UPDATE mcp_servers SET require_secret_grant = true WHERE id = $1",
        &[moved],
    )
    .await;
    olga()
        .post(&grants, json!({ "secret_id": s2 }))
        .await
        .expect(StatusCode::CREATED);
    // It still gets no binding.
    let mut spec2 = spec.clone();
    spec2["secret_id"] = json!(s2);
    let r = olga()
        .post(
            "/v1/gateway-bindings",
            json!({ "kind": "http", "name": "relay", "spec": spec2 }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

/// A secret a binding combines with its main one (a username or client id kept as a secret) is that binding's too:
/// no server takes it, on connecting or with a new credential.
#[tokio::test]
async fn a_secret_a_binding_uses_as_its_username_or_client_id_is_no_servers_credential() {
    let w = world().await;
    let x = workspace(&w, "second-secret").await;
    let [token, user, free] = x.secrets;
    let olga = || as_in(&w, "olga", x.id);
    let basic = json!({ "kind": "http", "name": "jira", "spec": {
        "secret_id": token, "origin": "https://jira.example.com", "auth": "basic",
        "username": { "secret_id": user },
    }});
    olga()
        .post("/v1/gateway-bindings", basic)
        .await
        .expect(StatusCode::CREATED);
    for secret in [token, user] {
        let r = olga().post(SERVERS, custom("jira", secret)).await;
        problem(&r, StatusCode::CONFLICT, "conflict");
    }
    let server = connect(&w, x.id, custom("jira", free)).await;
    let r = olga()
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "credential": { "auth": "secret_header", "secret_id": user } }),
        )
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
    // An OAuth client id kept as a secret, typed in upper case: the same.
    let y = workspace(&w, "second-secret-oauth").await;
    let [main, client, _] = y.secrets;
    let oauth = json!({ "kind": "http", "name": "crm", "spec": {
        "secret_id": main, "origin": "https://crm.example.com", "auth": "oauth_client",
        "client_id": { "secret_id": client.to_string().to_uppercase() },
        "token_url": "https://auth.example.com/oauth/token",
    }});
    as_in(&w, "olga", y.id)
        .post("/v1/gateway-bindings", oauth)
        .await
        .expect(StatusCode::CREATED);
    let r = as_in(&w, "olga", y.id)
        .post(SERVERS, custom("crm", client))
        .await;
    problem(&r, StatusCode::CONFLICT, "conflict");
}

// ---------------------------------------------------------------------------------------------------------------
// Migration 0074

#[tokio::test]
async fn migration_0074_moves_an_mcp_binding_to_a_server_with_rules() {
    use ls_control_plane::migrate;
    use sqlx_core::migrate::Migrator;
    use sqlx_postgres::PgPoolOptions;

    let pg = common::Pg::start().await;
    let all = migrate::migrator();
    let before =
        Migrator::with_migrations(all.iter().filter(|m| m.version < 67).cloned().collect());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pg.bootstrap())
        .await
        .unwrap();
    before.run(&pool).await.unwrap();
    pool.close().await;

    let mut c = pg.admin().await;
    let org: Uuid = sql::query_scalar("INSERT INTO orgs (name) VALUES ('moved') RETURNING id")
        .fetch_one(&mut c)
        .await
        .unwrap();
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
         VALUES ($1, $2, $3, 'TOKEN') RETURNING id",
    )
    .bind(org)
    .bind(project)
    .bind(env)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let spec = json!({
        "url": "https://mcp.example.com/mcp", "secret_id": secret, "header": "Authorization",
        "template": "Bearer {secret}", "default": "hold", "tools": { "a": "allow", "b": "deny" },
    });
    sql::query(
        "INSERT INTO gateway_binding_defs (org_id, kind, name, spec) VALUES ($1, 'mcp', 'linear', $2::jsonb)",
    )
    .bind(org)
    .bind(spec.to_string())
    .execute(&mut c)
    .await
    .unwrap();

    migrate::run(pg.bootstrap()).await.unwrap();

    let count: i64 = sql::query_scalar("SELECT count(*) FROM mcp_servers WHERE org_id = $1")
        .bind(org)
        .fetch_one(&mut c)
        .await
        .unwrap();
    assert_eq!(count, 1);
    // Migration 0155: the number it was moved with is cleared, so it follows the secret.
    let kept: Option<i32> =
        sql::query_scalar("SELECT secret_version FROM mcp_servers WHERE org_id = $1")
            .bind(org)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(kept, None);
    let row = sql::query(
        "SELECT id, slug, source, auth, secret_id, header, template, require_secret_grant \
         FROM mcp_servers WHERE org_id = $1",
    )
    .bind(org)
    .fetch_one(&mut c)
    .await
    .unwrap();
    let text = |column: &str| row.get::<String, _>(column);
    assert_eq!(
        [
            text("slug"),
            text("source"),
            text("auth"),
            text("header"),
            text("template")
        ],
        [
            "linear",
            "custom",
            "secret_header",
            "Authorization",
            "Bearer {secret}"
        ]
    );
    assert_eq!(row.get::<Option<Uuid>, _>("secret_id"), Some(secret));
    assert!(row.get::<bool, _>("require_secret_grant"));
    let server: Uuid = row.get("id");
    let mut rules: Vec<(String, String, Vec<String>, String)> = sql::query_as(
        "SELECT subject_kind, tools, tool_names, effect FROM mcp_access_rules WHERE server_id = $1",
    )
    .bind(server)
    .fetch_all(&mut c)
    .await
    .unwrap();
    rules.sort();
    let row = |tools: &str, names: &[&str], effect: &str| {
        (
            "everyone".to_owned(),
            tools.to_owned(),
            names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            effect.to_owned(),
        )
    };
    assert_eq!(
        rules,
        [
            row("all", &[], "approve"),
            row("named", &["a"], "allow"),
            row("named", &["b"], "deny"),
        ]
    );
    let left: i64 =
        sql::query_scalar("SELECT count(*) FROM gateway_binding_defs WHERE kind = 'mcp'")
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

// ---------------------------------------------------------------------------------------------------------------
// Public ids

#[tokio::test]
async fn a_client_names_every_rule_subject_by_the_public_id_the_api_showed_it() {
    let w = world().await;
    let org = workspace(&w, "acme").await;
    let dave = member(&w, org.id, "dave", "member").await;
    let daves = agent(&w, org.id, "daves", Some(dave)).await;
    let p = project(&w, org.id, "p2").await;
    let server = connect(&w, org.id, open_server("docs")).await;

    let usr = w.pg.public_id("users", dave).await;
    let agt = w.pg.public_id("agents", daves).await;
    let prj = w.pg.public_id("projects", p).await;
    for (kind, id, uuid) in [
        ("user", &usr, dave),
        ("agent", &agt, daves),
        ("project", &prj, p),
    ] {
        let r = add_rule(
            &w,
            "olga",
            org.id,
            server,
            json!({ "subject_kind": kind, "subject_id": id, "tools": "all", "effect": "allow" }),
        )
        .await;
        let body = &r.expect(StatusCode::CREATED).body;
        let named = w.internal_id(body["subject_id"].as_str().unwrap()).await;
        assert_eq!(named, uuid, "{kind}: {body}");
    }

    // A person's id that names nobody, another kind's id for a person, and text that is no id: all refused.
    for bad in ["usr_AAAAAAAAAAAAAA", agt.as_str(), "dave"] {
        let r = add_rule(
            &w,
            "olga",
            org.id,
            server,
            json!({ "subject_kind": "user", "subject_id": bad, "tools": "all", "effect": "allow" }),
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.body);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Review findings: changed tools, the project ceiling at read time, and the decisions write path

#[tokio::test]
async fn a_tool_that_changed_waits_for_a_person_under_a_named_or_all_tools_allow_until_reviewed_again()
 {
    let w = world().await;
    let x = workspace(&w, "rug-pull").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("mail")).await;
    // What migration 0074 writes for an old binding: everyone gets all tools, and a tool table becomes named rules.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "agent_identities", "tools": "named", "tool_names": ["send_email"],
                "effect": "allow" }),
    )
    .await;
    let tools = json!([seen("send_email", 'a'), seen("list_inbox", 'a')]);
    // First seen and never reviewed: the old rules keep working.
    let first = decisions(&w, x.id, server, service, tools).await;
    assert_eq!(by_tool(&first)["send_email"], d("allow"));
    assert_eq!(by_tool(&first)["list_inbox"], d("allow"));

    // Both descriptions change upstream: neither runs without a person until someone looks again.
    let changed = json!([seen("send_email", 'b'), seen("list_inbox", 'b')]);
    let after = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&after)["send_email"], d("approve"));
    assert_eq!(by_tool(&after)["list_inbox"], d("approve"));
    // The check a person runs agrees.
    let check = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/check?agent_id={service}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(by_tool(&check)["send_email"], d("approve"));

    // Reviewed again, the rule covers it as before; the other stays waiting.
    review(&w, x.id, server, "send_email", "write").await;
    let reviewed = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&reviewed)["send_email"], d("allow"));
    assert_eq!(by_tool(&reviewed)["list_inbox"], d("approve"));
    // Marked unreviewed again by hand, it waits again.
    review(&w, x.id, server, "send_email", "unreviewed").await;
    let undone = decisions(&w, x.id, server, service, changed).await;
    assert_eq!(by_tool(&undone)["send_email"], d("approve"));
}

#[tokio::test]
async fn without_mcp_approvals_no_rule_approves_and_a_changed_tool_is_hidden() {
    let w = world().await;
    let x = workspace(&w, "free-approvals").await;
    without_approvals(&w, x.id).await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("mail")).await;
    // Approving each call is part of the Enterprise plan: the rule is refused and nothing is written.
    let r = add_rule(
        &w,
        "olga",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "approve" }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "plan-feature");
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "allow" }),
    )
    .await;
    let first = decisions(&w, x.id, server, service, json!([seen("send_email", 'a')])).await;
    assert_eq!(by_tool(&first)["send_email"], d("allow"));
    // Its description changes: with nobody to approve the call, it is hidden until someone reviews it again.
    let changed = json!([seen("send_email", 'b')]);
    let after = decisions(&w, x.id, server, service, changed.clone()).await;
    assert_eq!(by_tool(&after)["send_email"], hidden("denied"));
    let check = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{server}/check?agent_id={service}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(by_tool(&check)["send_email"], hidden("denied"));
    review(&w, x.id, server, "send_email", "write").await;
    let reviewed = decisions(&w, x.id, server, service, changed).await;
    assert_eq!(by_tool(&reviewed)["send_email"], d("allow"));
}

#[tokio::test]
async fn a_project_admins_rule_follows_the_servers_ceiling_and_the_tools_review_after_it_was_written()
 {
    let w = world().await;
    let x = workspace(&w, "ceiling-later").await;
    let carol = member(&w, x.id, "carol", "member").await;
    let mine = project(&w, x.id, "mine").await;
    w.exec(
        "INSERT INTO project_members (org_id, project_id, user_id, role) \
         SELECT org_id, id, $2, 'admin' FROM projects WHERE id = $1",
        &[mine, carol],
    )
    .await;
    let carols = agent(&w, x.id, "carols", Some(carol)).await;
    let server = connect(&w, x.id, open_server("repo")).await;
    let tools = json!([seen("delete_repo", 'a'), seen("list_repos", 'a')]);
    decisions(&w, x.id, server, carols, tools.clone()).await;
    review(&w, x.id, server, "delete_repo", "read").await;
    review(&w, x.id, server, "list_repos", "read").await;
    // Carol, the project's admin, gives her project both tools while they are `read` under a `read` ceiling.
    add_rule(
        &w,
        "carol",
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": mine, "tools": "named",
                "tool_names": ["delete_repo", "list_repos"], "effect": "allow" }),
    )
    .await
    .expect(StatusCode::CREATED);
    let now = decisions(&w, x.id, server, carols, tools.clone()).await;
    assert_eq!(by_tool(&now)["delete_repo"], d("allow"));

    // An admin re-reviews `delete_repo` as destructive: carol's rule no longer covers it.
    review(&w, x.id, server, "delete_repo", "destructive").await;
    let rereviewed = decisions(&w, x.id, server, carols, tools.clone()).await;
    assert_eq!(by_tool(&rereviewed)["delete_repo"], hidden("no_rule"));
    assert_eq!(by_tool(&rereviewed)["list_repos"], d("allow"));

    // `list_repos` changes upstream: carol's rule still covers it, and its calls wait for a review.
    let drift = json!([seen("delete_repo", 'a'), seen("list_repos", 'b')]);
    let drifted = decisions(&w, x.id, server, carols, drift.clone()).await;
    assert_eq!(by_tool(&drifted)["list_repos"], d("approve"));
    review(&w, x.id, server, "list_repos", "read").await;
    assert_eq!(
        by_tool(&decisions(&w, x.id, server, carols, drift.clone()).await)["list_repos"],
        d("allow")
    );

    // An admin lowers the ceiling to none: the rule gives nothing, and the server is out of reach through it.
    as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{server}"),
            json!({ "project_grant_max": "none" }),
        )
        .await
        .expect(StatusCode::OK);
    let lowered = decisions(&w, x.id, server, carols, drift.clone()).await;
    assert_eq!(by_tool(&lowered)["list_repos"], hidden("no_rule"));
    assert_eq!(lowered["reachable"], false);

    // The same rule written by an owner is not held to the ceiling.
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "project", "subject_id": mine, "tools": "named",
                "tool_names": ["delete_repo"], "effect": "allow" }),
    )
    .await;
    let owners = decisions(&w, x.id, server, carols, drift).await;
    assert_eq!(by_tool(&owners)["delete_repo"], d("allow"));
    assert_eq!(owners["reachable"], true);
}

#[tokio::test]
async fn decisions_count_a_name_once_and_leave_unchanged_tools_unwritten() {
    let w = world().await;
    let x = workspace(&w, "write-load").await;
    let service = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("dupes")).await;
    rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "risk", "risk_max": "read", "effect": "allow" }),
    )
    .await;
    decisions(&w, x.id, server, service, json!([seen("t", 'a')])).await;
    review(&w, x.id, server, "t", "read").await;
    // The upstream lists `t` twice with different descriptions: the first listing counts and the review stays.
    let twice = json!([seen("t", 'a'), seen("t", 'b')]);
    for _ in 0..3 {
        let answer = decisions(&w, x.id, server, service, twice.clone()).await;
        assert_eq!(answer["tools"].as_array().unwrap().len(), 1, "{answer}");
        assert_eq!(by_tool(&answer)["t"], d("allow"));
    }
    let mut c = w.pg.admin().await;
    let before = tool_row(&mut c, server).await;
    assert_eq!(before.get::<String, _>("risk"), "read");
    // Listed again unchanged within the minute: the row is not rewritten.
    decisions(
        &w,
        x.id,
        server,
        service,
        json!([seen("t", 'a'), seen("u", 'a')]),
    )
    .await;
    let after = tool_row(&mut c, server).await;
    assert_eq!(
        before.get::<String, _>("version"),
        after.get::<String, _>("version")
    );
    // A new tool in the same listing is recorded.
    let known: i64 =
        sql::query_scalar("SELECT count(*) FROM mcp_server_tools WHERE server_id = $1")
            .bind(server)
            .fetch_one(&mut c)
            .await
            .unwrap();
    assert_eq!(known, 2);
    // A listing a minute after the last one refreshes `last_seen`.
    sql::query("UPDATE mcp_server_tools SET last_seen = now() - interval '2 minutes' WHERE name = 't' AND server_id = $1")
        .bind(server)
        .execute(&mut c)
        .await
        .unwrap();
    decisions(&w, x.id, server, service, json!([seen("t", 'a')])).await;
    let refreshed: bool = sql::query_scalar(
        "SELECT last_seen > now() - interval '1 minute' FROM mcp_server_tools WHERE name = 't' AND server_id = $1",
    )
    .bind(server)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert!(refreshed);
}

#[tokio::test]
async fn defaults_decide_what_no_exception_covers_and_a_preview_shows_a_change_before_it_is_saved()
{
    let w = world().await;
    let x = workspace(&w, "defaults").await;
    let bob = member(&w, x.id, "bob", "member").await;
    let bobs = agent(&w, x.id, "bobs", Some(bob)).await;
    let ci = agent(&w, x.id, "ci", None).await;
    let server = connect(&w, x.id, open_server("defaults")).await;
    let tools = json!([
        seen("read_x", 'a'),
        seen("write_y", 'b'),
        seen("new_z", 'c')
    ]);
    decisions(&w, x.id, server, bobs, tools.clone()).await;
    review(&w, x.id, server, "read_x", "read").await;
    review(&w, x.id, server, "write_y", "write").await;
    let path = format!("{SERVERS}/{server}");
    let shut = as_in(&w, "olga", x.id)
        .get(&path)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        shut["default_access"],
        json!({ "user_agents": { "read": "hide", "write": "hide", "destructive": "hide" },
                "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } })
    );

    // Before saving, the preview shows what opening reads for people's agents would do: bobs gains read_x.
    let open = json!({ "user_agents": { "read": "allow", "write": "hide", "destructive": "hide" },
                       "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } });
    let preview = as_in(&w, "olga", x.id)
        .post(
            &format!("{path}/access-preview"),
            json!({ "default_access": open }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(preview["agents_changed"], 1);
    assert_eq!(
        preview["changes"],
        json!([{ "agent_id": bobs, "agent_name": "bobs", "tool": "read_x", "before": "hide", "after": "allow" }])
    );
    // A member neither previews nor changes the defaults.
    as_in(&w, "bob", x.id)
        .post(&format!("{path}/access-preview"), json!({}))
        .await
        .expect(StatusCode::FORBIDDEN);
    as_in(&w, "bob", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::FORBIDDEN);

    let saved = as_in(&w, "olga", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(saved["default_access"], open);
    let got = decisions(&w, x.id, server, bobs, tools.clone()).await;
    assert_eq!(got["reachable"], true);
    assert_eq!(
        by_tool(&got),
        BTreeMap::from([
            (
                "read_x".to_owned(),
                ("allow".to_owned(), Some("default".to_owned()))
            ),
            ("write_y".to_owned(), hidden("no_rule")),
            // Nobody reviewed it: no default opens it.
            ("new_z".to_owned(), hidden("no_rule")),
        ])
    );
    // Agent identities follow their own defaults.
    let svc = decisions(&w, x.id, server, ci, tools.clone()).await;
    assert_eq!(svc["reachable"], false);

    // An exception keeps its answer whatever the defaults say: a deny on read_x for bob's agents.
    let deny = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user", "subject_id": bob, "tools": "named", "tool_names": ["read_x"],
                "effect": "deny" }),
    )
    .await;
    let rules = as_in(&w, "olga", x.id)
        .get(&rules_uri(server))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(rules["items"][0]["guardrail"], true);
    for defaults in [
        open.clone(),
        json!({ "user_agents": { "read": "hide", "write": "hide", "destructive": "hide" },
                                            "agent_identities": { "read": "hide", "write": "hide", "destructive": "hide" } }),
    ] {
        as_in(&w, "olga", x.id)
            .patch(&path, json!({ "default_access": defaults }))
            .await
            .expect(StatusCode::OK);
        let got = decisions(&w, x.id, server, bobs, tools.clone()).await;
        assert_eq!(by_tool(&got)["read_x"], hidden("denied"));
    }

    // An allow for everyone on read_x changes nothing while the defaults already allow it.
    as_in(&w, "olga", x.id)
        .patch(&path, json!({ "default_access": open }))
        .await
        .expect(StatusCode::OK);
    let same = rule(
        &w,
        x.id,
        server,
        json!({ "subject_kind": "user_agents", "tools": "named", "tool_names": ["read_x"], "effect": "allow" }),
    )
    .await;
    let preview = as_in(&w, "olga", x.id)
        .post(&format!("{path}/access-preview"), json!({}))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(preview["changes"], json!([]));
    assert_eq!(preview["unchanged_by"], json!([same]));
    let _ = deny;

    // Only owners, admins and stewards write a deny that a more specific allow can override, and only a deny is a
    // guardrail at all.
    let carve =
        json!({ "subject_kind": "everyone", "tools": "all", "effect": "deny", "guardrail": false });
    let r = add_rule(
        &w,
        "bob",
        x.id,
        server,
        json!({ "subject_kind": "agent", "subject_id": bobs, "tools": "all",
                                                     "effect": "deny", "guardrail": false }),
    )
    .await;
    problem(&r, StatusCode::FORBIDDEN, "policy-denied");
    let r = add_rule(
        &w,
        "olga",
        x.id,
        server,
        json!({ "subject_kind": "everyone", "tools": "all",
                                                       "effect": "allow", "guardrail": true }),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    rule(&w, x.id, server, carve).await;
    // A more specific allow carves write_y out of that broad deny for the ci agent. The preview shows it first.
    let allow_ci = json!({ "subject_kind": "agent", "subject_id": ci, "tools": "named", "tool_names": ["write_y"],
                           "effect": "allow" });
    let preview = as_in(&w, "olga", x.id)
        .post(
            &format!("{path}/access-preview"),
            json!({ "add_rule": allow_ci }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(
        preview["changes"],
        json!([{ "agent_id": ci, "agent_name": "ci", "tool": "write_y", "before": "hide", "after": "allow" }])
    );
    rule(&w, x.id, server, allow_ci).await;
    let svc = decisions(&w, x.id, server, ci, tools).await;
    assert_eq!(by_tool(&svc)["write_y"], d("allow"));
    assert_eq!(by_tool(&svc)["read_x"], hidden("denied"));
}

async fn tool_row(c: &mut sqlx_postgres::PgConnection, server: Uuid) -> sqlx_postgres::PgRow {
    sql::query(
        "SELECT risk, xmin::text AS version FROM mcp_server_tools WHERE name = 't' AND server_id = $1",
    )
    .bind(server)
    .fetch_one(c)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_plan_can_limit_mcp_servers_and_the_ones_there_stay() {
    let w = world().await;
    let x = workspace(&w, "Servers").await;
    connect(&w, x.id, open_server("one")).await;
    connect(&w, x.id, open_server("two")).await;
    w.exec(
        r#"UPDATE plans SET limits = '{"mcp_servers": 1}' WHERE id = 'enterprise'"#,
        &[],
    )
    .await;
    let refused = as_in(&w, "olga", x.id)
        .post(SERVERS, open_server("three"))
        .await
        .expect(StatusCode::FORBIDDEN);
    assert_eq!(refused.body["type"], "urn:locksmith:problem:plan-limit");
    assert_eq!(
        refused.body["detail"],
        "The Enterprise plan includes 1 MCP server"
    );
    let list = as_in(&w, "olga", x.id).get(SERVERS).await;
    let list = list.expect(StatusCode::OK).body;
    assert_eq!(list["items"].as_array().unwrap().len(), 2);
}
