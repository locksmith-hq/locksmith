//! Smith MCP's directory from the MCP Registry (`/v1/mcp-registry`): the mirror walks the registry's pages, keeps the
//! remote servers, marks the ones that left, keeps checked icons only, and any member lists and searches them.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::PoolSettings;
use ls_control_plane::mcp_registry::{self, Mirror};
use ls_control_plane::mcp_registry_live::Live;
use secrecy::SecretString;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn server(name: &str, title: &str, description: &str, icon: Option<&str>) -> Value {
    let mut s = json!({
        "name": name, "title": title, "description": description, "version": "1.0.0",
        "remotes": [{ "type": "streamable-http", "url": format!("https://{}.example.com/mcp", title.to_lowercase()),
                      "headers": [{ "name": "Authorization", "isSecret": true, "description": "Bearer <key>" }] }],
    });
    if let Some(src) = icon {
        s["icons"] = json!([{ "src": src, "mimeType": "image/png" }]);
    }
    json!({ "server": s, "_meta": { "io.modelcontextprotocol.registry/official": {
        "status": "active", "isLatest": true, "updatedAt": "2026-12-13T05:34:20Z" } } })
}

async fn registry(pages: &[(Option<&str>, Value, Option<&str>)]) -> MockServer {
    let mock = MockServer::start().await;
    for (cursor, servers, next) in pages {
        let answer = ResponseTemplate::new(200).set_body_json(json!({
            "servers": servers, "metadata": { "nextCursor": next, "count": 1 } }));
        let m = Mock::given(method("GET"))
            .and(path("/v0.1/servers"))
            .and(query_param("version", "latest"));
        match cursor {
            Some(c) => {
                m.and(query_param("cursor", *c))
                    .respond_with(answer)
                    .mount(&mock)
                    .await
            }
            None => {
                m.and(query_param_is_missing("cursor"))
                    .respond_with(answer)
                    .mount(&mock)
                    .await
            }
        }
    }
    mock
}

fn clients() -> (reqwest::Client, reqwest::Client) {
    (
        ls_http::builder().unwrap().build().unwrap(),
        mcp_registry::icon_client().unwrap(),
    )
}

#[tokio::test]
async fn the_mirror_keeps_remote_servers_and_any_member_lists_and_searches_them() {
    let w = World::start().await;
    let olga = w.person("olga").await;
    let db = w.pg.app_db(PoolSettings::default());
    let mock = registry(&[
        (
            None,
            json!([
                server(
                    "com.example/notes",
                    "Notes",
                    "Notes for teams.",
                    Some("https://notes.example.com/i.png")
                ),
                server(
                    "io.github.acme/tickets",
                    "Tickets",
                    "Open and close tickets.",
                    None
                ),
            ]),
            Some("io.github.acme/tickets:1.0.0"),
        ),
        (
            Some("io.github.acme/tickets:1.0.0"),
            json!([server(
                "com.example/calendar",
                "Calendar",
                "Meetings and rooms.",
                None
            )]),
            None,
        ),
    ])
    .await;
    let mirror = Mirror {
        db: db.clone(),
        base: mock.uri(),
    };
    let (pages, icons) = clients();
    assert_eq!(mirror.run_once(&pages, &icons).await, Ok(3));

    // A checked PNG is kept; anything else is not.
    let notes = mcp_registry::key_of("com.example/notes");
    let png = b"\x89PNG\r\n\x1a\n-not-really-but-the-header-is".to_vec();
    assert!(
        !mcp_registry::store_icon(
            &db,
            notes.clone(),
            "https://notes.example.com/i.png".into(),
            b"<svg/>".to_vec()
        )
        .await
        .unwrap()
    );
    assert!(
        !mcp_registry::store_icon(
            &db,
            notes.clone(),
            "https://elsewhere.example/i.png".into(),
            png.clone()
        )
        .await
        .unwrap(),
        "an icon from an address the server no longer names"
    );
    assert!(
        mcp_registry::store_icon(
            &db,
            notes.clone(),
            "https://notes.example.com/i.png".into(),
            png
        )
        .await
        .unwrap()
    );

    let all = w.as_("olga").org(olga.org).get("/v1/mcp-registry").await;
    let all = all.expect(StatusCode::OK).body;
    let titles: Vec<&str> = all["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["title"].as_str().unwrap())
        .collect();
    // Servers with a logo first, then by title.
    assert_eq!(titles, ["Notes", "Calendar", "Tickets"]);
    let first = &all["items"][0];
    assert_eq!(first["publisher"], "example.com");
    assert_eq!(first["url"], "https://notes.example.com/mcp");
    assert_eq!(first["header"], "Authorization");
    assert_eq!(first["header_is_credential"], true);
    assert!(
        first["icon"]
            .as_str()
            .unwrap()
            .starts_with("data:image/png;base64,")
    );
    assert_eq!(all["items"][2]["publisher"], "acme");
    assert!(all["mirrored_at"].is_string());

    let found = w
        .as_("olga")
        .org(olga.org)
        .get("/v1/mcp-registry?search=close%20TICKETS")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["title"], "Tickets");
    // `%` is a letter here, not a wildcard.
    let none = w
        .as_("olga")
        .org(olga.org)
        .get("/v1/mcp-registry?search=%25")
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(none["items"], json!([]));
    w.as_("olga")
        .org(olga.org)
        .get("/v1/mcp-registry?limit=0")
        .await
        .expect(StatusCode::BAD_REQUEST);
    w.anonymous()
        .get("/v1/mcp-registry")
        .await
        .expect(StatusCode::UNAUTHORIZED);

    // The next walk no longer sees Calendar, and Notes's icon address changed: Calendar is hidden, Notes keeps no
    // stale icon.
    let mock = registry(&[(
        None,
        json!([
            server(
                "com.example/notes",
                "Notes",
                "Notes for teams.",
                Some("https://notes.example.com/new.png")
            ),
            server(
                "io.github.acme/tickets",
                "Tickets",
                "Open and close tickets.",
                None
            ),
        ]),
        None,
    )])
    .await;
    let mirror = Mirror {
        db: db.clone(),
        base: mock.uri(),
    };
    assert_eq!(mirror.run_once(&pages, &icons).await, Ok(2));
    let after = w
        .as_("olga")
        .org(olga.org)
        .get("/v1/mcp-registry")
        .await
        .expect(StatusCode::OK)
        .body;
    let titles: Vec<&str> = after["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["Notes", "Tickets"]);
    assert_eq!(after["items"][0]["icon"], Value::Null);
    let mut c = w.pg.admin().await;
    let kept: i64 = ls_control_plane::db::sql::query_scalar(
        "SELECT count(*) FROM mcp_registry_servers WHERE removed_at IS NOT NULL",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(
        kept, 1,
        "a server that left the registry is kept, marked removed"
    );
}

#[tokio::test]
async fn a_walk_that_fails_part_way_marks_nothing_removed() {
    let w = World::start().await;
    let db = w.pg.app_db(PoolSettings::default());
    let mock = registry(&[(
        None,
        json!([server(
            "com.example/notes",
            "Notes",
            "Notes for teams.",
            None
        )]),
        None,
    )])
    .await;
    let (pages, icons) = clients();
    Mirror {
        db: db.clone(),
        base: mock.uri(),
    }
    .run_once(&pages, &icons)
    .await
    .unwrap();
    // The registry now answers its first page and fails on the second.
    let broken = registry(&[(None, json!([]), Some("next"))]).await;
    Mock::given(method("GET"))
        .and(path("/v0.1/servers"))
        .and(query_param("cursor", "next"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&broken)
        .await;
    assert!(
        Mirror {
            db: db.clone(),
            base: broken.uri()
        }
        .run_once(&pages, &icons)
        .await
        .is_err()
    );
    let mut c = w.pg.admin().await;
    let live: i64 = ls_control_plane::db::sql::query_scalar(
        "SELECT count(*) FROM mcp_registry_servers WHERE removed_at IS NULL",
    )
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(live, 1);
}

/// The API with the registry at `registry`, read through `gateway` when there is one.
async fn live_world(registry: &MockServer, gateway: Option<&MockServer>) -> World {
    let token = SecretString::from("test-only-gateway-service-token-0123456789");
    let uri = gateway.map(MockServer::uri);
    let live = Live::new(&registry.uri(), uri.as_deref().map(|u| (u, &token))).unwrap();
    World::start_with(|s| s.with_mcp_registry(Arc::new(live))).await
}

fn titles(list: &Value) -> Vec<&str> {
    let items = list["items"].as_array().unwrap().iter();
    items.map(|s| s["title"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn the_directory_pages_through_the_whole_registry_live() {
    let mut old = server("io.github.acme/tickets", "Tickets", "Tickets.", None);
    let said = &mut old["_meta"]["io.modelcontextprotocol.registry/official"];
    said["status"] = json!("deprecated");
    said["statusMessage"] = json!("Renamed to io.github.acme/desk");
    let mock = registry(&[
        (
            None,
            json!([server("com.example/notes", "Notes", "Notes.", None)]),
            Some("com.example/notes:1.0.0"),
        ),
        // A page with nothing to connect to is passed over.
        (
            Some("com.example/notes:1.0.0"),
            json!([{ "server": { "name": "com.example/local", "version": "1.0.0" } }]),
            Some("com.example/local:1.0.0"),
        ),
        (Some("com.example/local:1.0.0"), json!([old]), None),
    ])
    .await;
    let w = live_world(&mock, None).await;
    let olga = w.person("olga").await;
    let get = async |q: String| {
        let r = w.as_("olga").org(olga.org);
        r.get(&format!("/v1/mcp-registry{q}")).await
    };
    let first = get(String::new()).await.expect(StatusCode::OK).body;
    assert_eq!(titles(&first), ["Notes"]);
    let notes = &first["items"][0];
    assert_eq!(notes["publisher"], "example.com");
    assert_eq!(notes["publisher_proof"], "domain");
    assert_eq!(notes["updated_at"], "2026-12-13T05:34:20Z");
    assert_eq!(notes["deprecated"], false);
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = get(format!("?cursor={cursor}")).await;
    let second = second.expect(StatusCode::OK).body;
    assert_eq!(titles(&second), ["Tickets"]);
    let tickets = &second["items"][0];
    assert_eq!(tickets["publisher_proof"], "github");
    assert_eq!(tickets["deprecated"], true);
    assert_eq!(
        tickets["deprecation_note"],
        "Renamed to io.github.acme/desk"
    );
    assert_eq!(second["next_cursor"], Value::Null);
    for bad in ["x", "r:", "m:-1", &"r".repeat(600)] {
        get(format!("?cursor={bad}"))
            .await
            .expect(StatusCode::BAD_REQUEST);
    }
    // A page that fails part way says so: it is not the end of the list.
    mock.reset().await;
    get(format!("?cursor={cursor}"))
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_gateway_reads_the_registry_for_an_api_that_cannot_reach_it() {
    // Neither answers what it was not asked for: the registry itself is a 404 here.
    let (unreachable, gateway) = (MockServer::start().await, MockServer::start().await);
    Mock::given(method("GET"))
        .and(path("/internal/v1/mcp-registry"))
        // Names have dashes where people type spaces.
        .and(query_param("search", "context7-docs"))
        .and(query_param("limit", "30"))
        .and(header(
            "authorization",
            "Bearer test-only-gateway-service-token-0123456789",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "servers": [server("io.github.upstash/context7", "Context7", "Docs.", None)],
            "metadata": { "count": 1 } })))
        .mount(&gateway)
        .await;
    let w = live_world(&unreachable, Some(&gateway)).await;
    let olga = w.person("olga").await;
    let found = w.as_("olga").org(olga.org);
    let found = found
        .get("/v1/mcp-registry?search=%20context7%20%20docs")
        .await;
    assert_eq!(titles(&found.expect(StatusCode::OK).body), ["Context7"]);
    assert!(unreachable.received_requests().await.unwrap().is_empty());
    // The registry refuses a search under 3 characters, so it is not asked.
    let short = w.as_("olga").org(olga.org);
    let short = short.get("/v1/mcp-registry?search=c7").await;
    assert!(titles(&short.expect(StatusCode::OK).body).is_empty());
    assert_eq!(gateway.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_mirror_answers_when_the_registry_does_not_and_has_pages_too() {
    let full = registry(&[(
        None,
        json!([
            server("com.example/a", "Alpha", "First.", None),
            server("com.example/b", "Beta", "Second.", None),
        ]),
        None,
    )])
    .await;
    let down = MockServer::start().await;
    let w = live_world(&down, None).await;
    let olga = w.person("olga").await;
    let (pages, icons) = clients();
    let mirror = Mirror {
        db: w.pg.app_db(PoolSettings::default()),
        base: full.uri(),
    };
    mirror.run_once(&pages, &icons).await.unwrap();
    let first = w.as_("olga").org(olga.org);
    let first = first.get("/v1/mcp-registry?limit=1").await;
    let first = first.expect(StatusCode::OK).body;
    assert_eq!(titles(&first), ["Alpha"]);
    let next = w.as_("olga").org(olga.org);
    let next = next
        .get(&format!(
            "/v1/mcp-registry?limit=1&cursor={}",
            first["next_cursor"].as_str().unwrap()
        ))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(titles(&next), ["Beta"]);
    assert_eq!(next["next_cursor"], Value::Null);
}

#[tokio::test]
async fn one_odd_server_does_not_lose_its_page_and_a_page_of_them_is_not_an_empty_registry() {
    let odd = json!({ "server": { "name": "com.example/odd", "icons": null } });
    let mock = registry(&[
        (
            None,
            json!([odd, server("com.example/notes", "Notes", "Notes.", None)]),
            Some("two"),
        ),
        (Some("two"), json!([odd]), None),
    ])
    .await;
    let w = live_world(&mock, None).await;
    let olga = w.person("olga").await;
    let first = w.as_("olga").org(olga.org);
    let first = first.get("/v1/mcp-registry").await;
    let first = first.expect(StatusCode::OK).body;
    assert_eq!(titles(&first), ["Notes"]);
    let second = w.as_("olga").org(olga.org);
    second
        .get("/v1/mcp-registry?cursor=r:two")
        .await
        .expect(StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_slow_registry_leaves_time_for_the_mirror_and_keeps_the_pages_passed_over() {
    let full = registry(&[(
        None,
        json!([server("com.example/a", "Alpha", "First.", None)]),
        None,
    )])
    .await;
    let slow = MockServer::start().await;
    let page =
        |cursor: Option<&str>| json!({ "servers": [], "metadata": { "nextCursor": cursor } });
    // The page at `one` is empty and quick; every other page takes too long.
    Mock::given(query_param("cursor", "one"))
        .respond_with(ResponseTemplate::new(200).set_body_json(page(Some("two"))))
        .with_priority(1)
        .mount(&slow)
        .await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(page(None))
                .set_delay(Duration::from_secs(30)),
        )
        .mount(&slow)
        .await;
    let live = Live::new(&slow.uri(), None)
        .unwrap()
        .with_deadline(Duration::from_secs(1));
    let w = World::start_with(|s| s.with_mcp_registry(Arc::new(live))).await;
    let olga = w.person("olga").await;
    let (pages, icons) = clients();
    let mirror = Mirror {
        db: w.pg.app_db(PoolSettings::default()),
        base: full.uri(),
    };
    mirror.run_once(&pages, &icons).await.unwrap();
    let first = w.as_("olga").org(olga.org);
    let first = first.get("/v1/mcp-registry").await;
    assert_eq!(titles(&first.expect(StatusCode::OK).body), ["Alpha"]);
    let later = w.as_("olga").org(olga.org);
    let later = later.get("/v1/mcp-registry?cursor=r:one").await;
    let later = later.expect(StatusCode::OK).body;
    assert!(titles(&later).is_empty());
    assert_eq!(later["next_cursor"], "r:two");
}
