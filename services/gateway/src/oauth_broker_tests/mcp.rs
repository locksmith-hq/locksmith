//! Signing in to an MCP server.

use super::*;

// ---------------------------------------------------------------------------------------------------------------
// MCP servers

/// The control plane, the MCP server at `/mcp` and its authorization server, all one fake.
async fn mcp_world(client: serde_json::Value) -> (MockServer, testkit::Sealed) {
    let server = MockServer::start().await;
    // The workspace's own key seals what belongs to an MCP server.
    let sealed = testkit::seal(ORG, ORG, 0, b"unused");
    let at = server.uri();
    let json = |b: serde_json::Value| ResponseTemplate::new(200).set_body_json(b);
    let mcp = serde_json::json!({
        "url": format!("{at}/mcp"), "client": client,
        "manual_client_id": null, "manual_client_confidential": false,
    });
    for (verb, to, answer) in [
        (
            "POST",
            "/internal/v1/oauth-flows/start".to_owned(),
            json(serde_json::json!({
                "flow_id": FLOW, "provider": "mcp", "code_challenge": "challenge-abc", "mcp": mcp,
            })),
        ),
        (
            "POST",
            "/internal/v1/oauth-flows/exchange".to_owned(),
            json(serde_json::json!({
                "flow_id": FLOW, "provider": "mcp", "environment_id": ORG, "code_verifier": "verifier-xyz",
                "mcp": mcp,
            })),
        ),
        (
            "GET",
            format!("/internal/v1/environments/{ORG}/reseal-key"),
            json(serde_json::json!({
                "key_id": SEAL_KEY, "environment_id": ORG,
                "wrap_key_id": testkit::key().to_string(), "wrapped_key": B64.encode(&sealed.wrapped),
            })),
        ),
        (
            "PUT",
            format!("/internal/v1/oauth-flows/{FLOW}/mcp-client"),
            ResponseTemplate::new(204),
        ),
        (
            "PUT",
            format!("/internal/v1/oauth-flows/{FLOW}"),
            ResponseTemplate::new(204),
        ),
    ] {
        Mock::given(method(verb))
            .and(path(to))
            .respond_with(answer)
            .mount(&server)
            .await;
    }
    (server, sealed)
}

/// The authorization server's metadata, with registration when `registers`.
async fn mount_metadata(server: &MockServer, registers: bool) {
    let at = server.uri();
    Mock::given(method("GET"))
        .and(path("/.well-known/oauth-authorization-server"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": at,
            "authorization_endpoint": format!("{at}/authorize"),
            "token_endpoint": format!("{at}/token"),
            "registration_endpoint": registers.then(|| format!("{at}/register")),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        })))
        .mount(server)
        .await;
}

fn mcp_client(server: &MockServer) -> serde_json::Value {
    let at = server.uri();
    serde_json::json!({
        "issuer": at, "authorization_endpoint": format!("{at}/authorize"),
        "token_endpoint": format!("{at}/token"), "client_id": "c-1", "token_auth": "none",
        "secret_credential_id": null, "scope": null, "resource": format!("{at}/mcp"),
        "iss_required": true, "redirect_uri": "https://gw.example/oauth/callback", "manual": false,
    })
}

/// [`mcp_world`] whose flow already has a client there.
pub(super) async fn mcp_world_with_client() -> (MockServer, testkit::Sealed) {
    mcp_world_with(serde_json::json!({})).await
}

/// ...with these fields of it changed.
async fn mcp_world_with(fields: serde_json::Value) -> (MockServer, testkit::Sealed) {
    let (server, sealed) = mcp_world(serde_json::Value::Null).await;
    let mut client = mcp_client(&server);
    client
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let mcp = serde_json::json!({
        "url": format!("{}/mcp", server.uri()), "client": client,
        "manual_client_id": null, "manual_client_confidential": false,
    });
    for (to, extra) in [
        ("start", serde_json::json!({ "code_challenge": "ch" })),
        (
            "exchange",
            serde_json::json!({ "environment_id": ORG, "code_verifier": "verifier-xyz" }),
        ),
    ] {
        let mut body = serde_json::json!({ "flow_id": FLOW, "provider": "mcp", "mcp": mcp });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Mock::given(method("POST"))
            .and(path(format!("/internal/v1/oauth-flows/{to}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    (server, sealed)
}

async fn puts(server: &MockServer) -> Vec<(String, serde_json::Value)> {
    server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "PUT")
        .map(|r| {
            let raw = String::from_utf8(r.body).unwrap();
            assert!(!raw.contains("canary"), "sealed blobs only");
            (r.url.path().to_owned(), serde_json::from_str(&raw).unwrap())
        })
        .collect()
}

async fn go(app: &Router) -> Url {
    let body = serde_json::json!({ "state": state_of(ORG), "binding": "binding-from-the-console" });
    let resp = open_with(app, Some("https://gw.example"), body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let j: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    Url::parse(j["location"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn the_first_sign_in_to_an_mcp_server_registers_locksmith_there() {
    let (server, sealed) = mcp_world(serde_json::Value::Null).await;
    mount_metadata(&server, true).await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "client_id": "c-new", "client_secret": "canary-client-secret",
        })))
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let to = go(&app).await;
    assert_eq!(to.path(), "/authorize");
    let q: std::collections::HashMap<_, _> = to.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "c-new");
    assert_eq!(q["state"], state_of(ORG));
    assert_eq!(q["code_challenge"], "challenge-abc");
    assert_eq!(q["resource"], format!("{}/mcp", server.uri()));

    let puts = puts(&server).await;
    assert_eq!(puts.len(), 1);
    let (at, kept) = &puts[0];
    assert!(at.ends_with("/mcp-client"));
    assert_eq!(kept["source"], "registered");
    assert_eq!(kept["token_auth"], "basic");
    assert_eq!(kept["redirect_uri"], "https://gw.example/oauth/callback");
    let set = &kept["secret"];
    let secret = open_for(&sealed, set);
    assert_eq!(secret, b"canary-client-secret");
}

fn open_for(sealed: &testkit::Sealed, set: &serde_json::Value) -> Vec<u8> {
    open(
        sealed,
        set["credential_id"].as_str().unwrap().parse().unwrap(),
        &B64.decode(set["ciphertext"].as_str().unwrap()).unwrap(),
        &B64.decode(set["wrapped_dek"].as_str().unwrap()).unwrap(),
    )
}

#[tokio::test]
async fn a_server_that_offers_no_way_in_ends_the_sign_in_with_the_reason() {
    for (metadata, reason) in [(None, "no_oauth"), (Some(false), "needs_client")] {
        let (server, sealed) = mcp_world(serde_json::Value::Null).await;
        if let Some(registers) = metadata {
            mount_metadata(&server, registers).await;
        }
        let app = broker(&server, sealed.dek, Some("https://gw.example"));
        let to = go(&app).await;
        assert_eq!(
            to.as_str(),
            format!("https://gw.example/oauth/ended?reason={reason}")
        );
        assert_eq!(
            puts(&server).await,
            [(
                format!("/internal/v1/oauth-flows/{FLOW}"),
                serde_json::json!({ "reason": reason })
            )]
        );
        let page = send(&app, &format!("{ENDED_PATH}?reason={reason}")).await;
        assert_eq!(page.status(), StatusCode::BAD_REQUEST);
        assert!(text(page).await.contains(reason));
    }
    // Nothing else is repeated on the page.
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example"));
    let page = text(send(&app, &format!("{ENDED_PATH}?reason=%3Cb%3Ehello")).await).await;
    assert!(!page.contains("hello") && page.contains("provider_error"));
}

#[tokio::test]
async fn the_next_sign_in_uses_the_client_it_has() {
    let (server, sealed) = mcp_world_with_client().await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let to = go(&app).await;
    assert!(to.query().unwrap().contains("client_id=c-1"));
    assert!(puts(&server).await.is_empty());
}

/// The install's own app at the fake vendor.
fn own_app(server: &MockServer) -> McpApps {
    let app = App {
        client_id: "own-1".to_owned(),
        client_secret: SecretString::from("canary-own-secret"),
    };
    McpApps::default().with(&server.uri(), &server.uri(), app)
}

#[tokio::test]
async fn a_vendor_that_registers_nobody_is_signed_in_to_with_the_installs_app() {
    // Nothing kept yet, or a client of an app the install has since replaced.
    for (server, sealed) in [
        mcp_world(serde_json::Value::Null).await,
        mcp_world_with(serde_json::json!({ "install_app": true, "client_id": "own-0" })).await,
    ] {
        mount_metadata(&server, false).await;
        let gw = Some("https://gw.example");
        let app = broker_with(&server, sealed.dek, gw, own_app(&server));
        let to = go(&app).await;
        assert_eq!(to.path(), "/authorize");
        assert!(to.query().unwrap().contains("client_id=own-1"));
        let puts = puts(&server).await;
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].1["source"], "install_app");
        assert_eq!(puts[0].1["token_auth"], "post");
        assert_eq!(puts[0].1.get("secret"), None);
        let install = format!("{}/install", server.uri());
        assert_eq!(puts[0].1["install_url"], install);
    }
}

#[tokio::test]
async fn the_installs_app_finishes_a_sign_in_with_the_gateways_secret() {
    let kept = serde_json::json!({
        "install_app": true, "client_id": "own-1", "token_auth": "post", "iss_required": false,
    });
    for (answer, reason) in [
        (serde_json::json!({ "access_token": "canary-access" }), None),
        // GitHub says no with a `200`.
        (
            serde_json::json!({ "error": "bad_verification_code" }),
            Some("exchange"),
        ),
        (
            serde_json::json!({ "error": "incorrect_client_credentials" }),
            Some("not_configured"),
        ),
    ] {
        let (server, sealed) = mcp_world_with(kept.clone()).await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("client_id=own-1"))
            .and(body_string_contains("client_secret=canary-own-secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .expect(1)
            .mount(&server)
            .await;
        let gw = Some("https://gw.example");
        let back = format!("{CALLBACK_PATH}?state={}&code=c", state_of(ORG));
        let app = broker_with(&server, sealed.dek, gw, own_app(&server));
        come_back(&app, &back).await;
        let ended = puts(&server).await.remove(0).1;
        assert_eq!(ended["reason"].as_str(), reason);
        assert_eq!(ended["token_set"].is_object(), reason.is_none());

        // The install has no such app any more: the next sign-in finds another client.
        let app = broker(&server, sealed.dek, gw);
        come_back(&app, &back).await;
        assert_eq!(puts(&server).await[1].1["reason"], "client_refused");
    }
}

#[tokio::test]
async fn an_mcp_sign_in_comes_back_and_its_tokens_are_sealed_to_the_workspace() {
    let (server, sealed) = mcp_world_with_client().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("client_id=c-1"))
        .and(body_string_contains("code=code-123"))
        .and(body_string_contains("code_verifier=verifier-xyz"))
        .and(body_string_contains("resource=http"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "canary-access", "refresh_token": "canary-refresh", "expires_in": 60,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let app = broker(&server, sealed.dek, Some("https://gw.example"));
    let back = |iss: &str| format!("{CALLBACK_PATH}?state={}&code=code-123{iss}", state_of(ORG));
    // An answer from another authorization server, or from nobody when this one always signs: nothing is exchanged.
    for iss in ["", "&iss=https%3A%2F%2Fevil.example"] {
        let resp = come_back(&app, &back(iss)).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{iss}");
    }
    let resp = come_back(&app, &back(&format!("&iss={}", server.uri()))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let puts = puts(&server).await;
    assert_eq!(puts[0].1, serde_json::json!({ "reason": "provider_error" }));
    let set: serde_json::Value =
        serde_json::from_slice(&open_for(&sealed, &puts[2].1["token_set"])).unwrap();
    assert_eq!(set["access_token"], "canary-access");
}

#[tokio::test]
async fn a_client_the_server_forgot_is_told_apart_from_a_bad_code() {
    for (error, reason) in [
        ("invalid_client", "client_refused"),
        ("invalid_grant", "exchange"),
    ] {
        let (server, sealed) = mcp_world_with_client().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(serde_json::json!({ "error": error })),
            )
            .mount(&server)
            .await;
        let app = broker(&server, sealed.dek, Some("https://gw.example"));
        let to = format!(
            "{CALLBACK_PATH}?state={}&code=c&iss={}",
            state_of(ORG),
            server.uri()
        );
        come_back(&app, &to).await;
        assert_eq!(
            puts(&server).await[0].1,
            serde_json::json!({ "reason": reason })
        );
    }
}

#[tokio::test]
async fn the_client_document_says_who_locksmith_is() {
    let server = MockServer::start().await;
    let app = broker(&server, [1; 32], Some("https://gw.example/"));
    let resp = send(&app, mcp_oauth::CLIENT_PATH).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
    let doc: serde_json::Value = serde_json::from_str(&text(resp).await).unwrap();
    assert_eq!(doc["client_id"], "https://gw.example/oauth/client.json");
    assert_eq!(
        doc["redirect_uris"],
        serde_json::json!(["https://gw.example/oauth/callback"])
    );
    assert_eq!(doc["token_endpoint_auth_method"], "none");
    let app = broker(&server, [1; 32], None);
    assert_eq!(
        send(&app, mcp_oauth::CLIENT_PATH).await.status(),
        StatusCode::NOT_FOUND
    );
}
