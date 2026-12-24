use super::*;
use std::time::Duration;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REDIRECT: &str = "https://gw.example/oauth/callback";
const DOCUMENT: &str = "https://gw.example/oauth/client.json";

fn http() -> reqwest::Client {
    crate::http_client::build(Duration::from_secs(2), Duration::from_secs(5), None).unwrap()
}

/// `$at`: the server's own address.
fn json(server: &MockServer, body: &str) -> ResponseTemplate {
    let body: serde_json::Value =
        serde_json::from_str(&body.replace("$at", &server.uri())).unwrap();
    ResponseTemplate::new(200).set_body_json(body)
}

async fn serve(server: &MockServer, at: &str, body: &str) {
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(json(server, body))
        .mount(server)
        .await;
}

/// The server's `401`, with this challenge.
async fn refuse(server: &MockServer, challenge: &str) {
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(ResponseTemplate::new(401).insert_header(
            "www-authenticate",
            challenge.replace("$at", &server.uri()).as_str(),
        ))
        .mount(server)
        .await;
}

async fn find(server: &MockServer) -> Result<Found, &'static str> {
    let http = http();
    let reach = Reach {
        http: &http,
        local: true,
    };
    reach.discover(&format!("{}/mcp", server.uri())).await
}

const METADATA: &str = r#"{"issuer":"$at","authorization_endpoint":"$at/authorize","token_endpoint":"$at/token",
    "registration_endpoint":"$at/register","code_challenge_methods_supported":["S256"],
    "token_endpoint_auth_methods_supported":["client_secret_post","none"]}"#;
const AUTHORIZATION_SERVER: &str = "/.well-known/oauth-authorization-server";
const RESOURCE: &str = "/.well-known/oauth-protected-resource";

#[tokio::test]
async fn the_challenge_leads_to_the_authorization_server_and_the_scopes() {
    let server = MockServer::start().await;
    refuse(
        &server,
        r#"Bearer realm="mcp, scope=no", resource_metadata="$at/meta", scope="read write""#,
    )
    .await;
    serve(
        &server,
        "/meta",
        r#"{"resource":"$at/mcp","authorization_servers":["$at/tenant/1"],"scopes_supported":["other"]}"#,
    )
    .await;
    // The issuer has a path, and serves OpenID Connect's document in its own place only.
    serve(
        &server,
        "/tenant/1/.well-known/openid-configuration",
        r#"{"issuer":"$at/tenant/1","authorization_endpoint":"$at/authorize","token_endpoint":"$at/token",
            "code_challenge_methods_supported":["plain","S256"],"scopes_supported":["offline_access"],
            "client_id_metadata_document_supported":true,"authorization_response_iss_parameter_supported":true}"#,
    )
    .await;
    let found = find(&server).await.unwrap();
    let at = server.uri();
    assert_eq!(found.issuer, format!("{at}/tenant/1"));
    assert_eq!(found.scope.as_deref(), Some("read write offline_access"));
    assert_eq!(found.resource, format!("{at}/mcp"));
    assert_eq!(found.token_auths, [TokenAuth::Basic], "the default method");
    assert!(found.client_documents && found.iss_required);
    assert_eq!(found.registration_endpoint, None);
}

#[tokio::test]
async fn a_server_without_resource_metadata_is_its_own_authorization_server() {
    let server = MockServer::start().await;
    refuse(&server, "Bearer").await;
    serve(&server, AUTHORIZATION_SERVER, METADATA).await;
    let found = find(&server).await.unwrap();
    assert_eq!(found.issuer, server.uri());
    assert_eq!(found.resource, format!("{}/mcp", server.uri()));
    assert_eq!(found.token_auths, [TokenAuth::None, TokenAuth::Post]);
    assert_eq!(found.scope, None);
}

#[tokio::test]
async fn metadata_that_does_not_fit_is_not_believed() {
    // Nothing served at all.
    let server = MockServer::start().await;
    assert_eq!(find(&server).await, Err("no_oauth"));

    // Another resource's metadata, and an authorization server that says it is someone else.
    refuse(&server, "Bearer").await;
    serve(
        &server,
        &format!("{RESOURCE}/mcp"),
        r#"{"resource":"https://other.example/mcp","authorization_servers":["https://other.example"]}"#,
    )
    .await;
    serve(
        &server,
        AUTHORIZATION_SERVER,
        &METADATA.replace(r#""issuer":"$at""#, r#""issuer":"https://bank.example""#),
    )
    .await;
    assert_eq!(find(&server).await, Err("no_oauth"));

    // No PKCE: an intercepted code would be enough to sign in.
    let server = MockServer::start().await;
    serve(
        &server,
        AUTHORIZATION_SERVER,
        &METADATA.replace("S256", "plain"),
    )
    .await;
    assert_eq!(find(&server).await, Err("no_pkce"));

    // A server that is not there.
    let http = http();
    let reach = Reach {
        http: &http,
        local: true,
    };
    assert_eq!(
        reach.discover("http://127.0.0.1:9/mcp").await,
        Err("unreachable")
    );
}

#[test]
fn only_public_https_addresses_are_called() {
    let http = http();
    let reach = Reach {
        http: &http,
        local: false,
    };
    assert!(reach.allowed("https://auth.example/x").is_some());
    for bad in [
        "http://auth.example/x",
        "https://127.0.0.1/x",
        "https://10.0.0.1/x",
        "https://169.254.169.254/latest",
        "https://[::1]/x",
        "https://user:pass@auth.example/",
        "https://auth.example/#x",
        "javascript:alert(1)",
        "not a url",
    ] {
        assert!(reach.allowed(bad).is_none(), "{bad}");
    }
}

fn found(server: &MockServer) -> Found {
    Found {
        issuer: server.uri(),
        authorization_endpoint: format!("{}/authorize", server.uri()),
        token_endpoint: format!("{}/token", server.uri()),
        registration_endpoint: Some(format!("{}/register", server.uri())),
        token_auths: vec![TokenAuth::None, TokenAuth::Basic],
        client_documents: false,
        iss_required: false,
        scope: Some("read".to_owned()),
        resource: format!("{}/mcp", server.uri()),
    }
}

async fn register(found: &Found) -> Result<Registered, &'static str> {
    let http = http();
    let reach = Reach {
        http: &http,
        local: true,
    };
    reach.register(found, REDIRECT, DOCUMENT).await
}

#[tokio::test]
async fn locksmith_registers_itself_and_takes_what_the_server_gives() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/register"))
        .and(body_partial_json(serde_json::json!({
            "client_name": "Locksmith",
            "application_type": "web",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
            "scope": "read",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "client_id": "c-1",
            "client_secret": "canary-secret",
            "client_secret_expires_at": 0,
            "token_endpoint_auth_method": "client_secret_basic",
        })))
        .mount(&server)
        .await;
    let got = register(&found(&server)).await.ok().unwrap();
    assert_eq!(got.client_id, "c-1");
    assert_eq!(got.token_auth, TokenAuth::Basic);
    assert_eq!(got.secret.unwrap().expose_secret(), "canary-secret");
    assert_eq!(got.secret_expires_at, None, "0 means it never ends");
}

#[tokio::test]
async fn a_server_that_registers_nobody_needs_the_document_or_a_client_id() {
    let server = MockServer::start().await;
    let mut at = found(&server);
    at.registration_endpoint = None;
    assert_eq!(register(&at).await.err(), Some("needs_client"));
    at.client_documents = true;
    let got = register(&at).await.ok().unwrap();
    assert_eq!(
        (got.client_id.as_str(), got.token_auth),
        (DOCUMENT, TokenAuth::None)
    );
    assert_eq!(got.source, Source::MetadataDocument);

    for (status, body, why) in [
        (403, "{}", "registration_refused"),
        (503, "{}", "unreachable"),
        (201, "not json", "registration_refused"),
        (201, r#"{"client_id":""}"#, "registration_refused"),
        // A secret is needed and none came; a method the gateway does not speak.
        (
            201,
            r#"{"client_id":"c","token_endpoint_auth_method":"client_secret_post"}"#,
            "registration_refused",
        ),
        (
            201,
            r#"{"client_id":"c","token_endpoint_auth_method":"private_key_jwt"}"#,
            "registration_refused",
        ),
    ] {
        server.reset().await;
        Mock::given(method("POST"))
            .and(path("/register"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        assert_eq!(
            register(&found(&server)).await.err(),
            Some(why),
            "{status} {body}"
        );
    }
}

#[test]
fn a_client_added_by_hand_signs_in_the_way_the_server_takes() {
    let mut f = Found {
        issuer: "https://a.example".into(),
        authorization_endpoint: "https://a.example/authorize".into(),
        token_endpoint: "https://a.example/token".into(),
        registration_endpoint: None,
        token_auths: vec![TokenAuth::Post],
        client_documents: false,
        iss_required: false,
        scope: None,
        resource: "https://a.example/mcp".into(),
    };
    assert_eq!(manual(&f, "c".into(), true).token_auth, TokenAuth::Post);
    assert_eq!(manual(&f, "c".into(), false).token_auth, TokenAuth::None);
    f.token_auths = vec![TokenAuth::Basic, TokenAuth::Post];
    assert_eq!(manual(&f, "c".into(), true).token_auth, TokenAuth::Basic);
}

fn client(token_auth: TokenAuth) -> Client {
    Client {
        issuer: "https://a.example".into(),
        authorization_endpoint: "https://a.example/authorize?tenant=1".into(),
        token_endpoint: "https://a.example/token".into(),
        client_id: "id:1".into(),
        token_auth,
        secret_credential_id: None,
        scope: Some("read offline_access".into()),
        resource: "https://a.example/mcp".into(),
        iss_required: false,
        redirect_uri: REDIRECT.into(),
        manual: false,
        install_app: false,
    }
}

#[test]
fn the_client_proves_itself_the_registered_way_and_always_names_the_resource() {
    let secret = SecretString::from("s/1");
    let resource = ("resource", "https://a.example/mcp");
    let c = client(TokenAuth::None);
    let mut form = vec![];
    assert!(client_auth(&c, None, &mut form).unwrap().is_none());
    assert_eq!(form, [resource, ("client_id", "id:1")]);

    let c = client(TokenAuth::Post);
    let mut form = vec![];
    assert!(client_auth(&c, Some(&secret), &mut form).unwrap().is_none());
    assert_eq!(
        form,
        [resource, ("client_id", "id:1"), ("client_secret", "s/1")]
    );

    let c = client(TokenAuth::Basic);
    let mut form = vec![];
    let basic = client_auth(&c, Some(&secret), &mut form).unwrap().unwrap();
    assert_eq!(form, [resource]);
    assert_eq!(basic.client_id, "id%3A1");
    assert_eq!(basic.client_secret.expose_secret(), "s%2F1");
    assert!(client_auth(&c, None, &mut vec![]).is_err());
}

#[test]
fn the_browser_goes_out_with_pkce_and_only_the_right_server_may_answer() {
    let mut c = client(TokenAuth::None);
    let url = Url::parse(&authorize_url(&c, "st", "ch", REDIRECT).unwrap()).unwrap();
    let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    for (k, v) in [
        ("tenant", "1"),
        ("response_type", "code"),
        ("client_id", "id:1"),
        ("redirect_uri", REDIRECT),
        ("state", "st"),
        ("code_challenge", "ch"),
        ("code_challenge_method", "S256"),
        ("resource", "https://a.example/mcp"),
        ("scope", "read offline_access"),
        ("prompt", "consent"),
    ] {
        assert_eq!(q.get(k).map(String::as_str), Some(v), "{k}");
    }
    assert!(issuer_holds(&c, None));
    assert!(issuer_holds(&c, Some("https://a.example")));
    assert!(!issuer_holds(&c, Some("https://b.example")));
    c.iss_required = true;
    assert!(!issuer_holds(&c, None));
}

#[test]
fn a_resource_covers_its_own_address_and_what_is_under_it() {
    let server = Url::parse("https://a.example/v1/mcp").unwrap();
    for r in [
        "https://a.example/v1/mcp",
        "https://a.example/v1/mcp/",
        "https://a.example/v1",
        "https://a.example",
    ] {
        assert!(covers(r, &server), "{r}");
    }
    for r in [
        "https://a.example/v1/mc",
        "https://b.example/v1/mcp",
        "http://a.example/v1/mcp",
        "https://a.example/v1/mcp/more",
        "nonsense",
    ] {
        assert!(!covers(r, &server), "{r}");
    }
}
