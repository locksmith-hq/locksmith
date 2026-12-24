use secrecy::ExposeSecret;

use super::*;

const SERVER: &str = "https://api.githubcopilot.com/mcp/";
const ID: &str = "LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_ID";
const SECRET: &str = "LOCKSMITH_MCP_OAUTH_GITHUB_CLIENT_SECRET";
const SLUG: &str = "LOCKSMITH_MCP_OAUTH_GITHUB_APP_SLUG";

fn apps() -> McpApps {
    McpApps::from_lookup(|k| match k {
        ID => Some(" gh-1 ".into()),
        SECRET => Some("test-only-secret".into()),
        SLUG => Some("locksmith-mcp".into()),
        _ => None,
    })
    .unwrap()
}

fn found() -> Found {
    Found {
        issuer: "https://github.com/login/oauth".into(),
        authorization_endpoint: "https://github.com/login/oauth/authorize".into(),
        token_endpoint: "https://github.com/login/oauth/access_token".into(),
        registration_endpoint: None,
        token_auths: vec![TokenAuth::Basic],
        client_documents: false,
        iss_required: false,
        scope: None,
        resource: SERVER.into(),
    }
}

fn client() -> Client {
    let f = found();
    Client {
        issuer: f.issuer,
        authorization_endpoint: f.authorization_endpoint,
        token_endpoint: f.token_endpoint,
        client_id: "gh-1".into(),
        token_auth: TokenAuth::Post,
        secret_credential_id: None,
        scope: None,
        resource: f.resource,
        iss_required: false,
        redirect_uri: "https://gw.example/oauth/callback".into(),
        manual: false,
        install_app: true,
    }
}

#[test]
fn an_app_comes_as_a_pair() {
    assert!(McpApps::from_lookup(|_| None).unwrap().is_empty());
    let half = |have: &'static str| {
        McpApps::from_lookup(move |k| (k == have).then(|| "x".to_owned()))
            .err()
            .unwrap()
    };
    assert_eq!(half(ID), SECRET);
    assert_eq!(half(SECRET), ID);
    assert_eq!(half(SLUG), ID);
    let slug = |slug: &'static str| {
        McpApps::from_lookup(move |k| Some(if k == SLUG { slug } else { "x" }.to_owned()))
    };
    assert_eq!(slug("../evil").err().as_deref(), Some(SLUG));
    // An OAuth app has no slug: it reaches what its user does, with nothing to choose.
    let oauth_app = slug("").unwrap();
    assert!(oauth_app.registered(SERVER, &found()).unwrap().1.is_none());
}

#[test]
fn only_the_vendors_own_server_is_signed_in_to_with_the_app() {
    let apps = apps();
    let (got, install_url) = apps.registered(SERVER, &found()).unwrap();
    assert_eq!(
        install_url,
        Some("https://github.com/apps/locksmith-mcp/installations/new")
    );
    assert_eq!(got.client_id, "gh-1");
    assert_eq!(got.source, Source::InstallApp);
    assert!(got.secret.is_none());
    // Another server that names GitHub as its authorization server would be handed the user's GitHub token.
    for other in [
        "https://evil.example/mcp",
        "https://api.githubcopilot.com.evil.example/mcp/",
        "http://api.githubcopilot.com/mcp/",
        "https://api.githubcopilot.com:8443/mcp/",
        "not a url",
    ] {
        assert!(apps.registered(other, &found()).is_none(), "{other}");
    }
    let mut elsewhere = found();
    elsewhere.token_endpoint = "https://evil.example/token".into();
    assert!(apps.registered(SERVER, &elsewhere).is_none());
    let mut elsewhere = found();
    elsewhere.issuer = "https://github.com".into();
    assert!(apps.registered(SERVER, &elsewhere).is_none());
}

#[test]
fn the_secret_goes_only_to_the_vendor() {
    let secret = |change: fn(&mut Client)| {
        let mut c = client();
        change(&mut c);
        apps().secret(&c).map(|s| s.expose_secret().to_owned())
    };
    assert_eq!(secret(|_| {}).as_deref(), Some("test-only-secret"));
    assert!(secret(|c| c.token_endpoint = "https://evil.example/token".into()).is_none());
    assert!(secret(|c| c.issuer = "https://evil.example".into()).is_none());
    assert!(secret(|c| c.resource = "https://evil.example/mcp".into()).is_none());
    // The install's app was replaced by another, or the client is not the install's.
    assert!(secret(|c| c.client_id = "gh-0".into()).is_none());
    assert!(secret(|c| c.install_app = false).is_none());
}
