//! The `oauth2-client-credentials` sign-in of a sync (an Azure app registration): the customer's own app, whose id and
//! secret the connection keeps. For each run the gateway trades them at the manifest's token URL for a short-lived
//! access token (RFC 6749, section 4.4), and the adapter gets only that token. The secret goes to the token URL alone,
//! whose host the manifest fixes: a field can fill in one segment of its path, such as the tenant.

use ls_providers::manifest::{AuthMethod, AuthMode, Manifest};
use ls_providers::template::{Ctx, Encoding, Template};
use ls_providers::{AuthContext, Scope};

use crate::oauth_broker::token_request;

/// Where `method` trades `client` for a token.
fn token_url(method: &AuthMethod, client: &AuthContext) -> Result<url::Url, &'static str> {
    let template =
        Template::parse(method.token_url.as_deref().ok_or("setup")?).map_err(|_| "setup")?;
    let url = template
        .render(&Ctx::new(&Scope::new(), Some(client)), Encoding::Segment)
        .map_err(|_| "auth")?;
    url::Url::parse(&url).map_err(|_| "invalid")
}

/// Trades the connection's fields (`client_id`, `client_secret` and those the token URL names) for a sign-in with one
/// `token` field. A refused client is `auth`. `allow_http` is for tests against a local fake.
pub async fn sign_in(
    http: &reqwest::Client,
    manifest: &Manifest,
    client: &AuthContext,
    allow_http: bool,
) -> Result<AuthContext, &'static str> {
    let method = manifest
        .auth
        .iter()
        .find(|a| a.method == AuthMode::Oauth2ClientCredentials)
        .ok_or("unsupported")?;
    let url = token_url(method, client)?;
    if url.scheme() != "https" && !allow_http {
        return Err("egress_denied");
    }
    let scopes = method
        .scopes
        .join(method.scope_separator.as_deref().unwrap_or(" "));
    let field = |name| {
        client
            .get(name)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or("auth")
    };
    let mut form = vec![
        ("grant_type", "client_credentials"),
        ("client_id", field("client_id")?),
        ("client_secret", field("client_secret")?),
    ];
    if !scopes.is_empty() {
        form.push(("scope", &scopes));
    }
    let set = token_request(http, url.as_str(), None, &form, None).await?;
    Ok(AuthContext::new(method.method.as_str()).with("token", set.into_access_token()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    use zeroize::Zeroizing;

    use super::*;

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";

    fn azure(login: &str) -> Manifest {
        let source = ls_providers::registry::BUILTIN
            .iter()
            .find(|(id, _)| *id == "azure-key-vault")
            .unwrap()
            .1;
        Manifest::parse(&source.replace(
            "https://login.microsoftonline.com/{{",
            &format!("{login}/{{{{"),
        ))
        .unwrap()
    }

    fn app(tenant: &str) -> AuthContext {
        AuthContext::new("oauth2-client-credentials")
            .with("tenant_id", Zeroizing::new(tenant.into()))
            .with("client_id", Zeroizing::new("app-1".into()))
            .with(
                "client_secret",
                Zeroizing::new(" canary~app+secret ".into()),
            )
    }

    fn http() -> reqwest::Client {
        crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap()
    }

    #[tokio::test]
    async fn the_app_is_traded_for_a_token_at_its_own_tenant() {
        let login = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/{TENANT}/oauth2/v2.0/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "token_type": "Bearer", "expires_in": 3599, "access_token": "short-lived"
            })))
            .mount(&login)
            .await;
        let auth = sign_in(&http(), &azure(&login.uri()), &app(TENANT), true)
            .await
            .unwrap();
        assert_eq!(auth.get("token"), Some("short-lived"));
        assert_eq!(
            auth.get("client_secret"),
            None,
            "the adapter gets the token only"
        );
        let sent = &login.received_requests().await.unwrap()[0];
        assert!(!sent.headers.contains_key("authorization"));
        let form: HashMap<String, String> = url::form_urlencoded::parse(&sent.body)
            .into_owned()
            .collect();
        assert_eq!(form["grant_type"], "client_credentials");
        assert_eq!(form["client_id"], "app-1");
        assert_eq!(form["client_secret"], "canary~app+secret");
        assert_eq!(form["scope"], "https://vault.azure.net/.default");
    }

    #[tokio::test]
    async fn failures_are_slugs() {
        for (status, want) in [
            (400, "auth"),
            (401, "auth"),
            (429, "rate_limited"),
            (503, "transient"),
        ] {
            let login = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&login)
                .await;
            let got = sign_in(&http(), &azure(&login.uri()), &app(TENANT), true).await;
            assert_eq!(got.err(), Some(want), "{status}");
        }
        let m = azure("http://login.test");
        assert_eq!(
            sign_in(&http(), &m, &app(TENANT), false).await.err(),
            Some("egress_denied"),
            "the secret never goes over plain http"
        );
    }

    #[test]
    fn a_field_cannot_move_the_token_url() {
        let m = azure("https://login.microsoftonline.com");
        let method = m
            .auth
            .iter()
            .find(|a| a.method == AuthMode::Oauth2ClientCredentials)
            .unwrap();
        for tenant in ["evil.test/x", "@evil.test", "..%2f", "a?b#c"] {
            let url = token_url(method, &app(tenant)).unwrap();
            assert_eq!(
                url.host_str(),
                Some("login.microsoftonline.com"),
                "{tenant}"
            );
            assert!(url.path().ends_with("/oauth2/v2.0/token"), "{tenant}");
        }
    }
}
