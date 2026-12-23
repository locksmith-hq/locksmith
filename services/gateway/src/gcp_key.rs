//! The `gcp-service-account-key` sign-in of a sync to Google Cloud: the connection keeps a service account's key file.
//! For each run the gateway signs a request with the key and trades it at Google's token endpoint for an access token
//! (RFC 7523, https://developers.google.com/identity/protocols/oauth2/service-account#httprest), and the adapter gets
//! only that token. The key file's own `token_uri` is not used: a file that names another address would send a signed
//! request there.

use ls_providers::AuthContext;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::oauth_broker::token_request;

/// The sign-in's method and field, as the manifest names them.
pub const METHOD: &str = "gcp-service-account-key";
const FIELD: &str = "service_account_key";
/// Google's token endpoint, also the audience a request is signed for.
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// What the tokens may do: anything the account itself may.
pub(crate) const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Where Google's sign-in calls go. Tests point it at a fake.
#[derive(Clone)]
pub struct GoogleEndpoints {
    pub token_url: String,
    /// The Security Token Service: another cloud's identity for a Google one.
    pub sts_url: String,
    /// The IAM Credentials API's origin: tokens of another service account.
    pub iam_credentials: String,
    /// The metadata server's origin, by address: its name resolves to a private one, which the client refuses.
    pub metadata: String,
}

impl Default for GoogleEndpoints {
    fn default() -> Self {
        Self {
            token_url: TOKEN_URL.to_owned(),
            sts_url: "https://sts.googleapis.com/v1/token".to_owned(),
            iam_credentials: "https://iamcredentials.googleapis.com".to_owned(),
            metadata: "http://169.254.169.254".to_owned(),
        }
    }
}

#[derive(Deserialize)]
struct KeyFile {
    #[serde(rename = "type")]
    kind: String,
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: String,
}

/// The signed request for a token: valid ten minutes, for Google's token endpoint only. The key file's text is never
/// repeated in an error.
fn assertion(key_file: &str, now: i64) -> Result<Zeroizing<String>, &'static str> {
    let k: KeyFile = serde_json::from_str(key_file).map_err(|_| "invalid")?;
    let pem = Zeroizing::new(k.private_key);
    if k.kind != "service_account" || k.client_email.is_empty() {
        return Err("invalid");
    }
    let mut header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    if !k.private_key_id.is_empty() {
        header["kid"] = k.private_key_id.into();
    }
    let claims = serde_json::json!({
        "iss": k.client_email,
        "scope": SCOPE,
        "aud": TOKEN_URL,
        "iat": now - 60,
        "exp": now + 540,
    });
    ls_proxy::rs256::sign(&pem, &header.to_string(), &claims.to_string()).map_err(|_| "invalid")
}

/// Trades a key file for an access token. A key Google refuses (deleted, or of a disabled service account) is `auth`;
/// a text that is not a key file is `invalid`.
pub(crate) async fn token(
    http: &reqwest::Client,
    google: &GoogleEndpoints,
    key_file: &str,
    now: i64,
) -> Result<Zeroizing<String>, &'static str> {
    let assertion = assertion(key_file, now)?;
    let form = [("grant_type", JWT_BEARER), ("assertion", &assertion)];
    let set = token_request(http, &google.token_url, None, &form, None).await?;
    Ok(set.into_access_token())
}

/// Trades the connection's key file for a sign-in with one `token` field.
pub async fn sign_in(
    http: &reqwest::Client,
    google: &GoogleEndpoints,
    key: &AuthContext,
    now: i64,
) -> Result<AuthContext, &'static str> {
    let token = token(http, google, key.get(FIELD).ok_or("auth")?, now).await?;
    Ok(AuthContext::new(METHOD).with("token", token))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// A fresh 2048-bit RSA key (PKCS#8 PEM), as in a key file.
    fn rsa_key() -> String {
        let out = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    fn key(file: &serde_json::Value) -> AuthContext {
        AuthContext::new(METHOD).with(FIELD, Zeroizing::new(file.to_string()))
    }

    fn http() -> reqwest::Client {
        crate::http_client::build(Duration::from_secs(5), Duration::from_secs(10), None).unwrap()
    }

    fn at(google: &MockServer) -> GoogleEndpoints {
        GoogleEndpoints {
            token_url: format!("{}/token", google.uri()),
            ..GoogleEndpoints::default()
        }
    }

    #[tokio::test]
    async fn a_key_file_is_traded_for_a_token_at_google_whatever_address_it_names() {
        let google = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "short-lived", "expires_in": 3599, "token_type": "Bearer"
            })))
            .expect(1)
            .mount(&google)
            .await;
        let elsewhere = MockServer::start().await;
        let file = serde_json::json!({
            "type": "service_account",
            "project_id": "acme-production",
            "private_key_id": "kid-1",
            "private_key": rsa_key(),
            "client_email": "sync@acme-production.iam.gserviceaccount.com",
            "token_uri": format!("{}/token", elsewhere.uri()),
        });
        let auth = sign_in(&http(), &at(&google), &key(&file), 1_800_000_000)
            .await
            .unwrap();
        assert_eq!(auth.get("token"), Some("short-lived"));
        assert_eq!(auth.get(FIELD), None, "the adapter gets the token only");
        assert!(elsewhere.received_requests().await.unwrap().is_empty());

        let sent = &google.received_requests().await.unwrap()[0];
        let form: HashMap<String, String> = url::form_urlencoded::parse(&sent.body)
            .into_owned()
            .collect();
        assert_eq!(form["grant_type"], JWT_BEARER);
        let part = |i: usize| -> serde_json::Value {
            let text = form["assertion"].split('.').nth(i).unwrap();
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(text).unwrap()).unwrap()
        };
        assert_eq!(
            part(0),
            serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "kid-1"})
        );
        assert_eq!(
            part(1),
            serde_json::json!({
                "iss": "sync@acme-production.iam.gserviceaccount.com",
                "scope": SCOPE,
                "aud": "https://oauth2.googleapis.com/token",
                "iat": 1_799_999_940_i64,
                "exp": 1_800_000_540_i64,
            })
        );
    }

    #[tokio::test]
    async fn a_refused_key_is_auth_and_a_text_that_is_no_key_file_is_invalid() {
        let google = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"error": "invalid_grant"})),
            )
            .mount(&google)
            .await;
        let mut file = serde_json::json!({
            "type": "service_account",
            "private_key": rsa_key(),
            "client_email": "sync@acme-production.iam.gserviceaccount.com",
        });
        let run = async |f: &serde_json::Value| {
            sign_in(&http(), &at(&google), &key(f), 1_800_000_000)
                .await
                .err()
        };
        assert_eq!(run(&file).await, Some("auth"));
        file["private_key"] = "not a key".into();
        assert_eq!(run(&file).await, Some("invalid"));
        assert_eq!(run(&serde_json::json!("text")).await, Some("invalid"));
        assert_eq!(
            run(&serde_json::json!({"type": "authorized_user", "client_email": "a", "private_key": "b"}))
                .await,
            Some("invalid")
        );
    }
}
