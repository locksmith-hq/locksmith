//! Each built-in manifest against a stateful fake of its provider's API, written from the provider's own public API
//! documentation (linked in each module). A fake answers only requests with the documented shape (path, method,
//! auth header, query and body fields) and refuses anything else the way the provider documents, so a passing test
//! shows the manifest sends what the real API expects and reads what it answers. GitLab's fake is in `builtin.rs`.

mod aws;
mod azure;
mod bitbucket;
mod check;
mod circleci;
mod cloudflare_workers;
mod databricks;
mod gcp;
mod github;
mod netlify;
mod options;
mod render;
mod supabase;
mod terraform_cloud;
mod vercel;

use std::sync::Arc;

use ls_providers::manifest::Manifest;
use ls_providers::{AuthContext, HttpProvider, registry};
use serde_json::Value;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond};
use zeroize::Zeroizing;

/// The credential every fake accepts. Anything else is refused.
pub const TOKEN: &str = "t0ken-for-tests";
/// The config field that points a manifest with a fixed `base_url` at its fake.
pub const FAKE_URL: &str = "fake_url";

/// A built-in manifest pointed at a fake: a fixed `base_url` keeps its path and swaps its host for the connection
/// config `fake_url`, which becomes the only egress host. Nothing else in the manifest changes.
pub fn manifest_at_fake(id: &str) -> Arc<Manifest> {
    let m = registry::find(id).expect("built-in manifest");
    let base = m.base_url.clone().expect("http manifest");
    if base.contains("{{") {
        return m;
    }
    let src = registry::BUILTIN
        .iter()
        .find(|(i, _)| *i == id)
        .expect("listed")
        .1;
    let rest = base.strip_prefix("https://").expect("https base_url");
    let path = rest.find('/').map_or("", |i| &rest[i..]);
    let egress = regex::Regex::new(r"(?m)^egress = .*$").unwrap();
    assert!(egress.is_match(src), "{id}: one egress line");
    let src = egress
        .replace(src, format!("egress = [\"config:{FAKE_URL}\"]"))
        .replace(
            &format!("base_url = \"{base}\""),
            &format!("base_url = \"{{{{config.{FAKE_URL}}}}}{path}\""),
        );
    let src = format!("{src}\n[[config]]\nname = \"{FAKE_URL}\"\nlabel = \"Fake API\"\n");
    let fake = Manifest::parse(&src).expect("rewritten manifest parses");
    assert_eq!(fake.id, m.id);
    assert_eq!(
        format!("{:?}", fake.ops),
        format!("{:?}", m.ops),
        "{id}: only the host changed"
    );
    Arc::new(fake)
}

/// An adapter for the built-in manifest `id`, pointed at a fake, holding `token` in the auth field `field`.
pub fn provider_with(id: &str, field: &str, token: &str) -> HttpProvider {
    let client = ls_http::builder().unwrap().build().unwrap();
    HttpProvider::new(
        manifest_at_fake(id),
        client,
        AuthContext::new("api-key").with(field, Zeroizing::new(token.to_owned())),
    )
    .unwrap()
    .allow_http_for_tests()
}

/// An adapter holding the token the fakes accept.
pub fn provider(id: &str, field: &str) -> HttpProvider {
    provider_with(id, field, TOKEN)
}

/// A mock server that sends every request to `fake`.
pub async fn serve(fake: impl Respond + 'static) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(fake).mount(&server).await;
    server
}

/// A request header as text.
pub fn header<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.to_str().ok())
}

/// `Authorization: Bearer <TOKEN>`.
pub fn bearer_ok(req: &Request) -> bool {
    header(req, "authorization") == Some(format!("Bearer {TOKEN}").as_str())
}

/// A query parameter (decoded).
pub fn query(req: &Request, name: &str) -> Option<String> {
    req.url
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// The JSON body, when there is one and it parses.
pub fn json_body(req: &Request) -> Option<Value> {
    serde_json::from_slice(&req.body).ok()
}

/// Whether the request says its body is JSON (`application/json`, maybe with parameters).
pub fn is_json(req: &Request) -> bool {
    header(req, "content-type").is_some_and(|c| c.split(';').next() == Some("application/json"))
}

/// The path's segments after `prefix`, still percent-encoded as sent. `None` when the path does not start there.
pub fn segments<'a>(req: &'a Request, prefix: &str) -> Option<Vec<&'a str>> {
    let rest = req.url.path().strip_prefix(prefix)?;
    if rest.is_empty() {
        return Some(Vec::new());
    }
    Some(rest.strip_prefix('/')?.split('/').collect())
}

/// Decode one percent-encoded path segment.
pub fn decode(seg: &str) -> String {
    percent_encoding::percent_decode_str(seg)
        .decode_utf8()
        .unwrap()
        .into_owned()
}

/// A string field of a JSON object.
pub fn text<'a>(v: &'a Value, field: &str) -> Option<&'a str> {
    v.get(field).and_then(Value::as_str)
}

/// Answer the next request with `status` (and a `Retry-After` when given), ahead of the fake.
pub async fn fail_once(server: &MockServer, status: u16, retry_after: Option<&str>) {
    let mut t = wiremock::ResponseTemplate::new(status);
    if let Some(r) = retry_after {
        t = t.insert_header("retry-after", r);
    }
    Mock::given(any())
        .respond_with(t)
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server)
        .await;
}

/// The error of a call that must fail (an `Ok` holds values, which have no `Debug`).
pub fn err<T>(r: Result<T, ls_providers::ProviderError>) -> ls_providers::ProviderError {
    match r {
        Err(e) => e,
        Ok(_) => panic!("expected an error"),
    }
}
