//! `smith server` with an API key from the environment, through the real binary: no sign-in and no keystore. The
//! Locksmith server is a wiremock.

mod common;

use std::process::Output;

use common::Home;
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "lsuk_not_a_real_key";

fn smith(home: &Home, server: Option<&str>, args: &[&str]) -> Output {
    let mut c = home.cmd(args);
    c.env("LOCKSMITH_API_KEY", KEY)
        .env_remove("LOCKSMITH_CONTROL_PLANE_URL");
    if let Some(s) = server {
        c.env("LOCKSMITH_CONTROL_PLANE_URL", s);
    }
    c.output().unwrap()
}

/// What smith said, which never has the key in it.
fn said(out: &Output) -> String {
    let all = [&out.stdout[..], &out.stderr[..]].concat();
    let all = String::from_utf8(all).unwrap();
    assert!(!all.contains(KEY), "{all}");
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_lists_the_projects_of_its_workspace() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/projects"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "items": [{ "id": "prj_1", "name": "shop" }] })),
        )
        .mount(&s)
        .await;
    let home = Home::new();
    let out = smith(&home, Some(&s.uri()), &["--json", "server", "projects"]);
    let text = said(&out);
    assert!(out.status.success(), "{text}");
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["projects"][0]["name"], "shop");
    // The key names the workspace: smith neither asks for the list of them nor sends one.
    let asked = s.received_requests().await.unwrap();
    assert_eq!(asked.len(), 1);
    assert!(!asked[0].headers.contains_key("x-locksmith-org"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_ended_says_so_and_not_to_sign_in() {
    let s = MockServer::start().await;
    Mock::given(path("/v1/projects"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&s)
        .await;
    let out = smith(&Home::new(), Some(&s.uri()), &["server", "projects"]);
    let text = said(&out);
    assert!(!out.status.success());
    assert!(
        text.contains("did not accept LOCKSMITH_API_KEY") && !text.contains("smith login"),
        "{text}"
    );
}

#[test]
fn a_key_needs_a_safe_address_and_takes_no_workspace() {
    let home = Home::new();
    let https = Some("https://locksmith.example.com");
    for (server, args, want) in [
        (
            None,
            &["server", "projects"][..],
            "LOCKSMITH_CONTROL_PLANE_URL",
        ),
        (
            Some("http://locksmith.example.com"),
            &["server", "projects"],
            "https",
        ),
        (https, &["server", "projects", "--org", "org_a"], "--org"),
    ] {
        let out = smith(&home, server, args);
        let text = said(&out);
        assert!(!out.status.success(), "{args:?}");
        assert!(text.contains(want), "{text}");
    }
}
