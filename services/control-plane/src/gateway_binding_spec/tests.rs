use serde_json::json;

use super::*;

const SECRET: &str = "22222222-2222-4222-8222-222222222222";

fn check(kind: BindingKind, spec: Value) -> Result<Value, String> {
    let Value::Object(map) = spec else {
        panic!("a spec is an object")
    };
    parse(kind, map)
        .map(|s| s.json)
        .map_err(|e| e.detail.unwrap_or_default())
}

fn http(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let mut spec = json!({
        "secret_id": SECRET, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    change(&mut spec);
    check(BindingKind::Http, spec)
}

#[test]
fn a_relay_binding_is_kept_as_sent_with_a_lowercase_secret_id() {
    let upper = SECRET.replace('2', "A");
    let got = http(|s| s["secret_id"] = json!(upper)).unwrap();
    assert_eq!(got["secret_id"], upper.to_lowercase());
    assert_eq!(got["origin"], "https://api.example.com");
    assert!(http(|s| s["origin"] = json!("https://api.example.com:8443")).is_ok());
}

#[test]
fn an_origin_is_https_with_no_path_credentials_query_or_wildcard() {
    for bad in [
        "http://api.example.com",
        "https://api.example.com/v1",
        "https://user:pw@api.example.com",
        "https://api.example.com?x=1",
        "https://api.example.com#top",
        "https://*.example.com",
        "api.example.com",
        "",
    ] {
        let e = http(|s| s["origin"] = json!(bad)).unwrap_err();
        assert_eq!(
            e, "`spec.origin` must be an https origin with no path",
            "{bad}"
        );
    }
}

fn relay(spec: Value) -> Result<Spec, String> {
    let Value::Object(map) = spec else {
        panic!("a spec is an object")
    };
    parse(BindingKind::Http, map).map_err(|e| e.detail.unwrap_or_default())
}

const USER: &str = "33333333-3333-4333-8333-333333333333";

#[test]
fn auth_types_combine_secrets_as_people_saved_them() {
    let o = "https://api.example.com";
    // JIRA_USER + JIRA_TOKEN, saved apart.
    let basic = relay(json!({
        "secret_id": SECRET, "origin": o, "auth": "basic",
        "username": { "secret_id": USER },
    }))
    .unwrap();
    assert_eq!(basic.others, vec![USER.parse::<Uuid>().unwrap()]);
    assert_eq!(basic.json["auth"], "basic");
    assert!(basic.json.get("header").is_none());
    // One secret saved as user:token.
    let split = relay(json!({
        "secret_id": SECRET, "origin": o, "auth": "basic", "field": "pass",
        "username": { "secret_id": SECRET, "field": "user" },
    }))
    .unwrap();
    assert!(split.others.is_empty());
    // A typed username.
    assert!(relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "basic", "username": { "value": "bot@acme.com" },
        }))
        .is_ok());
    assert!(
        relay(json!({ "secret_id": SECRET, "origin": o, "auth": "query", "param": "api_key" }))
            .is_ok()
    );
    assert!(relay(json!({
            "secret_id": SECRET, "origin": o, "auth": "oauth_client",
            "client_id": { "value": "abc" }, "token_url": "https://auth.example.com/oauth/token", "scope": "read",
        }))
        .is_ok());
    // A header binding is stored exactly as before.
    let plain = http(|_| {}).unwrap();
    assert!(plain.get("auth").is_none());
}

#[test]
fn each_auth_type_needs_its_fields_and_refuses_the_others() {
    let o = "https://api.example.com";
    let err = |spec: Value| relay(spec).err().unwrap_or_default();
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic" })).contains("spec.username")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "value": "u", "secret_id": USER } }))
        .contains("either a value or a secret_id")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "value": "u" }, "header": "X-Key" }))
        .contains("spec.header")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "query", "param": "a b" }))
            .contains("spec.param")
    );
    assert!(
        err(
            json!({ "secret_id": SECRET, "origin": o, "auth": "oauth_client",
                "client_id": { "value": "c" }, "token_url": "http://auth.example.com/t" })
        )
        .contains("spec.token_url")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o,
                "header": "A", "template": "{secret}", "param": "k" }))
        .contains("spec.param")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "basic",
                "username": { "secret_id": "nope" } }))
        .contains("spec.username.secret_id")
    );
    assert!(
        err(json!({ "secret_id": SECRET, "origin": o, "auth": "digest" }))
            .contains("fields of a http")
    );
}

#[test]
fn a_header_and_a_template_follow_the_gateways_rules() {
    for bad in ["", "X Header", "X_Header", &"h".repeat(65)] {
        assert!(http(|s| s["header"] = json!(bad)).is_err(), "{bad}");
    }
    for bad in [
        "Bearer",
        "{secret} {secret}",
        "Bearer {secret}\n",
        "",
        &format!("{}{{secret}}", "x".repeat(512)),
    ] {
        assert!(http(|s| s["template"] = json!(bad)).is_err(), "{bad:?}");
    }
    assert!(http(|s| s["template"] = json!("{secret}")).is_ok());
}

#[test]
fn an_unknown_missing_or_mistyped_field_names_the_kind_and_nothing_sent() {
    let wrong = "`spec` does not have the fields of a http binding";
    assert_eq!(
        http(|s| s["extra"] = json!("canary-value")).unwrap_err(),
        wrong
    );
    assert_eq!(http(|s| s["header"] = json!(7)).unwrap_err(), wrong);
    let no_origin = json!({ "secret_id": SECRET, "header": "A", "template": "{secret}" });
    assert_eq!(check(BindingKind::Http, no_origin).unwrap_err(), wrong);
    let e = http(|s| s["secret_id"] = json!("canary-value")).unwrap_err();
    assert_eq!(e, "`spec.secret_id` must be a UUID");
    // The simple form of a UUID is not the hyphenated one.
    assert!(http(|s| s["secret_id"] = json!(SECRET.replace('-', ""))).is_err());
}

fn git(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let mut spec = json!({
        "secret_id": SECRET, "host": "github.com", "repo_prefix": "acme/app",
        "services": ["fetch", "push"],
    });
    change(&mut spec);
    check(BindingKind::Git, spec)
}

#[test]
fn a_git_binding_names_a_host_an_owner_or_repo_and_services_once() {
    let got = git(|_| {}).unwrap();
    assert!(got.get("port").is_none() && got.get("version").is_none());
    assert!(git(|s| s["repo_prefix"] = json!("acme")).is_ok());
    assert_eq!(git(|s| s["port"] = json!(8443)).unwrap()["port"], 8443);
    for (field, bad) in [
        ("host", json!("GitHub.com")),
        ("host", json!("")),
        ("repo_prefix", json!("acme/app/extra")),
        ("repo_prefix", json!("acme/..")),
        ("repo_prefix", json!("")),
        ("services", json!([])),
        ("services", json!(["fetch", "fetch"])),
        ("services", json!(["clone"])),
        ("port", json!(0)),
        ("port", json!(70000)),
        ("version", json!(0)),
        ("plain_http", json!(true)),
    ] {
        assert!(git(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
    }
}

fn aws(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let mut spec = json!({
        "secret_id": SECRET, "role_arn": "arn:aws:iam::123456789012:role/deploy",
        "region": "eu-west-1",
    });
    change(&mut spec);
    check(BindingKind::Aws, spec)
}

#[test]
fn an_ssh_binding_names_one_server_one_user_and_two_public_keys() {
    const ED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
    let spec = json!({
        "secret_id": SECRET, "host": "web-1.example.com", "user": "deploy",
        "host_key": format!("{ED} root@web-1"), "public_key": format!("  {ED} agent"),
    });
    // Comments go, and the port is said.
    assert_eq!(
        check(BindingKind::Ssh, spec.clone()).unwrap(),
        json!({
            "secret_id": SECRET, "host": "web-1.example.com", "port": 22, "user": "deploy",
            "host_key": ED, "public_key": ED,
        })
    );
    let ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBA";
    for (field, bad) in [
        ("secret_id", json!("x")),
        ("host", json!("")),
        ("host", json!("-oProxyCommand=id")),
        ("host", json!("web 1")),
        ("host", json!("web/1")),
        ("port", json!(0)),
        ("user", json!("")),
        ("user", json!("-l")),
        ("user", json!("a b")),
        ("user", json!("a".repeat(65))),
        ("host_key", json!("web-1")),
        ("host_key", json!(ecdsa)),
        ("public_key", json!("ssh-rsa AAAA")),
    ] {
        let mut s = spec.clone();
        s[field] = bad.clone();
        let e = check(BindingKind::Ssh, s).unwrap_err();
        assert!(
            e.starts_with(&format!("`spec.{field}`")),
            "{field} {bad}: {e}"
        );
    }
    for (field, not) in [("port", json!(70_000)), ("password", json!("x"))] {
        let mut s = spec.clone();
        s[field] = not;
        assert!(check(BindingKind::Ssh, s).is_err(), "{field}");
    }
}

#[test]
fn a_google_binding_names_a_provider_by_project_number_and_nothing_locksmith_fills_in() {
    let good = json!({
        "secret_id": SECRET,
        "provider": "projects/123/locations/global/workloadIdentityPools/agents/providers/locksmith",
        "service_account": "reports@acme-prod.iam.gserviceaccount.com",
    });
    assert_eq!(check(BindingKind::Gcp, good.clone()).unwrap(), good);
    let with = |field: &str, v: &str| {
        let mut spec = good.clone();
        spec[field] = v.into();
        check(BindingKind::Gcp, spec).unwrap_err()
    };
    for provider in [
        "projects/acme/locations/global/workloadIdentityPools/agents/providers/locksmith",
        "projects/123/locations/global/workloadIdentityPools/a?b/providers/locksmith",
        "projects/123",
    ] {
        assert!(with("provider", provider).starts_with("`spec.provider`"));
    }
    for account in ["me@example.com", "a/b@p.iam.gserviceaccount.com", ""] {
        assert!(with("service_account", account).starts_with("`spec.service_account`"));
    }
    let mut handed_out = good.clone();
    handed_out["vend"] = json!(true);
    assert_eq!(
        check(BindingKind::Gcp, handed_out.clone()).unwrap(),
        handed_out
    );
    handed_out
        .as_object_mut()
        .unwrap()
        .remove("service_account");
    assert!(
        check(BindingKind::Gcp, handed_out)
            .unwrap_err()
            .starts_with("`spec.vend`")
    );
    // The token's subject and issuer are the control plane's to say.
    for field in ["subject", "workspace"] {
        assert!(with(field, "sec_other").contains("does not have the fields of a gcp binding"));
    }
}

#[test]
fn an_aws_binding_names_a_role_a_region_and_bounded_options() {
    assert!(aws(|_| {}).is_ok());
    assert!(aws(|s| s["role_arn"] = json!("arn:aws-us-gov:iam::123456789012:role/a/b")).is_ok());
    let full = aws(|s| {
        s["external_id"] = json!("ext-1");
        s["vend"] = json!(true);
        s["max_duration_secs"] = json!(900);
        s["version"] = json!(3);
    });
    assert_eq!(full.unwrap()["max_duration_secs"], 900);
    for (field, bad) in [
        ("role_arn", json!("arn:aws:iam::12345:role/deploy")),
        ("role_arn", json!("arn:aws:iam::123456789012:user/deploy")),
        ("role_arn", json!("arn:aws:iam::123456789012:role/")),
        ("role_arn", json!("arn:aws:iam::123456789012:role/a b")),
        ("region", json!("euwest1")),
        ("region", json!("EU-west-1")),
        ("region", json!("eu--west")),
        ("external_id", json!("x")),
        ("external_id", json!("a\u{7}b")),
        ("max_duration_secs", json!(899)),
        ("max_duration_secs", json!(3601)),
    ] {
        assert!(aws(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
    }
}

fn mcp(change: impl FnOnce(&mut Value)) -> Result<Value, String> {
    let mut spec = json!({
        "url": "https://mcp.example.com/v1/mcp", "secret_id": SECRET,
        "header": "Authorization", "template": "Bearer {secret}",
    });
    change(&mut spec);
    check(BindingKind::Mcp, spec)
}

#[test]
fn an_mcp_upstream_is_an_https_url_with_tool_rules() {
    assert!(mcp(|_| {}).is_ok());
    let ruled = mcp(|s| {
        s["default"] = json!("hide");
        s["tools"] = json!({ "search.docs": "allow", "delete_all": "deny" });
    });
    assert_eq!(ruled.unwrap()["tools"]["delete_all"], "deny");
    for (field, bad) in [
        ("url", json!("http://mcp.example.com/mcp")),
        ("url", json!("https://mcp.example.com/mcp?token=x")),
        ("url", json!("https://u:p@mcp.example.com/mcp")),
        ("default", json!("maybe")),
        ("tools", json!({ "bad name": "allow" })),
        ("tools", json!({ "ok": "maybe" })),
    ] {
        assert!(mcp(|s| s[field] = bad.clone()).is_err(), "{field} {bad}");
    }
    let many: Map<String, Value> = (0..501)
        .map(|i| (format!("t{i}"), json!("allow")))
        .collect();
    assert!(mcp(|s| s["tools"] = Value::Object(many)).is_err());
}

#[test]
fn a_name_is_a_short_lowercase_slug() {
    for ok in ["a", "github", "my-api-2", &"a".repeat(32)] {
        assert!(name(ok).is_ok(), "{ok}");
    }
    for bad in ["", "-a", "A", "a_b", "a.b", &"a".repeat(33)] {
        assert!(name(bad).is_err(), "{bad}");
    }
}
