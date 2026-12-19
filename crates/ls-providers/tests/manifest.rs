//! Manifest checks: what a manifest may and may not say.

use ls_providers::manifest::Manifest;

const OK: &str = r#"
id = "acme-hosting"
name = "Acme Hosting"
category = "hosting"
egress = ["api.acme.example"]
base_url = "https://api.acme.example"
scope = { fields = [{ name = "project", label = "Project" }] }

[capabilities]
sync_out = true
write_only = true

[[auth]]
method = "api-key"
fields = [{ name = "token", label = "API token", secret = true }]
headers = { Authorization = "Bearer {{auth.token}}" }

[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/v1/{{scope.project}}/env" }
items = "$.envs[*]"
key = "$.key"

[ops.put]
request = { method = "PUT", path = "/v1/{{scope.project}}/env/{{key}}", body = { value = "{{value}}" } }
"#;

fn with(from: &str, to: &str) -> String {
    assert!(OK.contains(from), "fixture has {from:?}");
    OK.replacen(from, to, 1)
}

#[test]
fn a_good_manifest_parses() {
    let m = Manifest::parse(OK).unwrap();
    assert_eq!(m.id, "acme-hosting");
    assert!(m.capabilities.write_only);
}

#[test]
fn rejects_what_would_leak_or_escape() {
    let cases = [
        (
            "value in a URL",
            with("/env/{{key}}\"", "/env/{{key}}/{{value}}\""),
        ),
        (
            "credential in a URL",
            with(
                "/v1/{{scope.project}}/env\"",
                "/v1/{{scope.project}}/env?t={{auth.token}}\"",
            ),
        ),
        (
            "value in a header",
            with("Bearer {{auth.token}}", "{{value}}"),
        ),
        (
            "host outside egress",
            with(
                "base_url = \"https://api.acme.example\"",
                "base_url = \"https://evil.example\"",
            ),
        ),
        (
            "plain http",
            with(
                "base_url = \"https://api.acme.example\"",
                "base_url = \"http://api.acme.example\"",
            ),
        ),
        (
            "write-only that reads",
            with("key = \"$.key\"", "key = \"$.key\"\nvalue = \"$.value\""),
        ),
        (
            "unknown placeholder",
            with("{{scope.project}}/env\"", "{{scope.nope}}/env\""),
        ),
        (
            "unknown field",
            with(
                "category = \"hosting\"",
                "category = \"hosting\"\nscript = \"rm -rf\"",
            ),
        ),
        (
            "bad id",
            with("id = \"acme-hosting\"", "id = \"Acme Hosting\""),
        ),
        (
            "secret config",
            with(
                "scope = {",
                "config = [{ name = \"region\", label = \"R\", secret = true }]\nscope = {",
            ),
        ),
        (
            "delete without op",
            with("write_only = true", "write_only = true\ndelete = true"),
        ),
        ("sync without put", with("[ops.put]", "[ops.other]")),
        (
            "bad method",
            with("method = \"PUT\"", "method = \"CONNECT\""),
        ),
        (
            "bad jsonpath",
            with("items = \"$.envs[*]\"", "items = \"$.envs[\""),
        ),
        (
            "no auth",
            with(
                "[[auth]]\nmethod = \"api-key\"",
                "[[ignored]]\nmethod = \"api-key\"",
            ),
        ),
        (
            "oauth without urls",
            with("method = \"api-key\"", "method = \"oauth2\""),
        ),
        (
            "egress not a host",
            with(
                "egress = [\"api.acme.example\"]",
                "egress = [\"https://api.acme.example/x\"]",
            ),
        ),
    ];
    for (what, src) in cases {
        assert!(Manifest::parse(&src).is_err(), "{what} must be rejected");
    }
}

#[test]
fn native_adapters_carry_no_ops() {
    let native = r#"
id = "native-x"
name = "Native"
category = "cloud"
egress = ["*.amazonaws.com"]
adapter = "native"
[capabilities]
import = true
sync_out = true
delete = true
[[auth]]
method = "aws-role"
fields = [{ name = "role_arn", label = "Role ARN" }]
"#;
    Manifest::parse(native).unwrap();
    let with_ops = format!(
        "{native}\n[ops.check]\nrequest = {{ path = \"/me\" }}\n[ops.list]\nrequest = {{ path = \"/\" }}\nitems = \"$\"\nkey = \"$\"\n"
    );
    assert!(Manifest::parse(&with_ops).is_err());
}

#[test]
fn egress_wildcards_and_config_hosts() {
    use ls_providers::manifest::host_allowed;
    let e = vec![
        "*.vault.azure.net".to_owned(),
        "api.x.example".to_owned(),
        "config:instance_url".to_owned(),
    ];
    assert!(host_allowed(&e, "myvault.vault.azure.net", &[]));
    assert!(!host_allowed(&e, "vault.azure.net", &[]));
    assert!(!host_allowed(&e, "evilvault.azure.net", &[]));
    assert!(host_allowed(&e, "API.X.EXAMPLE", &[]));
    assert!(host_allowed(
        &e,
        "git.corp",
        &[("instance_url".into(), "git.corp".into())]
    ));
    assert!(!host_allowed(
        &e,
        "git.corp",
        &[("other".into(), "git.corp".into())]
    ));
}

#[test]
fn a_request_by_id_needs_the_listing_to_give_ids() {
    let by_id = with(
        "[ops.put]",
        "[ops.get]\nrequest = { path = \"/v1/{{scope.project}}/env\", query = { id = \"{{remote_id}}\" } }\nvalue = \"$.value\"\n\n[ops.put]",
    )
    .replace("write_only = true", "reference = true");
    let err = Manifest::parse(&by_id).unwrap_err();
    assert!(err.0.contains("remote_id"), "{}", err.0);
    let with_ids = by_id.replace("key = \"$.key\"", "key = \"$.key\"\nremote_id = \"$.id\"");
    let m = Manifest::parse(&with_ids).unwrap();
    assert!(m.ops.unwrap().get.unwrap().request.uses_remote_id());
}

#[test]
fn every_http_manifest_checks_its_connection_with_settings_and_sign_in_only() {
    let missing = with("[ops.check]\nrequest = { path = \"/me\" }\n\n", "");
    let err = Manifest::parse(&missing).unwrap_err().to_string();
    assert!(err.contains("ops.check"), "{err}");
    for (what, from, to) in [
        ("a key", "path = \"/me\"", "path = \"/me/{{key}}\""),
        (
            "a value",
            "path = \"/me\"",
            "path = \"/me\", body = { v = \"{{value}}\" }",
        ),
        (
            "a credential in a URL",
            "path = \"/me\"",
            "path = \"/me?t={{auth.token}}\"",
        ),
    ] {
        assert!(
            Manifest::parse(&with(from, to)).is_err(),
            "a check naming {what} is refused"
        );
    }
    // A check may look at the sync's target (a repository-scoped token), and says so.
    let targeted =
        Manifest::parse(&with("path = \"/me\"", "path = \"/v1/{{scope.project}}\"")).unwrap();
    assert_eq!(
        targeted
            .check_scope_fields()
            .into_iter()
            .collect::<Vec<_>>(),
        ["project"]
    );
    assert!(Manifest::parse(OK).unwrap().check_scope_fields().is_empty());
}
