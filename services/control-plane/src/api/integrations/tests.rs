use super::*;

#[test]
fn a_sync_target_is_the_provider_host_with_the_instance_filled_in() {
    let host = |p: &str, cfg: &[(&str, &str)]| {
        let cfg = cfg
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        target_host(p, &cfg).map(|h| h.as_str().to_owned())
    };
    assert_eq!(host("vercel", &[]).as_deref(), Some("api.vercel.com"));
    assert_eq!(host("gitlab", &[]).as_deref(), Some("gitlab.com"));
    assert_eq!(
        host("gitlab", &[("instance_url", "https://git.corp.example/")]).as_deref(),
        Some("git.corp.example")
    );
    assert_eq!(host("no-such-provider", &[]), None);
}

#[test]
fn automatic_retries_wait_longer_each_time() {
    let waits: Vec<f64> = (1..MAX_AUTO_ATTEMPTS).map(retry_after_secs).collect();
    assert_eq!(waits, [30.0, 60.0, 120.0, 240.0, 480.0]);
    assert!(passing("transient") && passing("rate_limited") && passing("gateway_unavailable"));
    assert!(!passing("auth") && !passing("not_found") && !passing("invalid"));
}

const MANIFEST: &str = r#"
id = "demo"
name = "Demo"
category = "hosting"
egress = ["api.demo.test"]
base_url = "https://api.demo.test"

[capabilities]
sync_out = true
delete = true
write_only = true
granularity = ["per-key", "json-blob"]

[[auth]]
method = "api-key"
fields = [
  { name = "token", label = "Token", secret = true },
  { name = "team", label = "Team", required = false, pattern = "[a-z]+" },
]
headers = { Authorization = "Bearer {{auth.token}}" }

[[config]]
name = "region"
label = "Region"
enum = ["eu", "us"]
default = "eu"

[scope]
fields = [{ name = "app", label = "App" }]

[ops.put]
request = { method = "PUT", path = "/apps/{{scope.app}}/env/{{key}}", body = { value = "{{value}}" } }

[ops.check]
request = { path = "/me" }

[ops.list]
request = { path = "/apps/{{scope.app}}/env" }
items = "$.items[*]"
key = "$.name"

[ops.delete]
request = { method = "DELETE", path = "/apps/{{scope.app}}/env/{{key}}" }
"#;

fn m() -> Manifest {
    Manifest::parse(MANIFEST).unwrap()
}

fn secret(id: u128) -> CredentialRef {
    CredentialRef {
        secret_id: Some(Uuid::from_u128(id)),
        credential_ref: None,
        text: None,
    }
}

fn typed(r: &str) -> CredentialRef {
    CredentialRef {
        secret_id: None,
        credential_ref: Some(r.to_owned()),
        text: None,
    }
}

#[test]
fn a_secret_field_takes_a_token_sealed_in_the_browser() {
    let m = m();
    let r = crate::public_id::to_ref(Uuid::from_u128(7));
    let ok = BTreeMap::from([("token".to_owned(), typed(&r))]);
    let out = check_credentials(&m, "api-key", &ok).unwrap();
    assert_eq!(out["token"].credential_ref.as_deref(), Some(r.as_str()));
    // Not a 16-byte ref, the nil id, or both kinds at once.
    for bad in ["nope", &crate::public_id::to_ref(Uuid::nil())] {
        let given = BTreeMap::from([("token".to_owned(), typed(bad))]);
        assert!(check_credentials(&m, "api-key", &given).is_err(), "{bad}");
    }
    let both = BTreeMap::from([(
        "token".to_owned(),
        CredentialRef {
            secret_id: Some(Uuid::from_u128(1)),
            credential_ref: Some(r.clone()),
            text: None,
        },
    )]);
    assert!(check_credentials(&m, "api-key", &both).is_err());
    // A field that is not secret never takes one.
    let team = BTreeMap::from([
        ("token".to_owned(), secret(1)),
        ("team".to_owned(), typed(&r)),
    ]);
    assert!(check_credentials(&m, "api-key", &team).is_err());
}

#[test]
fn config_gets_defaults_and_refuses_unknown_or_bad_values() {
    let m = m();
    let out = check_plain(&m.config, &BTreeMap::new(), "config").unwrap();
    assert_eq!(out["region"], "eu");
    let bad = BTreeMap::from([("region".to_owned(), "mars".to_owned())]);
    assert!(check_plain(&m.config, &bad, "config").is_err());
    let unknown = BTreeMap::from([("zone".to_owned(), "x".to_owned())]);
    assert!(check_plain(&m.config, &unknown, "config").is_err());
    assert!(check_plain(&m.scope.fields, &BTreeMap::new(), "scope").is_err());
}

#[test]
fn secret_fields_take_a_secret_and_plain_fields_a_value() {
    let m = m();
    let ok = BTreeMap::from([
        ("token".to_owned(), secret(1)),
        (
            "team".to_owned(),
            CredentialRef {
                secret_id: None,
                credential_ref: None,
                text: Some("acme".into()),
            },
        ),
    ]);
    assert_eq!(check_credentials(&m, "api-key", &ok).unwrap().len(), 2);
    let pasted = BTreeMap::from([(
        "token".to_owned(),
        CredentialRef {
            secret_id: None,
            credential_ref: None,
            text: Some("not-allowed".into()),
        },
    )]);
    assert!(check_credentials(&m, "api-key", &pasted).is_err());
    assert!(check_credentials(&m, "api-key", &BTreeMap::new()).is_err());
    assert!(check_credentials(&m, "basic", &ok).is_err());
    let bad_team = BTreeMap::from([
        ("token".to_owned(), secret(1)),
        (
            "team".to_owned(),
            CredentialRef {
                secret_id: None,
                credential_ref: None,
                text: Some("ACME!".into()),
            },
        ),
    ]);
    assert!(check_credentials(&m, "api-key", &bad_team).is_err());
}

#[test]
fn settings_follow_the_providers_capabilities() {
    let m = m();
    assert!(check_settings(&m, &SyncSettings::default()).is_ok());
    let blob = SyncSettings {
        granularity: Some(Granularity::JsonBlob),
        blob_name: Some("ENV_JSON".into()),
        ..SyncSettings::default()
    };
    assert!(check_settings(&m, &blob).is_ok());
    let no_name = SyncSettings {
        granularity: Some(Granularity::JsonBlob),
        ..SyncSettings::default()
    };
    assert!(check_settings(&m, &no_name).is_err());
    let affix = SyncSettings {
        prefix: "APP_{env}_".into(),
        ..SyncSettings::default()
    };
    assert!(check_settings(&m, &affix).is_ok());
    let bad = SyncSettings {
        prefix: "has space".into(),
        ..SyncSettings::default()
    };
    assert!(check_settings(&m, &bad).is_err());
}

#[test]
fn settings_round_trip_in_the_wire_format() {
    let s: SyncSettings =
        serde_json::from_value(serde_json::json!({ "existing": "take-over", "deletion": "keep" }))
            .unwrap();
    assert_eq!(
        (s.existing, s.deletion),
        (Existing::TakeOver, Deletion::Keep)
    );
    let back = serde_json::to_value(&s).unwrap();
    assert_eq!(back["existing"], "take-over");
    assert!(crate::sync_run::is_code("some_keys_failed"));
    assert_eq!(static_code("auth").as_str(), "auth");
    assert_eq!(static_code("whatever").as_str(), "error");
}
