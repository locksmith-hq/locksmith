//! Settings of keys, signing and the gateway.

use super::*;

#[test]
fn dev_auth_on_non_loopback_bind_is_refused() {
    let err = Config::from_lookup(lookup(&with(&[
        (ENV_DEV_AUTH, "1"),
        (ENV_BIND, "0.0.0.0:8080"),
    ])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::DevAuthNonLoopback(ENV_BIND));
    assert!(err.to_string().contains(ENV_BIND));
}

#[test]
fn release_build_refuses_dev_auth_without_override() {
    assert_eq!(
        check_release_dev_auth(true, true, false),
        Err(ConfigError::DevAuthInRelease)
    );
    assert!(check_release_dev_auth(true, true, true).is_ok());
    assert!(check_release_dev_auth(true, false, false).is_ok());
    assert!(check_release_dev_auth(false, true, false).is_ok());
}

#[test]
fn dev_auth_on_loopback_is_allowed() {
    for bind in ["127.0.0.1:9000", "[::1]:9000"] {
        let c = Config::from_lookup(lookup(&with(&[(ENV_DEV_AUTH, "1"), (ENV_BIND, bind)])))
            .ok()
            .unwrap();
        assert!(c.dev_auth);
    }
}

#[test]
fn non_loopback_without_dev_auth_is_allowed() {
    let c = Config::from_lookup(lookup(&with(&[(ENV_BIND, "0.0.0.0:8080")])))
        .ok()
        .unwrap();
    assert!(!c.dev_auth);
}

#[test]
fn the_local_key_store_is_only_the_fallback() {
    let c = Config::from_lookup(lookup(&with(&[
        (
            ENV_LOCAL_KEK,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        (
            ENV_LOCAL_CHECKPOINT_KEY,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
    ])))
    .ok()
    .unwrap();
    assert!(c.local_kek.is_some() && c.kms.is_none());
    assert!(c.local_checkpoint.is_some_and(|l| l.ml_dsa_seed.is_none()));

    // OpenBao set: it wraps and signs; the local keys are ignored.
    let c = Config::from_lookup(lookup(&with(&[
        (
            ENV_LOCAL_KEK,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        (
            ENV_LOCAL_CHECKPOINT_KEY,
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok-hunter4"),
        (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-sign"),
    ])))
    .ok()
    .unwrap();
    assert!(c.kms.is_some() && c.local_kek.is_none());
    assert!(c.audit_checkpoint.is_some() && c.local_checkpoint.is_none());
}

#[test]
fn kms_is_optional_and_needs_a_token_when_set() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.kms.is_none());
    let err = Config::from_lookup(lookup(&with(&[(
        ENV_OPENBAO_ADDR,
        "http://127.0.0.1:8200",
    )])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OPENBAO_TOKEN));
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok-hunter4"),
    ])))
    .ok()
    .unwrap();
    let kms = c.kms.unwrap();
    assert_eq!((kms.key.as_str(), kms.key_version), ("gateway", 1));
    let err = Config::from_lookup(lookup(&with(&[
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok-hunter4"),
        (ENV_OPENBAO_KEY_VERSION, "0"),
    ])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_OPENBAO_KEY_VERSION));
    assert!(!err.to_string().contains("hunter"));
}

#[test]
fn aws_kms_needs_a_region_and_excludes_openbao() {
    let arn = "arn:aws:kms:us-east-1:111122223333:key/k";
    assert!(
        Config::from_lookup(lookup(&DB))
            .ok()
            .unwrap()
            .aws_kms
            .is_none()
    );
    let err = Config::from_lookup(lookup(&with(&[(ENV_AWS_KMS_KEY_ARN, arn)])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_AWS_REGION));
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_AWS_KMS_KEY_ARN, arn),
        (ENV_AWS_REGION, "us-east-1"),
    ])))
    .ok()
    .unwrap();
    assert_eq!(
        c.aws_kms,
        Some(AwsKmsConfig {
            region: "us-east-1".into(),
            key_arn: arn.into(),
            key: "aws".into(),
            key_version: 1,
        })
    );
    let err = Config::from_lookup(lookup(&with(&[
        (ENV_AWS_KMS_KEY_ARN, arn),
        (ENV_AWS_REGION, "us-east-1"),
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok"),
    ])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN));
}

#[test]
fn audit_checkpoint_signing_is_optional_and_needs_the_openbao_address() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.audit_checkpoint.is_none());
    let err = Config::from_lookup(lookup(&with(&[(
        ENV_AUDIT_CHECKPOINT_TOKEN,
        "tok-hunter9",
    )])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OPENBAO_ADDR));
    assert!(!err.to_string().contains("hunter"));
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok-hunter4"),
        (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-hunter9"),
    ])))
    .ok()
    .unwrap();
    let ck = c.audit_checkpoint.unwrap();
    assert_eq!(
        (ck.addr.as_str(), ck.key.as_str(), ck.token.expose_secret()),
        ("http://127.0.0.1:8200", "audit-checkpoint", "tok-hunter9")
    );
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_OPENBAO_ADDR, "http://127.0.0.1:8200"),
        (ENV_OPENBAO_TOKEN, "tok-hunter4"),
        (ENV_AUDIT_CHECKPOINT_TOKEN, "tok-hunter9"),
        (ENV_AUDIT_CHECKPOINT_KEY, "other-key"),
    ])))
    .ok()
    .unwrap();
    assert_eq!(c.audit_checkpoint.unwrap().key, "other-key");
}

#[test]
fn terms_need_both_a_plain_version_and_an_address() {
    let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
    assert!(c.terms.is_none());
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_TERMS_VERSION, "2027-02-01"),
        (ENV_TERMS_URL, "https://www.withlocksmith.com/terms/"),
    ])))
    .ok()
    .unwrap();
    assert_eq!(c.terms.unwrap().version, "2027-02-01");
    for (pairs, err) in [
        (
            &[(ENV_TERMS_VERSION, "1")][..],
            ConfigError::Missing(ENV_TERMS_URL),
        ),
        (
            &[(ENV_TERMS_URL, "https://x.test/terms")][..],
            ConfigError::Missing(ENV_TERMS_VERSION),
        ),
        (
            &[
                (ENV_TERMS_VERSION, "v 1"),
                (ENV_TERMS_URL, "https://x.test/terms"),
            ][..],
            ConfigError::Invalid(ENV_TERMS_VERSION),
        ),
        (
            &[
                (ENV_TERMS_VERSION, "1"),
                (ENV_TERMS_URL, "javascript:alert(1)"),
            ][..],
            ConfigError::Invalid(ENV_TERMS_URL),
        ),
    ] {
        assert_eq!(Config::from_lookup(lookup(&with(pairs))).err(), Some(err));
    }
}

#[test]
fn aws_trust_settings_are_optional_trimmed_and_checked() {
    let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
    assert!(c.aws_trust_principal.is_none() && c.aws_template_url.is_none());
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_AWS_TRUST_PRINCIPAL, ""),
        (ENV_AWS_TEMPLATE_URL, " "),
    ])))
    .ok()
    .unwrap();
    assert!(c.aws_trust_principal.is_none() && c.aws_template_url.is_none());
    let c = Config::from_lookup(lookup(&with(&[
        (
            ENV_AWS_TRUST_PRINCIPAL,
            " arn:aws:iam::111122223333:role/locksmith-gateway ",
        ),
        (
            ENV_AWS_TEMPLATE_URL,
            " https://t.s3.amazonaws.com/role.yaml",
        ),
    ])))
    .ok()
    .unwrap();
    assert_eq!(
        c.aws_trust_principal.as_deref(),
        Some("arn:aws:iam::111122223333:role/locksmith-gateway")
    );
    assert_eq!(
        c.aws_template_url.as_deref(),
        Some("https://t.s3.amazonaws.com/role.yaml")
    );
    let err = Config::from_lookup(lookup(&with(&[(
        ENV_AWS_TRUST_PRINCIPAL,
        "arn:aws:sts::111122223333:assumed-role/gw/session",
    )])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_AWS_TRUST_PRINCIPAL));
    let err = Config::from_lookup(lookup(&with(&[(
        ENV_AWS_TEMPLATE_URL,
        "http://t.s3.amazonaws.com/role.yaml",
    )])))
    .err()
    .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_AWS_TEMPLATE_URL));
}

#[test]
fn gateway_url_is_optional_must_be_http_and_needs_the_service_token() {
    let c = Config::from_lookup(lookup(&with(&[]))).ok().unwrap();
    assert!(c.gateway_url.is_none());
    let token = (
        ENV_GATEWAY_SERVICE_TOKEN,
        "0123456789abcdef0123456789abcdef",
    );
    let url = (ENV_GATEWAY_URL, "http://127.0.0.1:8080");
    let c = Config::from_lookup(lookup(&with(&[token, url])))
        .ok()
        .unwrap();
    assert_eq!(c.gateway_url.as_deref(), Some("http://127.0.0.1:8080"));
    let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
    let err = Config::from_lookup(lookup(&with(&[token, (ENV_GATEWAY_URL, "gw")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_URL));
}

#[test]
fn the_internal_gateway_url_is_separate_from_the_public_one() {
    let token = (
        ENV_GATEWAY_SERVICE_TOKEN,
        "0123456789abcdef0123456789abcdef",
    );
    let public = (ENV_GATEWAY_URL, "http://localhost:8081");
    let internal = (ENV_GATEWAY_INTERNAL_URL, "http://gateway:8081");
    let c = Config::from_lookup(lookup(&with(&[token, public, internal])))
        .ok()
        .unwrap();
    assert_eq!(c.gateway_url.as_deref(), Some("http://localhost:8081"));
    assert_eq!(
        c.gateway_internal_url.as_deref(),
        Some("http://gateway:8081")
    );
    let err = Config::from_lookup(lookup(&with(&[internal])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_GATEWAY_SERVICE_TOKEN));
    let err = Config::from_lookup(lookup(&with(&[token, (ENV_GATEWAY_INTERNAL_URL, "gw")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_INTERNAL_URL));
}

#[test]
fn gateway_service_token_is_optional_and_must_be_long() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.gateway_service_token.is_none());
    let c = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, "")])))
        .ok()
        .unwrap();
    assert!(c.gateway_service_token.is_none());
    for bad in [
        "short-hunter5",
        " hunter5-padded-to-be-long-enough-xx ",
        "hunter5-0123456789abcdef0123456789abcdef,short-hunter5",
    ] {
        let err = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, bad)])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_GATEWAY_SERVICE_TOKEN));
        assert!(!err.to_string().contains("hunter"));
    }
    let c = Config::from_lookup(lookup(&with(&[(
        ENV_GATEWAY_SERVICE_TOKEN,
        "hunter5-0123456789abcdef0123456789abcdef",
    )])))
    .ok()
    .unwrap();
    assert!(c.gateway_service_token.is_some());
    assert!(c.gateway_service_tokens_also_accepted.is_empty());
}

#[test]
fn a_service_token_being_replaced_is_presented_first_and_both_are_accepted() {
    let (new, old) = ("n".repeat(32), "o".repeat(32));
    let both: &'static str = format!("{new},{old}").leak();
    let c = Config::from_lookup(lookup(&with(&[(ENV_GATEWAY_SERVICE_TOKEN, both)])))
        .ok()
        .unwrap();
    assert_eq!(c.gateway_service_token.unwrap().expose_secret(), new);
    assert_eq!(c.gateway_service_tokens_also_accepted.len(), 1);
    assert_eq!(
        c.gateway_service_tokens_also_accepted[0].expose_secret(),
        old
    );
}

#[test]
fn agent_signing_key_is_optional_and_must_be_a_32_byte_seed() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.agent_signing_key.is_none());
    for bad in ["hunter8", "aHVudGVyOA", "aHVudGVyOC1ub3QtMzItYnl0ZXM="] {
        let err = Config::from_lookup(lookup(&with(&[(ENV_AGENT_SIGNING_KEY, bad)])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_AGENT_SIGNING_KEY));
        assert!(!err.to_string().contains(bad));
    }
    let c = Config::from_lookup(lookup(&with(&[(
        ENV_AGENT_SIGNING_KEY,
        "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
    )])))
    .ok()
    .unwrap();
    assert!(c.agent_signing_key.is_some());
}

#[test]
fn invalid_values_name_the_variable_only() {
    let err = Config::from_lookup(lookup(&with(&[(ENV_BIND, "not-an-addr")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_BIND));
    assert!(!err.to_string().contains("not-an-addr"));
    let err = Config::from_lookup(lookup(&with(&[(ENV_DEV_AUTH, "yes")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_DEV_AUTH));
}
