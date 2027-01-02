use super::*;
use std::collections::HashMap;

mod keys;

fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

const DB: [(&str, &str); 2] = [
    (ENV_DATABASE_URL, "postgres://u:hunter2@h/db"),
    (ENV_DATABASE_OWNER_URL, "postgres://o:hunter3@h/db"),
];

fn with(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut v = DB.to_vec();
    v.extend_from_slice(extra);
    v
}

#[test]
fn workload_private_issuers_are_off_unless_set_to_1() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(!c.workload_issuers.allow_private_hosts);
    let c = Config::from_lookup(lookup(&with(&[(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS, "1")])))
        .ok()
        .unwrap();
    assert!(c.workload_issuers.allow_private_hosts);
    let err = Config::from_lookup(lookup(&with(&[(
        ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS,
        "yes",
    )])))
    .err()
    .unwrap();
    assert_eq!(
        err,
        ConfigError::Invalid(ENV_WORKLOAD_ALLOW_PRIVATE_ISSUERS)
    );
}

#[test]
fn rate_limits_and_hsts_from_env() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert_eq!(c.rate_limits, ls_service::rate_limit::RateLimits::DEFAULT);
    assert!(c.hsts.is_none());
    let https = (ENV_CONSOLE_URL, "https://locksmith.example.com");
    let c = Config::from_lookup(lookup(&with(&[https, (ENV_RATE_LIMIT_PER_TOKEN, "0")])))
        .ok()
        .unwrap();
    assert_eq!(c.rate_limits.per_token, 0);
    assert_eq!(c.hsts.unwrap(), "max-age=31536000");
    let c = Config::from_lookup(lookup(&with(&[https, (ENV_HSTS, "0")])))
        .ok()
        .unwrap();
    assert!(c.hsts.is_none());
    let bad = Config::from_lookup(lookup(&with(&[(ENV_RATE_LIMIT_SIGN_IN, "lots")])));
    assert_eq!(
        bad.err(),
        Some(ConfigError::Invalid(ENV_RATE_LIMIT_SIGN_IN))
    );
}

#[test]
fn workload_limits_default_and_override_from_env() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert_eq!(c.workload_limits, AbuseLimits::default());
    let c = Config::from_lookup(lookup(&with(&[
        (ENV_WORKLOAD_RATE_PER_POLICY, "5"),
        (ENV_WORKLOAD_RATE_PER_SOURCE, "0"),
        (ENV_WORKLOAD_JTI_ENTRIES, "42"),
    ])))
    .ok()
    .unwrap();
    assert_eq!(
        c.workload_limits,
        AbuseLimits {
            per_policy: 5,
            per_source: 0,
            jti_entries: 42
        }
    );
    for (var, bad) in [
        (ENV_WORKLOAD_RATE_PER_POLICY, "many"),
        (ENV_WORKLOAD_RATE_PER_SOURCE, "-1"),
        (ENV_WORKLOAD_JTI_ENTRIES, "0"),
    ] {
        let err = Config::from_lookup(lookup(&with(&[(var, bad)])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(var));
    }
}

#[test]
fn defaults_to_loopback_without_dev_auth() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.bind.ip().is_loopback());
    assert!(!c.dev_auth);
}

#[test]
fn missing_variable_is_named_without_values() {
    let err = Config::from_lookup(lookup(&[(ENV_DATABASE_URL, "postgres://u:hunter2@h/db")]))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_DATABASE_OWNER_URL));
    assert!(err.to_string().contains(ENV_DATABASE_OWNER_URL));
    assert!(!err.to_string().contains("hunter"));
}

#[test]
fn migrate_on_start_is_the_default_and_0_needs_no_owner_url() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.database_owner_url.is_some());
    let app_only = [
        (ENV_DATABASE_URL, "postgres://u:hunter2@h/db"),
        (ENV_MIGRATE_ON_START, "0"),
    ];
    let c = Config::from_lookup(lookup(&app_only)).ok().unwrap();
    assert!(c.database_owner_url.is_none());
    // An owner URL given anyway is not kept: nothing at start may migrate.
    let c = Config::from_lookup(lookup(&with(&[(ENV_MIGRATE_ON_START, "0")])))
        .ok()
        .unwrap();
    assert!(c.database_owner_url.is_none());
    let err = Config::from_lookup(lookup(&with(&[(ENV_MIGRATE_ON_START, "no")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_MIGRATE_ON_START));
}

#[test]
fn the_mcp_registry_mirror_is_on_by_default_and_0_turns_it_off() {
    assert!(Config::from_lookup(lookup(&DB)).ok().unwrap().mcp_registry);
    let off = Config::from_lookup(lookup(&with(&[(ENV_MCP_REGISTRY, "0")])));
    assert!(!off.ok().unwrap().mcp_registry);
}

#[test]
fn deleted_data_is_kept_unless_the_purge_is_set_to_30_days_or_more() {
    let of = |v: &'static str| {
        Config::from_lookup(lookup(&with(&[(ENV_PURGE_DELETED_AFTER_DAYS, v)])))
            .map(|c| c.purge_deleted_after_days)
    };
    assert_eq!(of("").ok().unwrap(), None);
    assert_eq!(of("30").ok().unwrap(), Some(30));
    for bad in ["0", "29", "-1", "a month"] {
        assert!(of(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_client_ip_header_is_a_header_name_or_unset() {
    let of = |v: &'static str| {
        Config::from_lookup(lookup(&with(&[(ENV_CLIENT_IP_HEADER, v)])))
            .map(|c| c.client_ip_header.map(|h| h.to_string()))
    };
    assert_eq!(of("X-Real-IP").unwrap().as_deref(), Some("x-real-ip"));
    assert_eq!(of(" ").unwrap(), None);
    assert!(matches!(
        of("not a header"),
        Err(ConfigError::Invalid(ENV_CLIENT_IP_HEADER))
    ));
}

#[test]
fn owned_workspaces_are_unlimited_by_default_and_capped_when_set() {
    let open = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert_eq!(open.max_owned_workspaces, None);
    let set = Config::from_lookup(lookup(&with(&[(ENV_MAX_OWNED_WORKSPACES, "3")])));
    assert_eq!(set.ok().unwrap().max_owned_workspaces, Some(3));
    for v in ["0", "x"] {
        let bad = Config::from_lookup(lookup(&with(&[(ENV_MAX_OWNED_WORKSPACES, v)])));
        assert!(matches!(
            bad,
            Err(ConfigError::Invalid(ENV_MAX_OWNED_WORKSPACES))
        ));
    }
}

#[test]
fn the_update_check_is_on_by_default_and_0_turns_it_off() {
    assert!(Config::from_lookup(lookup(&DB)).ok().unwrap().update_check);
    let off = Config::from_lookup(lookup(&with(&[(ENV_UPDATE_CHECK, "0")])));
    assert!(!off.ok().unwrap().update_check);
    let bad = Config::from_lookup(lookup(&with(&[(ENV_UPDATE_CHECK, "off")])));
    assert!(matches!(bad, Err(ConfigError::Invalid(ENV_UPDATE_CHECK))));
}

#[test]
fn an_on_demand_database_is_off_by_default_and_only_1_turns_it_on() {
    assert!(!Config::from_lookup(lookup(&DB)).ok().unwrap().db_on_demand);
    let on = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "1")])));
    assert!(on.ok().unwrap().db_on_demand);
    let off = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "0")])));
    assert!(!off.ok().unwrap().db_on_demand);
    let err = Config::from_lookup(lookup(&with(&[(ENV_DB_ON_DEMAND, "yes")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_DB_ON_DEMAND));
}

#[test]
fn oidc_is_off_unless_an_issuer_is_set() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.human_auth.is_none());
}

#[test]
fn web_origins_are_exact_origins_or_a_config_error() {
    let c = Config::from_lookup(lookup(&DB)).ok().unwrap();
    assert!(c.web_origins.is_empty());
    let two = (
        ENV_WEB_ORIGINS,
        "https://console.example.com, http://localhost:5173,",
    );
    let c = Config::from_lookup(lookup(&with(&[two]))).ok().unwrap();
    assert_eq!(
        c.web_origins,
        ["https://console.example.com", "http://localhost:5173"]
    );
    for bad in [
        "*",
        "https://*.example.com",
        "https://console.example.com/app",
        "console.example.com",
        "ftp://console.example.com",
        "https://user@console.example.com",
    ] {
        let err = Config::from_lookup(lookup(&with(&[(ENV_WEB_ORIGINS, bad)])))
            .err()
            .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_WEB_ORIGINS), "{bad}");
    }
}

#[test]
fn mcp_resource_url_needs_the_oidc_issuer_and_a_url() {
    let url = (ENV_MCP_RESOURCE_URL, "https://hub.example/mcp");
    let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OIDC_ISSUER));
    let oidc = [
        (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
        (ENV_OIDC_AUDIENCE, "api"),
        (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
    ];
    let mut bad = oidc.to_vec();
    bad.push((ENV_MCP_RESOURCE_URL, "not a url"));
    let err = Config::from_lookup(lookup(&with(&bad))).err().unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_MCP_RESOURCE_URL));
    let mut ok = oidc.to_vec();
    ok.push(url);
    let c = Config::from_lookup(lookup(&with(&ok))).ok().unwrap();
    assert_eq!(
        c.mcp_resource_url.as_deref(),
        Some("https://hub.example/mcp")
    );
}

#[test]
fn the_console_client_is_read_and_an_empty_one_is_none() {
    let client = |v| {
        let c = Config::from_lookup(lookup(&with(&[(ENV_CONSOLE_OIDC_CLIENT_ID, v)])));
        c.ok().unwrap().console_client
    };
    assert_eq!(client(" acme-console ").as_deref(), Some("acme-console"));
    assert_eq!(client(" "), None);
}

#[test]
fn cookie_sign_in_needs_its_issuer_urls_and_a_keyed_store() {
    let err =
        |extra: &[(&'static str, &'static str)]| Config::from_lookup(lookup(&with(extra))).err();
    let ok = |extra: &[(&'static str, &'static str)]| {
        Config::from_lookup(lookup(&with(extra)))
            .ok()
            .unwrap()
            .console_sessions
    };
    let redis = |extra: &[(&'static str, &'static str)]| {
        Config::from_lookup(lookup(&with(extra)))
            .ok()
            .unwrap()
            .redis
    };
    assert!(ok(&[]).is_none());
    let issuer = [
        (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
        (ENV_OIDC_AUDIENCE, "api"),
        (ENV_OIDC_JWKS_URL, "https://idp.example/certs"),
    ];
    let client = (ENV_OIDC_CLIENT_ID, "locksmith-web");
    let console = (ENV_CONSOLE_URL, "https://console.example.com");
    let urls = [
        (ENV_OIDC_AUTHORIZE_URL, "https://idp.example/auth"),
        (ENV_OIDC_TOKEN_URL, "https://idp.example/token"),
    ];
    assert_eq!(err(&[client]), Some(ConfigError::Missing(ENV_OIDC_ISSUER)));
    let mut v = issuer.to_vec();
    v.push(client);
    assert_eq!(err(&v), Some(ConfigError::Missing(ENV_CONSOLE_URL)));
    v.push(console);
    assert_eq!(err(&v), Some(ConfigError::Missing(ENV_OIDC_AUTHORIZE_URL)));
    v.extend(urls);
    let c = ok(&v).unwrap();
    assert!(redis(&v).is_none(), "memory by default");
    let mut lambda = v.clone();
    lambda.push(("AWS_LAMBDA_FUNCTION_NAME", "console-api"));
    assert_eq!(
        err(&lambda),
        Some(ConfigError::Missing(ENV_REDIS_URL)),
        "no memory store on Lambda"
    );
    assert!(c.client.client_secret.is_none());
    let mut bad = v.clone();
    bad.push((ENV_OIDC_REVOKE_URL, "not a url"));
    assert_eq!(err(&bad), Some(ConfigError::Invalid(ENV_OIDC_REVOKE_URL)));
    v.push((ENV_REDIS_URL, "rediss://default:pw@store.example:6379"));
    assert_eq!(err(&v), Some(ConfigError::Missing(ENV_REDIS_KEY)));
    let mut short = v.clone();
    short.push((ENV_REDIS_KEY, "short"));
    assert_eq!(err(&short), Some(ConfigError::Invalid(ENV_REDIS_KEY)));
    let mut hex = v.clone();
    hex.push((
        ENV_REDIS_KEY,
        concat!("0123456789abcdef", "0123456789abcdef"),
    ));
    assert_eq!(
        err(&hex),
        Some(ConfigError::Invalid(ENV_REDIS_KEY)),
        "32 hex characters are 16 bytes"
    );
    v.push((
        ENV_REDIS_KEY,
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    ));
    let store = redis(&v).unwrap();
    assert_eq!(store.mode, ls_redis::Mode::Plain, "one server by default");
    let mut cluster = v.clone();
    cluster.push((ENV_REDIS_CLUSTER, "true"));
    assert_eq!(redis(&cluster).unwrap().mode, ls_redis::Mode::Cluster);
    let mut vague = v.clone();
    vague.push((ENV_REDIS_CLUSTER, "yes"));
    assert_eq!(err(&vague), Some(ConfigError::Invalid(ENV_REDIS_CLUSTER)));
    cluster.retain(|(k, _)| *k != ENV_REDIS_URL);
    cluster.push((ENV_REDIS_URL, "rediss://store.example:6379/2"));
    assert_eq!(
        err(&cluster),
        Some(ConfigError::Invalid(ENV_REDIS_URL)),
        "a cluster has database 0 only"
    );
    let mut iam = v.clone();
    iam.push((ENV_REDIS_IAM_CACHE, "locksmith-dev"));
    assert_eq!(err(&iam), Some(ConfigError::Missing(ENV_AWS_REGION)));
    iam.push((ENV_AWS_REGION, "us-east-1"));
    assert_eq!(
        err(&iam),
        Some(ConfigError::Invalid(ENV_REDIS_URL)),
        "IAM signs in without the URL's password"
    );
    iam.retain(|(k, _)| *k != ENV_REDIS_URL);
    iam.push((ENV_REDIS_URL, "rediss://locksmith-api@cache.example:6379"));
    assert!(redis(&iam).unwrap().iam.is_some());
    let mut plain = v.clone();
    plain.push((ENV_REDIS_URL, "redis://store.example:6379"));
    plain.retain(|(k, val)| *k != ENV_REDIS_URL || val.starts_with("redis://"));
    assert_eq!(err(&plain), Some(ConfigError::Invalid(ENV_REDIS_URL)));
}

#[test]
fn the_agent_sign_in_needs_the_console_url() {
    assert!(
        Config::from_lookup(lookup(&DB))
            .ok()
            .unwrap()
            .agent_oauth
            .is_none()
    );
    let console = (ENV_CONSOLE_URL, "https://console.example.com/");
    let c = Config::from_lookup(lookup(&with(&[console]))).ok().unwrap();
    let oauth = c.agent_oauth.unwrap();
    assert_eq!(oauth.console_url, "https://console.example.com");
    assert_eq!(oauth.issuer, "https://console.example.com/v1/oauth");
    let gateway = (ENV_OAUTH_ISSUER, "https://gw.example/v1/oauth/");
    let c = Config::from_lookup(lookup(&with(&[console, gateway])))
        .ok()
        .unwrap();
    assert_eq!(c.agent_oauth.unwrap().issuer, "https://gw.example/v1/oauth");
    let api = (ENV_PUBLIC_API_URL, "https://api.example/");
    let c = Config::from_lookup(lookup(&with(&[console, gateway, api])))
        .ok()
        .unwrap();
    let oauth = c.agent_oauth.unwrap();
    assert_eq!(oauth.issuer, "https://gw.example/v1/oauth");
    assert_eq!(oauth.job_audience(), "https://api.example/v1/oauth");
    // An issuer alone serves nothing.
    let c = Config::from_lookup(lookup(&with(&[gateway]))).ok().unwrap();
    assert!(c.agent_oauth.is_none());
    for (var, bad) in [
        (ENV_CONSOLE_URL, "console"),
        (ENV_OAUTH_ISSUER, "gw"),
        (ENV_PUBLIC_API_URL, "api"),
    ] {
        let err = Config::from_lookup(lookup(&with(&[console, (var, bad)])));
        assert_eq!(err.err().unwrap(), ConfigError::Invalid(var));
    }
}

#[test]
fn mail_prefers_smtp_then_the_queue_else_none() {
    let mail = |extra: &[(&'static str, &'static str)]| {
        Config::from_lookup(lookup(&with(extra))).map(|c| c.mail)
    };
    assert!(mail(&[]).ok().unwrap().is_none());
    let smtp = [
        (ENV_SMTP_HOST, "localhost"),
        (ENV_SMTP_PORT, "1025"),
        (ENV_SMTP_FROM, "Locksmith <alerts@locksmith.test>"),
    ];
    let queue = [
        (
            ENV_MAIL_QUEUE_URL,
            "https://sqs.us-east-1.amazonaws.com/1/mail",
        ),
        (ENV_AWS_ACCESS_KEY_ID, "AKIDEXAMPLE"),
        (ENV_AWS_SECRET_ACCESS_KEY, "test-only"),
    ];
    match mail(&smtp).ok().unwrap() {
        Some(MailConfig::Smtp(c)) => {
            assert_eq!(
                (c.host.as_str(), c.port, c.secure),
                ("localhost", 1025, false)
            );
            assert!(c.user.is_none() && c.password.is_none());
        }
        _ => panic!("expected SMTP"),
    }
    match mail(&queue).ok().unwrap() {
        Some(MailConfig::Queue(c)) => {
            assert_eq!(c.access_key_id, "AKIDEXAMPLE");
            assert!(c.region.is_none() && c.session_token.is_none());
        }
        _ => panic!("expected the queue"),
    }
    // SMTP wins when both are set; half an SMTP configuration is not one.
    let both: Vec<_> = smtp.iter().chain(&queue).copied().collect();
    assert!(matches!(
        mail(&both).ok().unwrap(),
        Some(MailConfig::Smtp(_))
    ));
    assert!(mail(&smtp[..2]).ok().unwrap().is_none());
    // The compose bundle passes every SMTP variable through, empty unless set: empty is unset.
    let empty = [
        (ENV_SMTP_HOST, ""),
        (ENV_SMTP_PORT, ""),
        (ENV_SMTP_FROM, ""),
        (ENV_SMTP_SECURE, ""),
        (ENV_SMTP_USER, ""),
        (ENV_SMTP_PASSWORD, ""),
    ];
    assert!(mail(&empty).ok().unwrap().is_none());
    let with_empty_options: Vec<_> = smtp.iter().chain(&empty[3..]).copied().collect();
    match mail(&with_empty_options).ok().unwrap() {
        Some(MailConfig::Smtp(c)) => assert!(!c.secure && c.user.is_none()),
        _ => panic!("expected SMTP"),
    }
    for (extra, err) in [
        (
            vec![smtp[0], (ENV_SMTP_PORT, "smtp"), smtp[2]],
            ConfigError::Invalid(ENV_SMTP_PORT),
        ),
        (
            smtp.iter()
                .copied()
                .chain([(ENV_SMTP_SECURE, "yes")])
                .collect(),
            ConfigError::Invalid(ENV_SMTP_SECURE),
        ),
        (
            vec![(ENV_MAIL_QUEUE_URL, "mail")],
            ConfigError::Invalid(ENV_MAIL_QUEUE_URL),
        ),
        (
            queue[..2].to_vec(),
            ConfigError::Missing(ENV_AWS_SECRET_ACCESS_KEY),
        ),
        (vec![queue[0]], ConfigError::Missing(ENV_AWS_ACCESS_KEY_ID)),
    ] {
        assert_eq!(mail(&extra).err(), Some(err));
    }
}

#[test]
fn core_needs_its_url_and_token_together() {
    assert!(
        Config::from_lookup(lookup(&DB))
            .ok()
            .unwrap()
            .core
            .is_none()
    );
    let url = (ENV_CORE_URL, "http://127.0.0.1:8090");
    let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_CORE_SERVICE_TOKEN));
    let c = Config::from_lookup(lookup(&with(&[
        url,
        (ENV_CORE_SERVICE_TOKEN, "core-token"),
    ])))
    .ok()
    .unwrap();
    assert_eq!(c.core.unwrap().url, "http://127.0.0.1:8090");
    let err = Config::from_lookup(lookup(&with(&[(ENV_CORE_URL, "not a url")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_CORE_URL));
}

#[test]
fn issuer_admin_is_all_or_nothing_and_needs_oidc() {
    // Unset: skipped.
    assert!(
        Config::from_lookup(lookup(&DB))
            .ok()
            .unwrap()
            .issuer_admin
            .is_none()
    );
    let oidc = [
        (ENV_OIDC_ISSUER, "https://idp.example/realms/x"),
        (ENV_OIDC_AUDIENCE, "api"),
        (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
    ];
    let url = (ENV_ISSUER_ADMIN_URL, "http://localhost:8180");
    let err = Config::from_lookup(lookup(&with(&[url]))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OIDC_ISSUER));
    let mut v = oidc.to_vec();
    v.push(url);
    let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_REALM));
    v.push((ENV_ISSUER_ADMIN_REALM, "locksmith"));
    let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_ID));
    v.push((ENV_ISSUER_ADMIN_CLIENT_ID, "locksmith-control-plane"));
    let err = Config::from_lookup(lookup(&with(&v))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_ISSUER_ADMIN_CLIENT_SECRET));
    // The error names the variable, never a value.
    assert!(!err.to_string().contains("localhost:8180"));
    v.push((ENV_ISSUER_ADMIN_CLIENT_SECRET, "s3cret-value"));
    let c = Config::from_lookup(lookup(&with(&v))).ok().unwrap();
    let admin = c.issuer_admin.unwrap();
    assert_eq!(admin.realm, "locksmith");
    assert_eq!(admin.url, "http://localhost:8180");
    // A bad URL is refused.
    let mut bad = oidc.to_vec();
    bad.push((ENV_ISSUER_ADMIN_URL, "not a url"));
    let err = Config::from_lookup(lookup(&with(&bad))).err().unwrap();
    assert_eq!(err, ConfigError::Invalid(ENV_ISSUER_ADMIN_URL));
}

#[test]
fn the_issuer_admin_secret_file_is_made_once_and_then_read() {
    use secrecy::ExposeSecret as _;
    let dir = std::env::temp_dir().join(format!("ls-issuer-secret-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("secret");
    let first = secret_file(&path).expect("made");
    assert!(first.expose_secret().len() >= 43);
    let again = secret_file(&path).expect("read");
    assert_eq!(first.expose_secret(), again.expose_secret());
    std::fs::write(&path, "short\n").unwrap();
    assert!(secret_file(&path).is_none(), "a short secret is refused");
    assert!(secret_file(&dir.join("no-such-dir/secret")).is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn oidc_needs_all_three_variables() {
    let issuer = (ENV_OIDC_ISSUER, "https://idp.example/realms/x");
    let err = Config::from_lookup(lookup(&with(&[issuer]))).err().unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OIDC_AUDIENCE));
    let err = Config::from_lookup(lookup(&with(&[issuer, (ENV_OIDC_AUDIENCE, "api")])))
        .err()
        .unwrap();
    assert_eq!(err, ConfigError::Missing(ENV_OIDC_JWKS_URL));
    let c = Config::from_lookup(lookup(&with(&[
        issuer,
        (ENV_OIDC_AUDIENCE, "api"),
        (ENV_OIDC_JWKS_URL, "http://localhost:8081/certs"),
    ])))
    .ok()
    .unwrap();
    let h = c.human_auth.unwrap();
    assert_eq!(h.issuer, "https://idp.example/realms/x");
    assert_eq!(h.audience, "api");
}

#[test]
fn oidc_jwks_url_must_be_http_or_https() {
    for bad in ["ftp://h/x", "not a url", "/relative", "file:///etc/passwd"] {
        let err = Config::from_lookup(lookup(&with(&[
            (ENV_OIDC_ISSUER, "https://idp.example"),
            (ENV_OIDC_AUDIENCE, "api"),
            (ENV_OIDC_JWKS_URL, bad),
        ])))
        .err()
        .unwrap();
        assert_eq!(err, ConfigError::Invalid(ENV_OIDC_JWKS_URL), "{bad}");
    }
}
