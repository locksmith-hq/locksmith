use super::*;
use std::collections::HashMap;

const ORG: &str = "0197c1f0-0000-7000-8000-000000000001";
const SECRET: &str = "0197c1f0-0000-7000-8000-000000000002";

fn bindings_toml(extra: &str) -> String {
    format!(
        "org_id = \"{ORG}\"\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://api.example.com\"\nheader = \"Authorization\"\ntemplate = \"Bearer {{secret}}\"\n{extra}"
    )
}

fn env() -> HashMap<&'static str, String> {
    HashMap::from([
        (ENV_SERVICE_TOKEN, "s".repeat(32)),
        (ENV_CONTROL_PLANE_URL, "http://localhost:8080".to_owned()),
        (ENV_OPENBAO_ADDR, "http://localhost:8200".to_owned()),
        (ENV_OPENBAO_TOKEN, "bao-token".to_owned()),
        (ENV_BINDINGS, "/etc/bindings.toml".to_owned()),
    ])
}

fn load(env: &HashMap<&'static str, String>, toml: &str) -> Result<Config, ConfigError> {
    Config::from_lookup(|k| env.get(k).cloned(), |_| Some(toml.to_owned()))
}

#[test]
fn aws_kms_replaces_openbao() {
    let toml = bindings_toml("");
    let arn = "arn:aws:kms:us-east-1:111122223333:key/0000";
    let mut e = env();
    e.remove(ENV_OPENBAO_ADDR);
    e.remove(ENV_OPENBAO_TOKEN);
    e.insert(ENV_AWS_KMS_KEY_ARN, arn.to_owned());
    // The region is required with the key.
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Missing(ENV_AWS_REGION))
    );
    e.insert(ENV_AWS_REGION, "us-east-1".to_owned());
    match load(&e, &toml).unwrap().unwrap {
        UnwrapConfig::AwsKms(k) => assert_eq!(
            k,
            AwsKmsConfig {
                region: "us-east-1".to_owned(),
                key_arn: arn.to_owned(),
                key: "aws".to_owned(),
            }
        ),
        UnwrapConfig::OpenBao(_) | UnwrapConfig::Local(_) => panic!("expected AWS KMS"),
    }
    e.insert(ENV_AWS_KMS_KEY_NAME, "prod".to_owned());
    match load(&e, &toml).unwrap().unwrap {
        UnwrapConfig::AwsKms(k) => assert_eq!(k.key, "prod"),
        UnwrapConfig::OpenBao(_) | UnwrapConfig::Local(_) => panic!("expected AWS KMS"),
    }
    // Both KMSes configured is ambiguous: refused.
    e.insert(ENV_OPENBAO_ADDR, "http://localhost:8200".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_AWS_KMS_KEY_ARN))
    );
}

#[test]
fn mcp_accepts_the_public_url_host() {
    let toml = bindings_toml("");
    let mut e = env();
    assert!(load(&e, &toml).unwrap().mcp_allowed_hosts.is_empty());
    e.insert(
        ENV_PUBLIC_URL,
        "https://Gateway.Example.com:8443/".to_owned(),
    );
    assert_eq!(
        load(&e, &toml).unwrap().mcp_allowed_hosts,
        vec!["gateway.example.com".to_owned()]
    );
    // Listed names stay, and the public host is not repeated.
    e.insert(
        ENV_MCP_ALLOWED_HOSTS,
        "gateway.example.com, mcp.internal".to_owned(),
    );
    assert_eq!(
        load(&e, &toml).unwrap().mcp_allowed_hosts,
        vec!["gateway.example.com".to_owned(), "mcp.internal".to_owned()]
    );
}

#[test]
fn upkeep_is_timer_by_default_and_parsed_strictly() {
    let toml = bindings_toml("");
    for (v, want) in [
        ("timer", Upkeep::Timer),
        ("", Upkeep::Timer),
        ("request", Upkeep::Request),
    ] {
        let mut e = env();
        e.insert(ENV_UPKEEP, v.to_owned());
        assert_eq!(load(&e, &toml).unwrap().upkeep, want, "{v:?}");
    }
    let mut e = env();
    e.insert(ENV_UPKEEP, "lambda".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_UPKEEP))
    );
}

#[test]
fn internal_hosts_only_on_a_self_hosted_install() {
    let toml = bindings_toml("");
    // Unset: nothing internal.
    assert!(load(&env(), &toml).unwrap().internal_hosts.is_empty());
    // A fixed-org gateway is self-hosted by definition.
    let mut e = env();
    e.insert(ENV_INTERNAL_HOSTS, "git.corp, 10.0.0.0/8".to_owned());
    let c = load(&e, &toml).unwrap();
    assert!(
        c.internal_hosts
            .permits(Some("git.corp"), "10.1.2.3".parse().unwrap())
    );
    // The shared gateway: only with LOCKSMITH_INSTALL=single (the hosted service refuses).
    e.remove(ENV_BINDINGS);
    e.insert(ENV_ORG_MODE, "token".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::InternalHostsNotSingle)
    );
    e.insert(ENV_INSTALL, "shared".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::InternalHostsNotSingle)
    );
    e.insert(ENV_INSTALL, "single".to_owned());
    assert!(!load(&e, &toml).unwrap().internal_hosts.is_empty());
    // A bad entry stops the start rather than being skipped.
    e.insert(ENV_INTERNAL_HOSTS, "git.corp, 0.0.0.0/0".to_owned());
    let err = load(&e, &toml).err().unwrap();
    assert_eq!(
        err,
        ConfigError::InternalHost(crate::internal_hosts::BadEntry(
            2,
            crate::internal_hosts::Reason::NotPrivate
        ))
    );
    assert!(err.to_string().contains("entry 2 is refused"), "{err}");
    // Blank is unset, in any mode.
    e.insert(ENV_INTERNAL_HOSTS, "  ".to_owned());
    e.remove(ENV_INSTALL);
    assert!(load(&e, &toml).unwrap().internal_hosts.is_empty());
}

#[test]
fn org_mode_token_takes_no_bindings() {
    let toml = bindings_toml("");
    let mut e = env();
    e.insert(ENV_ORG_MODE, "token".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_BINDINGS))
    );
    e.remove(ENV_BINDINGS);
    let c = load(&e, &toml).unwrap();
    assert_eq!(c.org_mode, OrgMode::Token);
    assert!(c.bindings.is_none());
    e.insert(ENV_BINDINGS_TOML, toml.clone());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_BINDINGS_TOML))
    );
    e.remove(ENV_BINDINGS_TOML);
    // The Postgres listener takes the org from each connection's agent token.
    e.insert(ENV_PG_LISTEN, "127.0.0.1:5433".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Missing(ENV_PG_TLS_CERT))
    );
    e.insert(ENV_PG_TLS_CERT, "/etc/pg.crt".to_owned());
    e.insert(ENV_PG_TLS_KEY, "/etc/pg.key".to_owned());
    assert!(load(&e, &toml).unwrap().pg_listen.is_some());
    let mut e = env();
    e.insert(ENV_ORG_MODE, "shared".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_ORG_MODE))
    );
    assert_eq!(load(&env(), &toml).unwrap().org_mode, OrgMode::Fixed);
}

#[test]
fn control_plane_bindings_never_allow_private_hosts() {
    let body = serde_json::json!({
        "org_id": ORG,
        "binding": [{
            "secret_id": SECRET,
            "origin": "https://api.example.com",
            "header": "Authorization",
            "template": "Bearer {secret}",
            "allow_private_hosts": true,
        }],
    });
    let b = Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap()).unwrap();
    assert!(!b.bindings[0].allow_private_hosts);
    assert!(Bindings::from_control_plane(b"{\"org_id\": 1}").is_err());
    assert!(
        Bindings::from_control_plane(
            br#"{"org_id": "0197c1f0-0000-7000-8000-000000000001", "extra": 1}"#
        )
        .is_err()
    );
}

#[test]
fn a_control_plane_database_is_never_private_or_unencrypted() {
    let parse = |change: serde_json::Value| {
        let mut pg = serde_json::json!({
            "name": "shop", "secret_id": SECRET, "version": 2, "host": "db.example.com", "port": 5432,
            "user": "agent", "database": "shop", "tls": "verify-full", "read_only": true,
            "allow_private_hosts": true,
        });
        for (k, v) in change.as_object().unwrap() {
            pg[k] = v.clone();
        }
        let body = serde_json::json!({ "org_id": ORG, "pg": [pg] });
        Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap())
    };
    let found = parse(serde_json::json!({})).unwrap();
    let pg = found.pg_by_name("shop").unwrap();
    assert!(pg.read_only && !pg.allow_private_hosts && pg.tls == PgTls::VerifyFull);
    assert!(parse(serde_json::json!({ "tls": "disable" })).is_err());
}

#[test]
fn bindings_come_inline_or_from_a_file_never_both() {
    let toml = bindings_toml("");
    let mut e = env();
    e.remove(ENV_BINDINGS);
    e.insert(ENV_BINDINGS_TOML, toml.clone());
    // No file is read for inline bindings.
    let c = Config::from_lookup(|k| e.get(k).cloned(), |_| None).unwrap();
    assert_eq!(c.bindings.as_ref().unwrap().org_id.to_string(), ORG);
    e.insert(ENV_BINDINGS, "/etc/bindings.toml".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_BINDINGS_TOML))
    );
    e.remove(ENV_BINDINGS);
    e.remove(ENV_BINDINGS_TOML);
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Missing(ENV_BINDINGS))
    );
}

#[test]
fn control_plane_sigv4_is_off_by_default_and_needs_a_region() {
    let toml = bindings_toml("");
    assert_eq!(load(&env(), &toml).unwrap().control_plane_sigv4, None);
    let mut e = env();
    e.insert(ENV_CONTROL_PLANE_SIGV4, "lambda".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Missing(ENV_AWS_REGION))
    );
    e.insert(ENV_AWS_REGION, "us-east-1".to_owned());
    assert_eq!(
        load(&e, &toml).unwrap().control_plane_sigv4.as_deref(),
        Some("lambda")
    );
    e.insert(ENV_CONTROL_PLANE_SIGV4, "Lambda Url".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_CONTROL_PLANE_SIGV4))
    );
}

#[test]
fn mcp_stateless_is_off_by_default_and_parsed_strictly() {
    let toml = bindings_toml("");
    assert!(!load(&env(), &toml).unwrap().mcp_stateless);
    for (v, want) in [
        ("true", true),
        ("1", true),
        ("false", false),
        ("0", false),
        ("", false),
    ] {
        let mut e = env();
        e.insert(ENV_MCP_STATELESS, v.to_owned());
        assert_eq!(load(&e, &toml).unwrap().mcp_stateless, want, "{v:?}");
    }
    let mut e = env();
    e.insert(ENV_MCP_STATELESS, "yes".to_owned());
    assert_eq!(
        load(&e, &toml).err(),
        Some(ConfigError::Invalid(ENV_MCP_STATELESS))
    );
}

#[test]
fn the_local_key_is_used_only_without_openbao() {
    let toml = bindings_toml("");
    let mut e = env();
    e.insert(
        ENV_LOCAL_KEK,
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned(),
    );
    // OpenBao is configured in env(): it wins.
    assert!(matches!(
        load(&e, &toml).unwrap().unwrap,
        UnwrapConfig::OpenBao(_)
    ));
    e.remove(ENV_OPENBAO_ADDR);
    e.remove(ENV_OPENBAO_TOKEN);
    assert!(matches!(
        load(&e, &toml).unwrap().unwrap,
        UnwrapConfig::Local(_)
    ));
}

#[test]
fn config_loads_with_defaults() {
    let c = load(&env(), &bindings_toml("")).expect("valid config");
    assert_eq!(c.bind, DEFAULT_BIND.parse().unwrap());
    match &c.unwrap {
        UnwrapConfig::OpenBao(o) => assert_eq!(o.key, "gateway"),
        UnwrapConfig::AwsKms(_) | UnwrapConfig::Local(_) => panic!("OpenBao is the default"),
    }
    assert_eq!(c.upkeep, Upkeep::Timer);
    assert_eq!(c.bindings.as_ref().unwrap().bindings.len(), 1);
    assert!(!c.bindings.as_ref().unwrap().bindings[0].allow_private_hosts);
    assert!(
        c.bindings
            .as_ref()
            .unwrap()
            .for_secret(SECRET.parse().unwrap())
            .is_some()
    );
}

#[test]
fn config_requires_each_variable() {
    for var in [
        ENV_SERVICE_TOKEN,
        ENV_CONTROL_PLANE_URL,
        ENV_OPENBAO_ADDR,
        ENV_OPENBAO_TOKEN,
        ENV_BINDINGS,
    ] {
        let mut e = env();
        e.remove(var);
        assert_eq!(
            load(&e, &bindings_toml("")).err(),
            Some(ConfigError::Missing(var))
        );
    }
}

#[test]
fn config_rejects_short_or_padded_tokens() {
    for var in [ENV_SERVICE_TOKEN] {
        for bad in ["short".to_owned(), format!(" {}", "x".repeat(32))] {
            let mut e = env();
            e.insert(var, bad);
            assert_eq!(
                load(&e, &bindings_toml("")).err(),
                Some(ConfigError::Invalid(var))
            );
        }
    }
}

#[test]
fn config_errors_never_contain_values() {
    let mut e = env();
    e.insert(ENV_SERVICE_TOKEN, "hunter2".to_owned());
    let msg = load(&e, &bindings_toml("")).err().unwrap().to_string();
    assert!(!msg.contains("hunter2"), "{msg}");
}

const PG: &str = "\n[[pg]]\nname = \"app\"\nsecret_id = \"0197c1f0-0000-7000-8000-000000000003\"\nhost = \"postgres\"\nuser = \"app_rw\"\ndatabase = \"app\"\n";

#[test]
fn pg_config_accepts_fixture_and_defaults() {
    let c = load(&env(), &bindings_toml(PG)).expect("valid");
    let b = c
        .bindings
        .as_ref()
        .unwrap()
        .pg_by_name("app")
        .expect("binding");
    assert_eq!(
        (b.port, b.tls, b.allow_private_hosts, b.version),
        (5432, PgTls::Require, false, 1)
    );
    assert!(c.pg_listen.is_none(), "the pg listener is off by default");
}

#[test]
fn pg_config_listener_needs_an_address_and_tls_files() {
    let mut e = env();
    e.insert(ENV_PG_LISTEN, "127.0.0.1:6432".to_owned());
    assert_eq!(
        load(&e, &bindings_toml("")).err(),
        Some(ConfigError::Missing(ENV_PG_TLS_CERT))
    );
    e.insert(ENV_PG_TLS_CERT, "/etc/pg.crt".to_owned());
    assert_eq!(
        load(&e, &bindings_toml("")).err(),
        Some(ConfigError::Missing(ENV_PG_TLS_KEY))
    );
    e.insert(ENV_PG_TLS_KEY, "/etc/pg.key".to_owned());
    let c = load(&e, &bindings_toml("")).expect("valid");
    let l = c.pg_listen.expect("listener configured");
    assert_eq!(l.addr, "127.0.0.1:6432".parse().unwrap());
    e.insert(ENV_PG_LISTEN, "not an address".to_owned());
    assert_eq!(
        load(&e, &bindings_toml("")).err(),
        Some(ConfigError::Invalid(ENV_PG_LISTEN))
    );
}

#[test]
fn pg_config_rejects_bad_bindings() {
    let err = |extra: &str| load(&env(), &bindings_toml(extra)).err();
    let field = |f| Some(ConfigError::PgBinding { index: 1, field: f });
    // Password fields do not exist.
    assert!(err(&format!("{PG}password = \"x\"\n")).is_some());
    // Duplicate name.
    let dup_name = PG.replace("000000000003", "000000000004");
    assert_eq!(err(&format!("{PG}{dup_name}")), field("name"));
    // Duplicate secret.
    let dup_secret = PG.replace("\"app\"\nsecret", "\"app2\"\nsecret");
    assert_eq!(err(&format!("{PG}{dup_secret}")), field("secret_id"));
    // tls disable only with allow_private_hosts.
    let off = format!("{PG}tls = \"disable\"\n");
    assert_eq!(
        err(&off),
        Some(ConfigError::PgBinding {
            index: 0,
            field: "tls"
        })
    );
    assert!(err(&format!("{off}allow_private_hosts = true\n")).is_none());
}

#[test]
fn auth_types_need_their_fields_and_no_others() {
    let base = format!(
        "org_id = \"{ORG}\"\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://api.example.com\"\n"
    );
    let other = "0197c1f0-0000-7000-8000-000000000009";
    let parse = |extra: &str| Bindings::parse(&format!("{base}{extra}"));
    assert!(parse("auth = \"basic\"\nusername = { value = \"bot@acme\" }\n").is_ok());
    let split = format!(
        "auth = \"basic\"\nfield = \"pass\"\nusername = {{ secret_id = \"{other}\", field = \"user\" }}\n"
    );
    let b = parse(&split).unwrap();
    assert_eq!(b.bindings[0].secret_ids().len(), 2);
    assert!(
        b.binds(other.parse().unwrap()),
        "a username secret is bound, never pinned"
    );
    assert_eq!(
        b.relay_for(other.parse().unwrap())
            .unwrap()
            .secret_id
            .to_string(),
        SECRET
    );
    assert!(parse("auth = \"query\"\nparam = \"api_key\"\n").is_ok());
    assert!(
            parse("auth = \"oauth_client\"\nclient_id = { value = \"c\" }\ntoken_url = \"https://auth.example.com/token\"\n")
                .is_ok()
        );
    let field = |extra: &str| match parse(extra) {
        Err(ConfigError::Binding { field, .. }) => field,
        other => panic!("{other:?}"),
    };
    assert_eq!(field("auth = \"basic\"\n"), "username");
    assert_eq!(
        field(&format!(
            "auth = \"basic\"\nusername = {{ value = \"u\", secret_id = \"{other}\" }}\n"
        )),
        "username"
    );
    assert_eq!(
        field("auth = \"basic\"\nusername = { value = \"u\" }\nheader = \"X\"\n"),
        "auth"
    );
    assert_eq!(field("auth = \"query\"\nparam = \"a b\"\n"), "param");
    assert_eq!(
        field(
            "auth = \"oauth_client\"\nclient_id = { value = \"c\" }\ntoken_url = \"http://auth.example.com/token\"\n"
        ),
        "token_url"
    );
    assert_eq!(
        field("header = \"A\"\ntemplate = \"{secret}\"\nparam = \"k\"\n"),
        "auth"
    );
    assert_eq!(field("header = \"A\"\ntemplate = \"x\"\n"), "template");
}

#[test]
fn config_rejects_bad_bindings() {
    let bad_origins = [
        "api.example.com",
        "ftp://api.example.com",
        "https://api.example.com/v1",
        "https://user:pw@api.example.com",
        "https://api.example.com?x=1",
    ];
    for origin in bad_origins {
        let t = bindings_toml("").replace("https://api.example.com", origin);
        assert_eq!(
            load(&env(), &t).err(),
            Some(ConfigError::Binding {
                index: 0,
                field: "origin"
            }),
            "{origin}"
        );
    }
    let t = bindings_toml("").replace("{secret}", "no placeholder");
    assert_eq!(
        load(&env(), &t).err(),
        Some(ConfigError::Binding {
            index: 0,
            field: "template"
        })
    );
    let t = bindings_toml("").replace("Authorization", "Bad Header");
    assert_eq!(
        load(&env(), &t).err(),
        Some(ConfigError::Binding {
            index: 0,
            field: "header"
        })
    );
    let t = format!(
        "{}\n[[binding]]\nsecret_id = \"{SECRET}\"\norigin = \"https://b.example.com\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n",
        bindings_toml("")
    );
    assert_eq!(
        load(&env(), &t).err(),
        Some(ConfigError::Binding {
            index: 1,
            field: "secret_id"
        })
    );
    assert_eq!(
        load(&env(), "not toml [").err(),
        Some(ConfigError::BindingsUnreadable)
    );
    assert_eq!(
        load(&env(), &bindings_toml("unknown = 1")).err(),
        Some(ConfigError::BindingsUnreadable)
    );
}

const MCP_SECRET: &str = "0197c1f0-0000-7000-8000-0000000000aa";

fn mcp_toml(body: &str) -> String {
    format!(
        "org_id = \"{ORG}\"\n[[mcp_upstream]]\nname = \"github\"\nurl = \"https://api.githubcopilot.com/mcp/\"\nsecret_id = \"{MCP_SECRET}\"\nheader = \"Authorization\"\ntemplate = \"Bearer {{secret}}\"\n{body}"
    )
}

fn mcp_err(toml: &str) -> Option<ConfigError> {
    Bindings::parse(toml).err()
}

fn mcp_bad(field: &'static str) -> Option<ConfigError> {
    Some(ConfigError::McpUpstream { index: 0, field })
}

#[test]
fn mcp_upstream_parses_with_defaults_and_rules() {
    let b = Bindings::parse(&mcp_toml(
            "default = \"deny\"\n[mcp_upstream.tools]\nlist_issues = \"allow\"\ncreate_issue = \"hold\"\ndelete_repository = \"deny\"\n",
        ))
        .expect("valid");
    let m = &b.mcp_upstreams[0];
    assert_eq!(m.default, ToolDecision::Deny);
    assert_eq!(m.tools["create_issue"], ToolDecision::Hold);
    assert!(!m.allow_private_hosts);
    assert_eq!(m.version, 1);
    let d = Bindings::parse(&mcp_toml("")).unwrap();
    assert_eq!(d.mcp_upstreams[0].default, ToolDecision::Hide);
    assert!(d.mcp_upstreams[0].tools.is_empty());
}

#[test]
fn mcp_upstream_rejects_bad_fields() {
    for name in ["", "Github", "git_hub", "a b", &"x".repeat(33), "g\u{e9}"] {
        let t = mcp_toml("").replace("name = \"github\"", &format!("name = \"{name}\""));
        assert_eq!(mcp_err(&t), mcp_bad("name"), "{name:?}");
    }
    for url in [
        "http://api.example.com/mcp",
        "ftp://api.example.com/mcp",
        "https://user:pw@api.example.com/mcp",
        "https://api.example.com/mcp?x=1",
        "https://api.example.com/mcp#f",
        "api.example.com/mcp",
    ] {
        let t = mcp_toml("").replace("https://api.githubcopilot.com/mcp/", url);
        assert_eq!(mcp_err(&t), mcp_bad("url"), "{url}");
    }
    let t = mcp_toml("allow_private_hosts = true").replace(
        "https://api.githubcopilot.com/mcp/",
        "http://127.0.0.1:9000/mcp",
    );
    assert!(Bindings::parse(&t).is_ok());
    let t = mcp_toml("").replace("Authorization", "Bad Header");
    assert_eq!(mcp_err(&t), mcp_bad("header"));
    for tpl in ["no placeholder", "{secret}{secret}", "Bearer {secret}\\n"] {
        let t = mcp_toml("").replace("Bearer {secret}", tpl);
        assert_eq!(mcp_err(&t), mcp_bad("template"), "{tpl}");
    }
    let t = mcp_toml("[mcp_upstream.tools]\n\"bad name\" = \"allow\"\n");
    assert_eq!(mcp_err(&t), mcp_bad("tools"));
    assert_eq!(mcp_err(&mcp_toml("version = 0")), mcp_bad("version"));
    for bad in [
        "default = \"permit\"",
        "default = \"Allow\"",
        "[mcp_upstream.tools]\nx = \"maybe\"",
        "extra = 1",
    ] {
        assert_eq!(
            mcp_err(&mcp_toml(bad)),
            Some(ConfigError::BindingsUnreadable),
            "{bad}"
        );
    }
}

#[test]
fn mcp_upstream_names_and_secrets_are_unique() {
    let one = mcp_toml("");
    let dup_name = format!(
        "{one}\n[[mcp_upstream]]\nname = \"github\"\nurl = \"https://b.example.com/mcp\"\nsecret_id = \"{SECRET}\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n"
    );
    assert_eq!(
        mcp_err(&dup_name),
        Some(ConfigError::McpUpstream {
            index: 1,
            field: "name"
        })
    );
    let dup_secret = format!(
        "{one}\n[[mcp_upstream]]\nname = \"other\"\nurl = \"https://b.example.com/mcp\"\nsecret_id = \"{MCP_SECRET}\"\nheader = \"X-Key\"\ntemplate = \"{{secret}}\"\n"
    );
    assert_eq!(
        mcp_err(&dup_secret),
        Some(ConfigError::McpUpstream {
            index: 1,
            field: "secret_id"
        })
    );
}

fn org_doc(upstreams: serde_json::Value) -> Result<Bindings, ConfigError> {
    let body = serde_json::json!({"org_id": ORG, "mcp_upstream": upstreams});
    Bindings::from_control_plane(&serde_json::to_vec(&body).unwrap())
}

const SERVER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000f1);

fn mcp_secret() -> Uuid {
    MCP_SECRET.parse().unwrap()
}

#[test]
fn mcp_server_from_the_org_document_parses_with_and_without_a_credential() {
    let b = org_doc(serde_json::json!([
        {
            "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
            "require_secret_grant": true, "secret_id": MCP_SECRET, "version": 2,
            "header": "Authorization", "template": "Bearer {secret}"
        },
        {
            "name": "docs", "server_id": Uuid::from_u128(2), "url": "https://docs.example.com/mcp",
            "require_secret_grant": false
        }
    ]))
    .expect("valid");
    let gh = &b.mcp_upstreams[0];
    assert_eq!(gh.server_id, Some(SERVER));
    assert!(gh.require_secret_grant);
    let c = gh.credential().expect("credential");
    assert_eq!(
        (c.secret_id, c.version, c.header, c.template),
        (mcp_secret(), 2, "Authorization", "Bearer {secret}")
    );
    assert_eq!(gh.gate(), McpGate::Grant(mcp_secret()));
    assert!(b.binds(mcp_secret()));

    // `auth: none`: no credential, the rules gate it.
    let docs = &b.mcp_upstreams[1];
    assert!(docs.credential().is_none());
    assert!(!docs.require_secret_grant);
    assert_eq!(docs.gate(), McpGate::Rules);
    assert!(docs.tools.is_empty());

    // `require_secret_grant` defaults to false; with a credential, the rules still gate it.
    let b = org_doc(serde_json::json!([{
        "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
        "secret_id": MCP_SECRET, "header": "Authorization", "template": "Bearer {secret}"
    }]))
    .unwrap();
    assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Rules);
    assert_eq!(b.mcp_upstreams[0].version, 1);
}

#[test]
fn mcp_server_needs_all_of_the_credential_or_none() {
    let full = serde_json::json!({
        "name": "github", "server_id": SERVER, "url": "https://api.githubcopilot.com/mcp/",
        "require_secret_grant": false, "secret_id": MCP_SECRET,
        "header": "Authorization", "template": "Bearer {secret}"
    });
    for (drop, field) in [
        (vec!["secret_id"], "secret_id"),
        (vec!["secret_id", "header"], "secret_id"),
        (vec!["secret_id", "template"], "secret_id"),
        (vec!["header"], "header"),
        (vec!["header", "template"], "header"),
        (vec!["template"], "template"),
    ] {
        let mut u = full.clone();
        for k in &drop {
            u.as_object_mut().unwrap().remove(*k);
        }
        assert_eq!(
            org_doc(serde_json::json!([u])).err(),
            mcp_bad(field),
            "{drop:?}"
        );
    }
    // A credential's header and template are still checked.
    let mut u = full.clone();
    u["template"] = "no placeholder".into();
    assert_eq!(org_doc(serde_json::json!([u])).err(), mcp_bad("template"));
    // An org's server is decided by its rules, never by a static table.
    let mut u = full.clone();
    u["tools"] = serde_json::json!({"list": "allow"});
    assert_eq!(org_doc(serde_json::json!([u])).err(), mcp_bad("tools"));
    // Unknown fields are refused.
    let mut u = full.clone();
    u["extra"] = 1.into();
    assert_eq!(
        org_doc(serde_json::json!([u])).err(),
        Some(ConfigError::BindingsUnreadable)
    );
    // A server that asks for a grant but has no secret lets nobody in.
    let b = org_doc(serde_json::json!([{
        "name": "docs", "server_id": SERVER, "url": "https://docs.example.com/mcp",
        "require_secret_grant": true
    }]))
    .unwrap();
    assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Closed);
}

#[test]
fn mcp_upstream_in_a_config_file_still_needs_its_credential() {
    let none = format!(
        "org_id = \"{ORG}\"\n[[mcp_upstream]]\nname = \"docs\"\nurl = \"https://docs.example.com/mcp\"\n"
    );
    assert_eq!(mcp_err(&none), mcp_bad("secret_id"));
    let t = mcp_toml("").replace("header = \"Authorization\"\n", "");
    assert_eq!(mcp_err(&t), mcp_bad("header"));
    let t = mcp_toml("").replace("template = \"Bearer {secret}\"\n", "");
    assert_eq!(mcp_err(&t), mcp_bad("template"));
    let b = Bindings::parse(&mcp_toml("")).unwrap();
    assert_eq!(b.mcp_upstreams[0].server_id, None);
    assert_eq!(b.mcp_upstreams[0].gate(), McpGate::Grant(mcp_secret()));
}

#[test]
fn mcp_upstream_error_never_shows_a_value() {
    let t = mcp_toml("").replace("Bearer {secret}", "tok-12345-no-placeholder");
    let e = mcp_err(&t).unwrap().to_string();
    assert_eq!(e, "mcp upstream #0 has an invalid `template`");
    assert!(!e.contains("tok-12345"));
}
