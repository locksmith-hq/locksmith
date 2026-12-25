//! `smith run --server` against a stand-in server: the values reach the command and nothing else, a refusal starts no
//! command, and an agent gets nothing.
#![cfg(unix)]
mod common;

use std::path::{Path, PathBuf};
use std::process::Output;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::Home;
use ls_envelope::{SealPublicKey, SecretBytes, ShareBinding, seal_share};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const IDENTITY: &str = "eyJhbGciOiJSUzI1NiJ9.IDENTITY_CANARY_0123456789.SIG";
const TOKEN: &str = "eyJhbGciOiJNTC1EU0EifQ.JOB_CANARY_0123456789.SIG";
const TRUST: &str = "lst_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const KEY: &str = "lssk_KEYCANARY0123456789";
const VALUE: &str = "sk_live_canary_value_0123456789";

/// The read route: gives `secrets` sealed to the key the request sends, those named or all of them.
struct Reads(Vec<(&'static str, Vec<u8>)>);

impl Respond for Reads {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            (&body["project"], &body["environment"]),
            (&json!("shop"), &json!("production"))
        );
        let key = STANDARD
            .decode(body["public_key"].as_str().unwrap())
            .unwrap();
        let key = SealPublicKey::from_bytes(&key).unwrap();
        let named = body["secrets"].as_array();
        let items: Vec<Value> = self
            .0
            .iter()
            .enumerate()
            .filter(|(_, (name, _))| named.is_none_or(|n| n.contains(&json!(name))))
            .map(|(i, (name, value))| {
                let binding = ShareBinding {
                    org_id: [1; 16],
                    bind_id: [u8::try_from(i).unwrap() + 2; 16],
                    version: 3,
                };
                let sealed = seal_share(&binding, &key, &SecretBytes::new(value.clone())).unwrap();
                json!({
                    "name": name, "version": 3, "bind_ref": URL_SAFE_NO_PAD.encode(binding.bind_id),
                    "ciphertext": STANDARD.encode(sealed.ciphertext),
                    "wrapped_dek": STANDARD.encode(sealed.wrapped_dek),
                })
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({
            "org_ref": URL_SAFE_NO_PAD.encode([1u8; 16]), "items": items,
            "left_out": [{ "name": "EMPTY", "reason": "no_value" }],
        }))
    }
}

/// A server that signs the job in and answers its read with `reads`.
async fn server(reads: impl Respond + 'static) -> MockServer {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/idtoken"))
        // Always this server's own address: nothing in the job can change it.
        .and(query_param("audience", format!("{}/v1/oauth", s.uri())))
        .and(header("authorization", "Bearer runner"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "value": IDENTITY })))
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/service-account-tokens"))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(
                (&body["trust"], &body["token"]),
                (&json!(TRUST), &json!(IDENTITY))
            );
            ResponseTemplate::new(200)
                .set_body_json(json!({ "access_token": TOKEN, "first_use": true }))
        })
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/service-account-tokens/api-key"))
        .respond_with(|req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["api_key"], json!(KEY));
            ResponseTemplate::new(200)
                .set_body_json(json!({ "access_token": TOKEN, "first_use": true }))
        })
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/service-account-reads"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(reads)
        .mount(&s)
        .await;
    s
}

fn values() -> Reads {
    Reads(vec![
        ("API_KEY", VALUE.into()),
        ("LD_PRELOAD", b"/tmp/evil.so".to_vec()),
        ("BINARY", vec![b'x', 0, 0xff, b'y']),
    ])
}

/// A repository whose `.locksmith.toml` is `binding`, or that has none.
fn repo(h: &Home, binding: Option<&str>) -> PathBuf {
    let dir = h.0.join("repo");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    if let Some(b) = binding {
        std::fs::write(dir.join(".locksmith.toml"), b).unwrap();
    }
    dir
}

async fn smith(
    s: &MockServer,
    h: &Home,
    cwd: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> Output {
    let mut all = vec!["run", "--server"];
    all.extend_from_slice(args);
    let mut c = h.cmd(&all);
    c.current_dir(cwd)
        .env("LOCKSMITH_CONTROL_PLANE_URL", s.uri())
        .env("LOCKSMITH_TRUST", TRUST)
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("{}/idtoken", s.uri()),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner")
        .env_remove("LOCKSMITH_IDENTITY_TOKEN")
        .env_remove("LOCKSMITH_IDENTITY_TOKEN_FILE");
    for (k, v) in env {
        c.env(k, v);
    }
    let o = tokio::task::spawn_blocking(move || {
        let mut child = c.spawn().unwrap();
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    for canary in [VALUE, "IDENTITY_CANARY", "JOB_CANARY", "KEYCANARY"] {
        assert!(!text(&o).contains(canary), "{}", text(&o));
    }
    o
}

fn text(o: &Output) -> String {
    let s = String::from_utf8_lossy;
    format!("{}{}", s(&o.stdout), s(&o.stderr))
}

const SHOP: [&str; 4] = ["--project", "shop", "--env", "production"];

#[tokio::test(flavor = "multi_thread")]
async fn the_command_gets_the_named_values_and_its_output_is_redacted() {
    let s = server(values()).await;
    let h = Home::new();
    let dir = repo(
        &h,
        Some("project = \"shop\"\nenv = \"production\"\nkeys = [\"API_KEY\"]\n"),
    );
    let check = format!(
        "[ \"$API_KEY\" = {VALUE} ] && [ -z \"$BINARY$LOCKSMITH_TRUST\" ] && echo \"is $API_KEY\"; exit 7"
    );
    let o = smith(&s, &h, &dir, &["--", "sh", "-c", &check], &[]).await;
    assert_eq!(o.status.code(), Some(7), "{}", text(&o));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim(),
        "is [REDACTED:API_KEY]"
    );
    let asked = s.received_requests().await.unwrap();
    let read: Value = serde_json::from_slice(&asked.last().unwrap().body).unwrap();
    assert_eq!(read["secrets"], json!(["API_KEY"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_whole_environment_leaves_out_a_name_that_would_run_code() {
    let s = server(Reads(vec![
        ("API_KEY", VALUE.into()),
        ("LD_PRELOAD", b"/tmp/evil.so".to_vec()),
    ]))
    .await;
    let h = Home::new();
    let dir = repo(&h, None);
    let mut args = SHOP.to_vec();
    args.extend(["--", "sh", "-c", "echo \"$API_KEY:$LD_PRELOAD.\""]);
    let o = smith(&s, &h, &dir, &args, &[]).await;
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout).trim(),
        "[REDACTED:API_KEY]:."
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("LD_PRELOAD") && err.contains("EMPTY"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn files_hold_the_values_only_while_the_command_runs() {
    let s = server(values()).await;
    let h = Home::new();
    let dir = repo(&h, None);
    let mut args = SHOP.to_vec();
    args.extend(["--only", "API_KEY,BINARY", "--files", "--", "sh", "-c"]);
    let check = format!("[ \"$(cat $API_KEY)\" = {VALUE} ] && wc -c < $BINARY && echo $API_KEY");
    args.push(&check);
    let o = smith(&s, &h, &dir, &args, &[]).await;
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    assert_eq!(lines[0], "4");
    assert!(lines[1].ends_with("/API_KEY"), "{out}");
    assert!(!Path::new(lines[1]).parent().unwrap().exists());

    // Without files, a value a variable can't carry stops the command.
    let mut args = SHOP.to_vec();
    args.extend(["--only", "BINARY", "--", "echo", "started"]);
    let o = smith(&s, &h, &dir, &args, &[]).await;
    assert!(
        !o.status.success() && !text(&o).contains("started"),
        "{}",
        text(&o)
    );
    assert!(text(&o).contains("--files"), "{}", text(&o));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_gets_nothing_and_nothing_is_asked_for() {
    let s = server(values()).await;
    let h = Home::new();
    let dir = repo(&h, None);
    let mut args = SHOP.to_vec();
    args.extend(["--", "echo", "started"]);
    for env in [
        ("CLAUDECODE", "1"),
        ("CODEX_SANDBOX", "x"),
        ("AI_AGENT", "1"),
    ] {
        let o = smith(&s, &h, &dir, &args, &[env]).await;
        assert!(
            !o.status.success() && !text(&o).contains("started"),
            "{}",
            text(&o)
        );
        assert!(text(&o).contains(env.0), "{}", text(&o));
    }
    assert!(s.received_requests().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_or_a_missing_setting_starts_no_command() {
    let refusal = json!({ "detail": "This service account can't read these secrets: DB_URL" });
    let s = server(ResponseTemplate::new(403).set_body_json(refusal)).await;
    let h = Home::new();
    let dir = repo(&h, None);
    let run = async |cwd: &Path, args: &[&str], env: &[(&str, &str)]| {
        let mut all = args.to_vec();
        all.extend(["--", "echo", "started"]);
        let o = smith(&s, &h, cwd, &all, env).await;
        assert!(
            !o.status.success() && !text(&o).contains("started"),
            "{}",
            text(&o)
        );
        text(&o)
    };
    let said = run(&dir, &SHOP, &[]).await;
    assert!(said.contains("(403)") && said.contains("DB_URL"), "{said}");

    let asked = s.received_requests().await.unwrap().len();
    assert!(
        run(&dir, &["--env", "production"], &[])
            .await
            .contains("--project")
    );
    for (env, part) in [
        (("LOCKSMITH_TRUST", "lsw_abc"), "lst_"),
        (
            ("LOCKSMITH_CONTROL_PLANE_URL", "http://ls.example"),
            "https",
        ),
        (("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""), "id-token: write"),
    ] {
        let said = run(&dir, &SHOP, &[env]).await;
        assert!(said.contains(part), "{said}");
    }
    let mut named = SHOP.to_vec();
    named.extend(["--only", "../x"]);
    assert!(run(&dir, &named, &[]).await.contains("name of a variable"));
    // A binding with no keys means nobody chose: not everything.
    let empty = repo(
        &h,
        Some("project = \"shop\"\nenv = \"production\"\nkeys = []\n"),
    );
    assert!(run(&empty, &[], &[]).await.contains("lists no `keys`"));
    assert_eq!(s.received_requests().await.unwrap().len(), asked);
}

#[tokio::test(flavor = "multi_thread")]
async fn other_platforms_give_the_identity_token_in_a_variable_or_a_file() {
    let s = server(values()).await;
    let h = Home::new();
    let dir = repo(&h, None);
    let file = h.0.join("identity");
    std::fs::write(&file, IDENTITY).unwrap();
    let none = ("ACTIONS_ID_TOKEN_REQUEST_URL", "");
    let mut args = SHOP.to_vec();
    // The command does not get the identity token.
    args.extend([
        "--only",
        "API_KEY",
        "--",
        "sh",
        "-c",
        "echo \"got:$LOCKSMITH_IDENTITY_TOKEN\"",
    ]);
    for env in [
        ("LOCKSMITH_IDENTITY_TOKEN", IDENTITY),
        ("LOCKSMITH_IDENTITY_TOKEN_FILE", file.to_str().unwrap()),
    ] {
        let o = smith(&s, &h, &dir, &args, &[none, env]).await;
        assert!(o.status.success(), "{}", text(&o));
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "got:");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_an_identity_token_uses_an_api_key_and_the_command_does_not_get_it() {
    let s = server(values()).await;
    let h = Home::new();
    let dir = repo(&h, None);
    let mut args = SHOP.to_vec();
    let check = format!("[ \"$API_KEY\" = {VALUE} ] && echo \"got:$LOCKSMITH_API_KEY\"");
    args.extend(["--only", "API_KEY", "--", "sh", "-c", &check]);
    let key = ("LOCKSMITH_API_KEY", KEY);
    let o = smith(&s, &h, &dir, &args, &[("LOCKSMITH_TRUST", ""), key]).await;
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "got:");
    let routes = async || -> Vec<String> {
        let asked = s.received_requests().await.unwrap();
        asked.iter().map(|r| r.url.path().to_owned()).collect()
    };
    assert_eq!(
        routes().await,
        [
            "/v1/service-account-tokens/api-key",
            "/v1/service-account-reads"
        ]
    );
    // With a trust too, the trust is used and the key stays here.
    let o = smith(&s, &h, &dir, &args, &[key]).await;
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(routes().await[3], "/v1/service-account-tokens");
    // An agent gets nothing with it, and a user's key reads nothing.
    let asked = routes().await.len();
    for env in [
        vec![("LOCKSMITH_TRUST", ""), key, ("CLAUDECODE", "1")],
        vec![
            ("LOCKSMITH_TRUST", ""),
            ("LOCKSMITH_API_KEY", "lsuk_KEYCANARY"),
        ],
    ] {
        let o = smith(&s, &h, &dir, &args, &env).await;
        assert!(!o.status.success(), "{}", text(&o));
    }
    assert_eq!(routes().await.len(), asked);
}
