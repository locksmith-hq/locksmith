//! `smith gcp run`: what the command it runs can read, and what nobody else can. The gateway is a stub. The commands
//! are shell scripts that ask as Google's libraries do.
#![cfg(unix)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::process::{Output, Stdio};

use common::Home;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AGENT: &str = "eyJhbGciOiJFZERTQSJ9.TOKEN_CANARY_PAYLOAD_0123456789.SIGNATURE_CANARY_abcdef";
const TOKEN: &str = "ya29.GOOGLE_CANARY_0123456789";
const RENEWED: &str = "ya29.RENEWED_CANARY_0123456789";
const ACCOUNT: &str = "reports@acme-prod.iam.gserviceaccount.com";
const ROLE: &str = "01a25c6d-0000-7000-8000-000000000001";

/// Asks the metadata server for `$1` as a Google library does.
const ASK: &str = r#"ask() { curl -sS --noproxy '*' -H 'Metadata-Flavor: Google' "http://$GCE_METADATA_HOST$1"; echo; }; "#;

fn login(home: &Home, gateway: &str) {
    let p = home.0.join("agent.json");
    let doc = serde_json::json!({
        "access_token": AGENT, "expires_at_unix": 4_102_444_800_u64,
        "control_plane_url": "http://127.0.0.1:1", "gateway_url": gateway,
    });
    std::fs::write(&p, doc.to_string()).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn token(value: &str, expires_in: u64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(serde_json::json!({
        "access_token": value, "token_type": "Bearer", "expires_in": expires_in,
        "expires_at": "2030-01-01T00:15:00Z", "service_account": ACCOUNT,
    }))
}

async fn gateway(first: ResponseTemplate) -> MockServer {
    let gw = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/gcp/credentials"))
        .and(header("authorization", format!("Bearer {AGENT}").as_str()))
        .respond_with(first)
        .up_to_n_times(1)
        .mount(&gw)
        .await;
    gw
}

async fn smith(home: &Home, args: &[&str], script: &str) -> Output {
    let mut all = vec!["gcp", "run"];
    all.extend_from_slice(args);
    let script = format!("{ASK}{script}");
    all.extend_from_slice(&["--", "sh", "-c", &script]);
    let mut c = home.cmd(&all);
    c.env("HOME", &home.0)
        .env("GOOGLE_APPLICATION_CREDENTIALS", "/a/key.json")
        .env("GOOGLE_CLOUD_KEYFILE_JSON", "/a/key.json")
        .env("GCLOUD_KEYFILE_JSON", "/a/key.json")
        .env("GOOGLE_BACKEND_CREDENTIALS", "/a/key.json")
        .env("NO_PROXY", "internal.example")
        .env_remove("CLOUDSDK_CONFIG");
    tokio::task::spawn_blocking(move || {
        let mut child = c.spawn().unwrap();
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The folders of token files under the test's home.
fn left_behind(home: &Home) -> usize {
    std::fs::read_dir(&home.0)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("gcp-"))
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_finds_the_token_where_google_s_libraries_and_gcloud_look() {
    let gw = gateway(token(TOKEN, 900)).await;
    let home = Home::new();
    login(&home, &gw.uri());
    let o = smith(
        &home,
        &["--duration-secs", "900"],
        r#"ask '/computeMetadata/v1/instance/service-accounts/default/token?scopes=x'
           ask '/computeMetadata/v1/instance/service-accounts/default/?recursive=true'
           ask /computeMetadata/v1/project/project-id
           ask /computeMetadata/v1/universe/universe-domain
           cat "$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"; echo
           ls -l "$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE" | cut -c1-10
           echo "key=[$(env | grep -c /a/key.json)] ip=$([ "$GCE_METADATA_IP" = "$GCE_METADATA_HOST" ] && echo same) $METADATA_SERVER_DETECTION $NO_PROXY"
           exit 7"#,
    )
    .await;
    assert_eq!(o.status.code(), Some(7), "{}", err(&o));
    let text = out(&o);
    let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
    let answer: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(answer["access_token"], TOKEN);
    assert_eq!(answer["token_type"], "Bearer");
    assert!((880..=900).contains(&answer["expires_in"].as_u64().unwrap()));
    let about: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(about["email"], ACCOUNT);
    assert_eq!(
        lines[2..],
        [
            "acme-prod",
            "googleapis.com",
            TOKEN,
            "-rw-------",
            "key=[0] ip=same assume-present internal.example,127.0.0.1",
        ]
    );
    assert!(!err(&o).contains("CANARY"));
    assert_eq!(left_behind(&home), 0, "the token file is gone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_about_to_end_is_replaced_and_a_refusal_ends_it() {
    let gw = gateway(token(TOKEN, 3)).await;
    Mock::given(method("POST"))
        .and(path("/v1/gcp/credentials"))
        .respond_with(token(RENEWED, 900))
        .mount(&gw)
        .await;
    let home = Home::new();
    login(&home, &gw.uri());
    let ask = "ask /computeMetadata/v1/instance/service-accounts/default/token";
    let o = smith(
        &home,
        &[],
        &format!("{ask}; sleep 3; {ask}; cat \"$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE\""),
    )
    .await;
    let text = out(&o);
    assert_eq!(text.matches(RENEWED).count(), 2, "{text}{}", err(&o));
    assert_eq!(text.matches(TOKEN).count(), 1, "{text}");

    // The gateway stops handing them out: the last one is used until it ends, and then there is none.
    let gw = gateway(token(TOKEN, 2)).await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(403).set_body_json(
            serde_json::json!({ "error": "approval_required", "message": "SERVER_CANARY" }),
        ))
        .mount(&gw)
        .await;
    login(&home, &gw.uri());
    let o = smith(&home, &[], &format!("{ask}; sleep 3; {ask}; echo end")).await;
    let text = out(&o);
    assert_eq!(text.matches(TOKEN).count(), 1, "{text}");
    assert!(text.trim_end().ends_with("end"));
    let said = err(&o);
    assert_eq!(said.matches("once it is approved").count(), 1, "{said}");
    assert!(!err(&o).contains("CANARY"));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_command_and_what_it_starts_are_answered() {
    let gw = gateway(token(TOKEN, 900)).await;
    let home = Home::new();
    login(&home, &gw.uri());
    let mut c = home.cmd(&[
        "gcp",
        "run",
        "--",
        "sh",
        "-c",
        r#"echo "$GCE_METADATA_HOST"; read -r _
           p=/computeMetadata/v1/instance/service-accounts/default/token
           get() { curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' "$@" "http://$GCE_METADATA_HOST$p"; }
           get
           get -H 'Metadata-Flavor: Google' -H 'X-Forwarded-For: 10.0.0.1'
           get -H 'Metadata-Flavor: Google' -H 'Host: attacker.example'
           get -H 'Metadata-Flavor: Google' -X POST
           p=/computeMetadata/v1/instance/service-accounts/default/identity
           get -H 'Metadata-Flavor: Google'"#,
    ]);
    c.stdout(Stdio::piped());
    let text = tokio::task::spawn_blocking(move || {
        let mut child = c.spawn().unwrap();
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut addr = String::new();
        std::io::BufRead::read_line(&mut stdout, &mut addr).unwrap();
        // This test is not a process the command started.
        let mut s = TcpStream::connect(addr.trim()).unwrap();
        write!(
            s,
            "GET /computeMetadata/v1/instance/service-accounts/default/token HTTP/1.1\r\n\
             Host: {}\r\nMetadata-Flavor: Google\r\n\r\n",
            addr.trim()
        )
        .unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert!(text.starts_with("HTTP/1.1 403"), "{text}");
        assert!(!text.contains(TOKEN));
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        child.wait().unwrap();
        rest
    })
    .await
    .unwrap();
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        ["403", "403", "403", "405", "404"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cloud_role_is_named_by_its_name_and_the_person_s_own_login_is_pointed_out() {
    let gw =
        gateway(ResponseTemplate::new(403).set_body_json(
            serde_json::json!({ "error": "approval_required", "message": "CANARY" }),
        ))
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/grants"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "agent_id": ROLE,
            "grants": [
                { "secret_id": ROLE, "secret_name": "GCP_REPORTS", "mode": "relay" },
                { "secret_id": ROLE, "secret_name": "GCP_REPORTS", "mode": "delegate" },
            ],
        })))
        .mount(&gw)
        .await;
    let home = Home::new();
    login(&home, &gw.uri());

    // Refused: the command does not run, and the gateway's words stay out.
    let o = smith(&home, &[], "echo ran").await;
    assert!(!o.status.success());
    assert!(!out(&o).contains("ran"));
    assert!(err(&o).contains("once it is approved"), "{}", err(&o));
    assert!(!err(&o).contains("CANARY"));

    Mock::given(method("POST"))
        .and(body_partial_json(serde_json::json!({ "secret_id": ROLE })))
        .respond_with(token(TOKEN, 900))
        .mount(&gw)
        .await;
    let own = home.0.join(".config/gcloud");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("application_default_credentials.json"), "{}").unwrap();
    let o = smith(
        &home,
        &["--secret-id", "GCP_REPORTS", "--project", "other"],
        "ask /computeMetadata/v1/project/project-id",
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(out(&o).trim(), "other");
    assert!(err(&o).contains("application-default revoke"));

    let o = smith(&home, &["--secret-id", "NOT_MINE"], "echo ran").await;
    assert!(err(&o).contains("not granted"), "{}", err(&o));
}
