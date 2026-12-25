//! The commands of a signed-in user, through the real binary: sign in with a device code, list and revoke on the
//! server, make a support bundle, sign out. The tokens live where they do on a desktop (`common/desktop.rs`; skipped
//! where `dbus-daemon` is not installed). The Locksmith server and the sign-in service are a wiremock.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/desktop.rs"]
mod desktop;

use std::collections::HashMap;
use std::io::Read as _;
use std::process::Command;

use common::Home;
use desktop::{Desktop, desktop};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn smith(d: &Desktop, home: &Home, args: &[&str]) -> (i32, String, String) {
    d.smith(home, args, "").await
}

fn answer(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(v)
}

/// A server with a gateway: Ada's "Terminal" agent can use two secrets, one of them with an address.
async fn gateway() -> MockServer {
    let s = MockServer::start().await;
    let at = |p: &str| format!("{}{p}", s.uri());
    let on = |m: &str, p: &str| Mock::given(method(m)).and(path(p));
    let agent = || header("authorization", "Bearer CANARY-AGENT");
    let grant = |id: char, name: &str, origin: Value| {
        json!({ "secret_id": format!("00000000-0000-4000-8000-00000000000{id}"), "secret_name": name,
                "project": "shop", "environment": "dev", "mode": "relay", "expires_at": null,
                "allowed_origin": origin, "current_version": 3 })
    };
    for m in [
        on("GET", "/config.json").respond_with(answer(json!({ "oidcIssuer": at("/realm") }))),
        on("GET", "/realm/.well-known/openid-configuration").respond_with(answer(json!({
            "issuer": at("/realm"), "token_endpoint": at("/token"),
            "device_authorization_endpoint": at("/device") }))),
        on("POST", "/device").respond_with(answer(json!({
            "device_code": "dev", "user_code": "WDJB-MJHT", "verification_uri": at("/activate"),
            "expires_in": 60, "interval": 1 }))),
        on("POST", "/token").respond_with(answer(json!({
            "access_token": "CANARY-2", "token_type": "Bearer", "expires_in": 600 }))),
        // Each token is near its end when it comes, so each call needs another.
        on("POST", "/v1/me/agent-tokens")
            .and(header("authorization", "Bearer CANARY-2"))
            .and(header("x-locksmith-org", "org_a"))
            .and(body_string_contains("\"client\":\"terminal\""))
            .respond_with(answer(
                json!({ "access_token": "CANARY-AGENT", "expires_in": 31,
                                          "gateway_url": s.uri() }),
            )),
        on("GET", "/v1/grants").and(agent()).respond_with(answer(
            json!({ "agent_id": "a", "grants": [
            grant('a', "OPENAI_API_KEY", json!("https://api.openai.com")),
            grant('b', "SIGNING_KEY", Value::Null),
        ] }),
        )),
        on("POST", "/v1/relay")
            .and(agent())
            .and(body_string_contains("/v1/refused"))
            .respond_with(
                ResponseTemplate::new(403).set_body_json(json!({ "error": "limit_denied" })),
            ),
        on("POST", "/v1/relay")
            .and(agent())
            .respond_with(answer(json!({
            "status": 201, "headers": [["x-from", "openai"]], "body": "made" }))),
    ] {
        m.mount(&s).await;
    }
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_command_uses_a_secret_it_never_holds() {
    let Some(d) = desktop().await else { return };
    let (s, home) = (gateway().await, Home::new());
    let run = async |script: &str| {
        let at = ["--org", "org_a", "--project", "shop", "--env", "dev"];
        let args = [&["run", "--server"], &at[..], &["--", "sh", "-c", script]].concat();
        smith(&d, &home, &args).await
    };
    let (code, _, err) = run("echo started").await;
    assert!(code != 0 && err.contains("smith login --user"), "{err}");
    let uri = s.uri();
    let sign_in = ["login", "--user", "--control-plane-url", &uri];
    let (code, out, err) = smith(&d, &home, &sign_in).await;
    assert_eq!(code, 0, "{out}{err}");

    let call = r#"curl -sS -w ' %{http_code}' -H "Authorization: Bearer $OPENAI_API_KEY" "#;
    let script = format!(
        "env | grep -c ^LOCKSMITH_; echo \"$OPENAI_API_KEY.$SIGNING_KEY.\"; {call} -d '{{\"n\":1}}' \"$OPENAI_BASE_URL/files?a=1\"; exit 7"
    );
    let (code, out, err) = run(&script).await;
    assert_eq!(code, 7, "{out}{err}");
    assert_eq!(
        out, "0\nlocksmith_placeholder_OPENAI_API_KEY..\nmade 201",
        "{err}"
    );
    assert!(
        err.contains("SIGNING_KEY") && err.contains("binding"),
        "{err}"
    );
    let asked = s.received_requests().await.unwrap();
    let sent: Value = serde_json::from_slice(&asked.last().unwrap().body).unwrap();
    assert_eq!(sent["url"], "https://api.openai.com/v1/files?a=1");
    assert_eq!(
        (&sent["method"], &sent["body"]),
        (&json!("POST"), &json!("{\"n\":1}"))
    );
    assert!(!sent.to_string().contains("placeholder"), "{sent}");
    // So a rotation reaches a command that is running: the gateway takes the newest.
    assert!(sent.get("version").is_none(), "{sent}");
    // No sign-in of the agent is left on the computer.
    let kept = std::fs::read_dir(home.0.join("config/agents")).map_or(0, |f| {
        f.flatten().filter(|f| f.file_name() != "device").count()
    });
    assert_eq!(kept, 0);

    let refused = format!("{call} \"$OPENAI_BASE_URL/refused\"");
    let (_, out, err) = run(&refused).await;
    assert!(
        out.ends_with(" 502") && out.contains("limit_denied"),
        "{out}"
    );
    assert!(err.contains("OPENAI_API_KEY: "), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn another_program_cannot_use_a_commands_access() {
    let Some(d) = desktop().await else { return };
    let (s, home) = (gateway().await, Home::new());
    let uri = s.uri();
    let sign_in = ["login", "--user", "--control-plane-url", &uri];
    assert_eq!(smith(&d, &home, &sign_in).await.0, 0);
    let (file, done) = (home.0.join("url"), home.0.join("done"));
    let script = format!(
        "echo $OPENAI_BASE_URL > {0}.new; mv {0}.new {0}; \
         curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: evil.test' $OPENAI_BASE_URL/x; \
         for i in $(seq 100); do [ -e {1} ] && break; sleep 0.1; done",
        file.display(),
        done.display()
    );
    let args = [
        "run",
        "--server",
        "--org",
        "org_a",
        "--project",
        "shop",
        "--env",
        "dev",
        "--",
        "sh",
        "-c",
        &script,
    ];
    let outside = async {
        let url = loop {
            match std::fs::read_to_string(&file) {
                Ok(u) => break u,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        };
        let o = tokio::task::spawn_blocking(move || {
            Command::new("curl")
                .args(["-s", "--noproxy", "*", url.trim()])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        std::fs::write(&done, "").unwrap();
        String::from_utf8(o.stdout).unwrap()
    };
    let ((code, out, err), said) = tokio::join!(smith(&d, &home, &args), outside);
    assert_eq!((code, out.as_str()), (0, "403"), "{err}");
    assert!(said.contains("only the command"), "{said}");
    let asked = s.received_requests().await.unwrap();
    assert!(asked.iter().all(|r| r.url.path() != "/v1/relay"));
}

/// A server that signs in Ada with a device code and answers only to the renewed token.
async fn server() -> MockServer {
    let s = MockServer::start().await;
    let at = |p: &str| format!("{}{p}", s.uri());
    let get = |p: &str, v: Value| {
        Mock::given(method("GET"))
            .and(path(p))
            .respond_with(answer(v))
    };
    get("/config.json", json!({ "oidcIssuer": at("/realm") }))
        .mount(&s)
        .await;
    get(
        "/realm/.well-known/openid-configuration",
        json!({ "issuer": at("/realm"), "token_endpoint": at("/token"),
                "device_authorization_endpoint": at("/device"), "revocation_endpoint": at("/revoke") }),
    )
    .mount(&s)
    .await;
    let post = |p: &str, has: &str| {
        Mock::given(method("POST"))
            .and(path(p))
            .and(body_string_contains(has))
    };
    post("/device", "code_challenge_method=S256")
        .respond_with(answer(json!({
            "device_code": "dev", "user_code": "WDJB-MJHT", "verification_uri": at("/activate"),
            "expires_in": 60, "interval": 1
        })))
        .mount(&s)
        .await;
    // Ends within the margin in which smith renews it, so the next command does, and only that one.
    post("/token", "device_code=dev")
        .respond_with(answer(
            json!({ "access_token": "CANARY-1", "token_type": "Bearer",
                                     "expires_in": 5, "refresh_token": "CANARY-R1" }),
        ))
        .mount(&s)
        .await;
    post("/token", "refresh_token=CANARY-R1")
        .respond_with(answer(
            json!({ "access_token": "CANARY-2", "token_type": "Bearer",
                                     "expires_in": 600, "refresh_token": "CANARY-R2" }),
        ))
        .expect(1)
        .mount(&s)
        .await;
    post("/revoke", "token=CANARY-R2")
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&s)
        .await;
    let made = "2026-12-01T10:00:00Z";
    let secret = json!({ "id": "sec_1", "name": "STRIPE_KEY", "version_count": 3, "decoy": true,
                         "created_at": made, "updated_at": made });
    let session = |id: &str, state: &str| {
        json!({ "id": id, "agent_id": "agt_1", "agent_name": "deploy-bot", "state": state,
                "started_at": made, "last_seen_at": made, "calls": 12 })
    };
    for (p, v) in [
        (
            "/v1/me",
            json!({ "email": "ada@acme.test", "user_id": "usr_1" }),
        ),
        (
            "/v1/orgs",
            json!({ "items": [{ "id": "org_a", "name": "Acme" }] }),
        ),
        (
            "/v1/projects",
            json!({ "items": [{ "id": "prj_1", "name": "shop" }] }),
        ),
        (
            "/v1/projects/prj_1/environments",
            json!({ "items": [{ "id": "env_1", "name": "dev", "production": false },
                              { "id": "env_2", "name": "prod", "production": true }] }),
        ),
        (
            "/v1/projects/prj_1/environments/env_1/secrets",
            json!({ "items": [] }),
        ),
        (
            "/v1/projects/prj_1/environments/env_2/secrets",
            json!({ "items": [secret] }),
        ),
        (
            "/v1/agent-sessions",
            json!({ "items": [session("ses_1", "live"), session("ses_2", "ended")] }),
        ),
        ("/v1/install/update", json!({ "current": "0.1.1" })),
        ("/readyz", json!({})),
    ] {
        Mock::given(method("GET"))
            .and(path(p))
            .and(header("authorization", "Bearer CANARY-2"))
            .respond_with(answer(v))
            .mount(&s)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/v1/admin/diagnostics/logs/export"))
        .and(query_param("format", "ndjson"))
        .and(header("x-locksmith-org", "org_a"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"message\":\"started\",\"password\":\"hunter2-CANARY\"}\n"),
        )
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/agent-sessions/ses_1/revoke"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/agent-sessions/revoke-all"))
        .respond_with(answer(json!({ "revoked": 4 })))
        .expect(1)
        .mount(&s)
        .await;
    s
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_signs_in_works_on_the_server_and_signs_out() {
    let Some(d) = desktop().await else { return };
    let (s, home) = (server().await, Home::new());
    let uri = s.uri();

    let (code, out, _) = smith(&d, &home, &["whoami"]).await;
    assert!(code == 5 && out.contains("not signed in"), "{out}");
    let (code, _, err) = smith(&d, &home, &["server", "projects"]).await;
    assert!(code != 0 && err.contains("sign in first"), "{err}");

    let sign_in = ["login", "--user", "--control-plane-url", &uri];
    let (code, out, err) = smith(&d, &home, &sign_in).await;
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        err.contains("WDJB-MJHT") && err.contains("/activate"),
        "{err}"
    );
    for (_, (_, _, sealed, _)) in d.items.lock().unwrap().values() {
        assert!(!String::from_utf8_lossy(sealed).contains("CANARY"));
    }

    let (code, out, err) = smith(&d, &home, &["whoami"]).await;
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(out.trim(), format!("user:  ada@acme.test at {uri}"));

    // Each list, as text and as a document.
    let server = async |args: &[&str]| {
        let (code, out, err) = smith(&d, &home, &[&["server"], args].concat()).await;
        assert_eq!(code, 0, "{args:?}: {err}");
        out
    };
    let json = async |args: &[&str]| {
        let out = server(&[&["--json"], args].concat()).await;
        serde_json::from_str::<Value>(&out).unwrap()
    };
    assert_eq!(server(&["projects"]).await, "prj_1  shop\n");
    let envs = server(&["envs", "shop"]).await;
    assert_eq!(envs, "env_1  dev\nenv_2  prod  (production)\n");
    let secrets = server(&["secrets", "shop"]).await;
    assert!(
        secrets.starts_with("prod  STRIPE_KEY  v3  updated 2026-12-01"),
        "{secrets}"
    );
    let only_dev = ["secrets", "shop", "--env", "dev"];
    assert_eq!(server(&only_dev).await, "no secrets\n");
    let listed = json(&["secrets", "shop"]).await;
    assert_eq!(listed["secrets"][0]["environment"], "prod");
    // An agent may read this list: it must not learn which secret is a decoy.
    assert!(!listed.to_string().contains("decoy"), "{listed}");
    let live = server(&["sessions"]).await;
    assert!(
        live.contains("ses_1  deploy-bot  live") && !live.contains("ses_2"),
        "{live}"
    );
    assert!(live.contains("12 call(s)"), "{live}");
    let every = json(&["sessions", "--all"]).await;
    assert_eq!(every["sessions"].as_array().unwrap().len(), 2);

    // Ending one session needs its id; ending all needs a yes, and here nobody can give one.
    assert_eq!(server(&["revoke", "ses_1"]).await, "revoked 1 session(s)\n");
    let (code, _, err) = smith(&d, &home, &["server", "revoke", "--all"]).await;
    assert!(code != 0 && err.contains("nothing revoked"), "{err}");
    let all = server(&["revoke", "--all", "--yes"]).await;
    assert_eq!(all, "revoked 4 session(s)\n");

    // The bundle has the server's logs, scrubbed again here, and goes nowhere by itself.
    let bundle = home.0.join("bundle.tar.gz").display().to_string();
    let args = ["support-bundle", "--server", &uri, "--out", &bundle];
    let (code, out, err) = smith(&d, &home, &args).await;
    assert!(
        code == 0 && out.contains("Nothing was uploaded"),
        "{out}{err}"
    );
    let packed = std::fs::File::open(&bundle).unwrap();
    let mut files = HashMap::new();
    for e in tar::Archive::new(flate2::read::GzDecoder::new(packed))
        .entries()
        .unwrap()
    {
        let mut e = e.unwrap();
        let name = e.path().unwrap().display().to_string();
        let mut text = String::new();
        e.read_to_string(&mut text).unwrap();
        assert!(!text.contains("CANARY"), "{name}");
        files.insert(name, text);
    }
    assert!(files["locksmith-support/logs-server.ndjson"].contains("started"));
    let versions = &files["locksmith-support/versions.json"];
    assert!(versions.contains("0.1.1"), "{versions}");

    // Signing out ends it here and at the sign-in service.
    let (code, out, _) = smith(&d, &home, &["logout"]).await;
    assert_eq!((code, out.trim()), (0, "signed out the user"));
    assert!(d.items.lock().unwrap().is_empty());
    let (_, out, _) = smith(&d, &home, &["logout"]).await;
    assert_eq!(out.trim(), "nobody was signed in");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_keystore_nobody_is_sent_to_a_browser() {
    let (s, home) = (MockServer::start().await, Home::new());
    let mut c = home.cmd(&["login", "--user", "--issuer", &s.uri()]);
    c.env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus");
    let run = tokio::task::spawn_blocking(move || c.output().unwrap());
    let out = run.await.unwrap();
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(!out.status.success());
    assert!(err.contains("smith login --agent"), "{err}");
    assert!(s.received_requests().await.unwrap().is_empty());
}
