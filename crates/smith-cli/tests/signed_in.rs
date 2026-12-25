//! The commands of a signed-in user, through the real binary: sign in with a device code, list and revoke on the
//! server, make a support bundle, sign out. The tokens live where they do on a desktop, in the Secret Service on the
//! session's D-Bus: a stand-in for it answers on a private bus (skipped where `dbus-daemon` is not installed). The
//! Locksmith server and the sign-in service are a wiremock.
#![cfg(target_os = "linux")]

mod common;

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use common::Home;
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zbus::{ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

const ROOT: &str = "/org/freedesktop/secrets";
const LOGIN: &str = "/org/freedesktop/secrets/collection/login";

type Attributes = HashMap<String, String>;
/// Session, parameters (the cipher's IV), ciphertext, content type.
type Sealed = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);
type Items = Arc<Mutex<HashMap<String, (Attributes, Sealed)>>>;

fn object(p: &str) -> OwnedObjectPath {
    ObjectPath::try_from(p.to_owned()).unwrap().into()
}

fn matching(items: &Items, wanted: &Attributes) -> Vec<OwnedObjectPath> {
    let items = items.lock().unwrap();
    let is = |a: &Attributes| wanted.iter().all(|(k, v)| a.get(k) == Some(v));
    let found = items.iter().filter(|(_, (a, _))| is(a));
    found.map(|(p, _)| object(p)).collect()
}

struct Service(Items);

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl Service {
    /// The public key 1 gives every session the same shared key, so what one `smith` stored the next can read, and
    /// this stand-in never needs to open anything.
    fn open_session(
        &self,
        algorithm: &str,
        _input: Variant<'_>,
    ) -> (OwnedVariant, OwnedObjectPath) {
        assert!(algorithm.starts_with("dh-"), "secrets cross the bus sealed");
        let one = Variant::from(vec![1u8]).try_into().unwrap();
        (one, object("/org/freedesktop/secrets/session/1"))
    }

    fn search_items(&self, attributes: Attributes) -> (Vec<OwnedObjectPath>, Vec<OwnedObjectPath>) {
        (matching(&self.0, &attributes), Vec::new())
    }

    fn read_alias(&self, _name: &str) -> OwnedObjectPath {
        object(LOGIN)
    }
}

struct Collection(Items);

#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl Collection {
    async fn create_item(
        &self,
        mut properties: HashMap<String, OwnedVariant>,
        secret: Sealed,
        _replace: bool,
        #[zbus(object_server)] server: &zbus::ObjectServer,
    ) -> (OwnedObjectPath, OwnedObjectPath) {
        let attributes = properties
            .remove("org.freedesktop.Secret.Item.Attributes")
            .unwrap();
        let attributes: Attributes = attributes.try_into().unwrap();
        let at = {
            let mut items = self.0.lock().unwrap();
            let at = format!("{LOGIN}/{}", items.len() + 1);
            items.insert(at.clone(), (attributes, secret));
            at
        };
        let item = Item(self.0.clone(), at.clone());
        server.at(at.as_str(), item).await.unwrap();
        (object(&at), object("/"))
    }

    fn search_items(&self, attributes: Attributes) -> Vec<OwnedObjectPath> {
        matching(&self.0, &attributes)
    }

    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
}

struct Item(Items, String);

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl Item {
    /// One struct, not four answers: hence the tuple of one.
    fn get_secret(&self, _session: OwnedObjectPath) -> (Sealed,) {
        (self.0.lock().unwrap()[&self.1].1.clone(),)
    }

    fn set_secret(&self, secret: Sealed) {
        self.0.lock().unwrap().get_mut(&self.1).unwrap().1 = secret;
    }

    fn delete(&self) -> OwnedObjectPath {
        self.0.lock().unwrap().remove(&self.1);
        object("/")
    }

    #[zbus(property)]
    fn locked(&self) -> bool {
        false
    }
}

/// A desktop session's bus with a keystore on it.
struct Desktop {
    bus: Child,
    address: String,
    items: Items,
    _serving: zbus::Connection,
}

impl Drop for Desktop {
    fn drop(&mut self) {
        let _ = self.bus.kill();
        let _ = self.bus.wait();
    }
}

async fn desktop() -> Option<Desktop> {
    let mut bus = Command::new("dbus-daemon")
        .args(["--session", "--nofork", "--print-address"])
        .stdout(Stdio::piped())
        .spawn()
        .inspect_err(|_| eprintln!("dbus-daemon not installed; skipping"))
        .ok()?;
    let mut address = String::new();
    BufReader::new(bus.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let address = address.trim().to_owned();
    let items = Items::default();
    let serving = zbus::connection::Builder::address(address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at(ROOT, Service(items.clone()))
        .serve_at(LOGIN, Collection(items.clone()))
        .build()
        .await
        .unwrap();
    Some(Desktop {
        bus,
        address,
        items,
        _serving: serving,
    })
}

/// One `smith` run on that desktop, with nothing on stdin. Every word it says is checked for the tokens.
async fn smith(d: &Desktop, home: &Home, args: &[&str]) -> (i32, String, String) {
    let mut c = home.cmd(args);
    c.env("DBUS_SESSION_BUS_ADDRESS", &d.address)
        .env("LOCKSMITH_ENROLLMENT_SECRET", "not-for-the-command")
        .env_remove("LOCKSMITH_CONTROL_PLANE_URL")
        .env_remove("SMITH_OIDC_ISSUER")
        .stdin(Stdio::null());
    let run = tokio::task::spawn_blocking(move || c.output().unwrap());
    let Output {
        status,
        stdout,
        stderr,
    } = run.await.unwrap();
    let (out, err) = (
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    );
    for said in [&out, &err] {
        assert!(!said.contains("CANARY"), "{args:?} printed a token: {said}");
    }
    (status.code().unwrap(), out, err)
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
