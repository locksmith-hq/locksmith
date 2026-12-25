//! `smith export --workspace` through the real binary: nothing is read before the user approved it in the console, every
//! value comes sealed to the command's own key, and the file is whole or not there. The server is a stand-in that seals
//! as the gateway does.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/desktop.rs"]
mod desktop;

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::Home;
use desktop::{Desktop, desktop};
use ls_envelope::{SealPublicKey, SecretBytes, ShareBinding, seal_share};
use serde_json::{Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const ORG: [u8; 16] = [1; 16];
/// Not text in any encoding a file of variables knows.
const BYTES: &[u8] = &[0xff, 0x00, 0xfe];

#[derive(Default)]
struct State {
    /// What the server says of the export at each ask; the last one stays.
    states: Vec<&'static str>,
    /// Answers 503 to this many reads first.
    busy: usize,
    /// Fails for good at the second page.
    broken: bool,
    /// Sealed to another key.
    wrong_key: bool,
    public_key: String,
    reads: usize,
}

struct Server {
    uri: String,
    state: Arc<Mutex<State>>,
}

fn answer(status: u16, v: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(v)
}

fn sealed(w: &State, n: u8, place: (&str, &str), name: &str, value: &[u8]) -> Value {
    let key = STANDARD.decode(&w.public_key).unwrap();
    let public = SealPublicKey::from_bytes(&key).unwrap();
    let binding = ShareBinding {
        org_id: if w.wrong_key { [2; 16] } else { ORG },
        bind_id: [n; 16],
        version: 1,
    };
    let s = seal_share(&binding, &public, &SecretBytes::new(value.to_vec())).unwrap();
    json!({
        "project": place.0, "environment": place.1, "name": name, "bind_ref": URL_SAFE_NO_PAD.encode([n; 16]),
        "version": 1, "ciphertext": STANDARD.encode(s.ciphertext), "wrapped_dek": STANDARD.encode(s.wrapped_dek),
    })
}

impl Respond for Server {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let at = |p: &str| format!("{}{p}", self.uri);
        let mut w = self.state.lock().unwrap();
        let body: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
        let export = |state: &str| {
            json!({ "id": "wex_1", "code": "K7QF-2MXD", "state": state, "item_count": 3,
                    "created_at": "2026-12-25T00:00:00Z", "expires_at": "2026-12-25T00:10:00Z" })
        };
        match (r.method.as_str(), r.url.path()) {
            (_, "/config.json") => answer(200, json!({ "oidcIssuer": at("/realm") })),
            (_, "/realm/.well-known/openid-configuration") => answer(
                200,
                json!({ "issuer": at("/realm"), "token_endpoint": at("/token"),
                        "device_authorization_endpoint": at("/device") }),
            ),
            (_, "/device") => answer(
                200,
                json!({ "device_code": "dev", "user_code": "WDJB-MJHT", "verification_uri": at("/activate"),
                        "expires_in": 60, "interval": 1 }),
            ),
            (_, "/token") => answer(
                200,
                json!({ "access_token": "CANARY-TOKEN", "token_type": "Bearer", "expires_in": 40,
                        "refresh_token": "CANARY-R" }),
            ),
            ("GET", "/v1/orgs") => answer(
                200,
                json!({ "items": [{ "id": "org_a", "name": "Acme" }], "next": null }),
            ),
            ("GET", "/v1/orgs/current") => answer(200, json!({ "id": "org_a", "name": "Acme" })),
            ("POST", "/v1/workspace-exports") => {
                w.public_key = body["public_key"].as_str().unwrap().to_owned();
                answer(201, export("waiting"))
            }
            ("GET", "/v1/workspace-exports/wex_1") => {
                let now = w.states[0];
                if w.states.len() > 1 {
                    w.states.remove(0);
                }
                match now {
                    "down" => answer(503, json!({})),
                    now => answer(200, export(now)),
                }
            }
            ("POST", "/v1/workspace-exports/wex_1/read") => {
                w.reads += 1;
                if w.busy > 0 {
                    w.busy -= 1;
                    return answer(503, json!({ "detail": "busy" }));
                }
                let (items, left_out, next) = match body["after"].as_str() {
                    None => (
                        vec![
                            sealed(&w, 1, ("shop", "dev"), "B_KEY", b"CANARY one\ntwo"),
                            sealed(&w, 2, ("shop", "dev"), "A_KEY", b"CANARY'2"),
                        ],
                        json!([{ "project": "shop", "environment": "dev", "name": "DB_LOGIN", "reason": "dynamic" }]),
                        Some("2"),
                    ),
                    Some("2") if w.broken => return answer(502, json!({ "detail": "no gateway" })),
                    Some("2") => (
                        vec![sealed(&w, 3, ("blog", "prod"), "RAW", BYTES)],
                        json!([]),
                        None,
                    ),
                    Some(other) => panic!("asked for {other}"),
                };
                answer(
                    200,
                    json!({ "org_ref": URL_SAFE_NO_PAD.encode(ORG), "items": items, "left_out": left_out,
                            "next": next }),
                )
            }
            (method, path) => panic!("nobody asked for {method} {path}"),
        }
    }
}

struct Scene {
    desktop: Desktop,
    home: Home,
    state: Arc<Mutex<State>>,
    _mock: MockServer,
    out: PathBuf,
}

impl Scene {
    /// A desktop signed in to a workspace whose server answers with `states`. There is no vault on it.
    async fn new(states: &[&'static str]) -> Option<Self> {
        let desktop = desktop().await?;
        let mock = MockServer::start().await;
        let state = Arc::new(Mutex::new(State {
            states: states.to_vec(),
            ..State::default()
        }));
        let server = Server {
            uri: mock.uri(),
            state: state.clone(),
        };
        Mock::given(any()).respond_with(server).mount(&mock).await;
        let home = Home::new();
        let uri = mock.uri();
        let sign_in = ["login", "--user", "--control-plane-url", &uri];
        let (code, out, err) = desktop.smith(&home, &sign_in, "").await;
        assert_eq!(code, 0, "{out}{err}");
        let out = home.0.join("export.out");
        Some(Self {
            desktop,
            home,
            state,
            _mock: mock,
            out,
        })
    }

    async fn go(&self, more: &[&str]) -> (i32, String, String) {
        let args = ["export", "--workspace", "--out", self.out.to_str().unwrap()];
        self.desktop
            .smith(&self.home, &[&args[..], more].concat(), "")
            .await
    }

    fn reads(&self) -> usize {
        self.state.lock().unwrap().reads
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_export_writes_every_value_to_a_private_file() {
    let Some(s) = Scene::new(&["waiting", "down", "approved"]).await else {
        return;
    };
    s.state.lock().unwrap().busy = 1;
    let (code, out, err) = s.go(&["--json"]).await;
    assert_eq!(code, 0, "{err}");
    for part in [
        "all 3 secrets of the workspace Acme",
        "/#/export/org_a/wex_1",
        "K7QF-2MXD",
        "shop/dev/DB_LOGIN: a dynamic secret",
        "Delete it as soon as you have used it",
    ] {
        assert!(err.contains(part), "{part}: {err}");
    }
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((&said["exported"], &said["base64"]), (&json!(3), &json!(1)));
    assert_eq!(said["left_out"][0]["name"], "DB_LOGIN");
    let mode = std::fs::metadata(&s.out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let file: Value = serde_json::from_slice(&std::fs::read(&s.out).unwrap()).unwrap();
    assert_eq!(
        file,
        json!({
            "shop": { "dev": { "A_KEY": "CANARY'2", "B_KEY": "CANARY one\ntwo" } },
            "blog": { "prod": { "RAW": { "base64": STANDARD.encode(BYTES) } } },
        })
    );

    // Never over a file that is there, and nobody is asked to approve that.
    let reads = s.reads();
    let (code, _, err) = s.go(&[]).await;
    assert!(code != 0 && err.contains("must not exist yet"), "{err}");
    assert!(!err.contains("K7QF"), "{err}");
    assert_eq!(s.reads(), reads);
    assert!(s.out.exists());

    std::fs::remove_file(&s.out).unwrap();
    let (code, _, err) = s.go(&["--format", "env"]).await;
    assert_eq!(code, 0, "{err}");
    let file = std::fs::read_to_string(&s.out).unwrap();
    let (blog, shop) = (
        file.find("# blog / prod").unwrap(),
        file.find("# shop / dev").unwrap(),
    );
    assert!(blog < shop, "{file}");
    assert!(
        file.contains(&format!("RAW_BASE64={}", STANDARD.encode(BYTES)))
            || file.contains(&format!("RAW_BASE64=\"{}\"", STANDARD.encode(BYTES)))
            || file.contains(&format!("RAW_BASE64='{}'", STANDARD.encode(BYTES))),
        "{file}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_that_is_denied_or_too_late_reads_nothing_and_leaves_no_file() {
    for (state, says) in [
        ("denied", "the export was denied"),
        ("expired", "not approved in time"),
    ] {
        let Some(s) = Scene::new(&["waiting", state]).await else {
            return;
        };
        let (code, _, err) = s.go(&[]).await;
        assert!(code != 0 && err.contains(says), "{err}");
        assert_eq!(s.reads(), 0);
        assert!(!s.out.exists());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn half_an_export_is_no_export() {
    let Some(s) = Scene::new(&["approved"]).await else {
        return;
    };
    s.state.lock().unwrap().broken = true;
    let (code, _, err) = s.go(&[]).await;
    assert!(code != 0 && !err.contains("Wrote"), "{err}");
    assert!(!s.out.exists());

    s.state.lock().unwrap().broken = false;
    s.state.lock().unwrap().wrong_key = true;
    let (code, _, err) = s.go(&[]).await;
    assert!(code != 0 && err.contains("could not be opened"), "{err}");
    assert!(!s.out.exists());
}

#[test]
fn an_agent_can_not_export_and_the_file_must_be_named() {
    let home = Home::new();
    let out = home.0.join("export.out");
    let args = ["export", "--workspace", "--out", out.to_str().unwrap()];
    let o = home.cmd(&args).env("CLAUDECODE", "1").output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(
        !o.status.success() && err.contains("not by an agent"),
        "{err}"
    );
    assert!(!out.exists());

    let o = home.cmd(&["export", "--workspace"]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8(o.stderr).unwrap().contains("--out"));
}
