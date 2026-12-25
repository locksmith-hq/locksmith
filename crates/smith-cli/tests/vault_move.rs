//! `smith vault move` through the real binary: the vault's secrets go to a workspace, encrypted on the way, and the
//! vault is deleted only when the workspace has all of them. The server is a stand-in that keeps what it is sent and
//! opens it with the environment's private key, as the gateway does.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/desktop.rs"]
mod desktop;

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{Home, PW};
use desktop::{Desktop, desktop};
use ls_envelope::{
    Binding, DataKey, Header, KeyId, Purpose, SealKeySigner, SealPrivateKey, SecretKey32,
    open_dek_hpke, open_version, seal_key_message,
};
use serde_json::{Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const ORG: [u8; 16] = [1; 16];

/// A version: its number, the write's name, the value the gateway would open.
type Version = (u64, String, String);

struct Kept {
    environment: String,
    name: String,
    versions: Vec<Version>,
}

#[derive(Default)]
struct Workspace {
    projects: Vec<String>,
    /// `project name`, by its id's number.
    environments: Vec<(usize, String, bool)>,
    secrets: Vec<Kept>,
    /// Answers 503 to every write after this many.
    writes_left: Option<usize>,
    /// Environments whose changes wait for approval.
    approvals: bool,
    waiting: Vec<String>,
    /// Says a write was never made, whatever was sent.
    forgets: bool,
    /// A key that no signer the server names has signed.
    forged: bool,
}

struct Server {
    uri: String,
    signer: SealKeySigner,
    key: SealPrivateKey,
    state: Arc<Mutex<Workspace>>,
}

fn answer(status: u16, v: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(v)
}

fn problem(status: u16, slug: &str) -> ResponseTemplate {
    answer(
        status,
        json!({ "type": format!("urn:locksmith:problem:{slug}"), "detail": "not to be shown" }),
    )
}

fn place(n: usize) -> [u8; 16] {
    [10 + u8::try_from(n).unwrap(); 16]
}

fn secret_ref(n: usize) -> [u8; 16] {
    [100 + u8::try_from(n).unwrap(); 16]
}

fn number(id: &str) -> usize {
    id.split_once('_').unwrap().1.parse().unwrap()
}

impl Server {
    fn seal_key(&self, env: usize, forged: bool) -> Value {
        let key_id = KeyId([9; 16]);
        let public = self.key.public_key();
        let message = seal_key_message(&ORG, &place(env), &key_id, &public);
        let other = SealKeySigner::from_seed(SecretKey32::from_bytes([8; 32]));
        let signer = if forged { &other } else { &self.signer };
        json!({
            "key_ref": URL_SAFE_NO_PAD.encode(key_id.0), "org_ref": URL_SAFE_NO_PAD.encode(ORG),
            "environment_id": format!("env_{env}"), "environment_ref": URL_SAFE_NO_PAD.encode(place(env)),
            "public_key": STANDARD.encode(public.to_bytes()), "signature": STANDARD.encode(signer.sign(&message)),
            "signing_key_id": "k",
        })
    }

    /// As the gateway opens a stored version.
    fn open(&self, secret: usize, version: u64, body: &Value) -> String {
        let blob = |k: &str| STANDARD.decode(body[k].as_str().unwrap()).unwrap();
        let (ciphertext, wrapped) = (blob("ciphertext"), blob("wrapped_dek"));
        let wrap = Binding {
            org_id: ORG,
            secret_id: secret_ref(secret),
            version: u32::try_from(version).unwrap(),
            purpose: Purpose::DekWrap,
        };
        let dek = open_dek_hpke(&self.key, &wrap, &wrapped).unwrap();
        let dek = DataKey::from_parts(Header::parse(&ciphertext).unwrap().key_id, dek);
        let payload = Binding {
            purpose: Purpose::SecretPayload,
            ..wrap
        };
        let value = open_version(&dek, &payload, &ciphertext).unwrap();
        String::from_utf8(value.expose().to_vec()).unwrap()
    }

    fn api(&self, method: &str, path: &[&str], body: &Value) -> ResponseTemplate {
        let mut w = self.state.lock().unwrap();
        let name = || body["name"].as_str().unwrap().to_owned();
        let project = |(n, p): (usize, &String)| json!({ "id": format!("prj_{n}"), "name": p });
        let list = |items: Vec<Value>| answer(200, json!({ "items": items, "next": null }));
        match (method, path) {
            ("GET", ["orgs"]) => list(vec![json!({ "id": "org_a", "name": "Acme" })]),
            ("GET", ["projects"]) => list(w.projects.iter().enumerate().map(project).collect()),
            ("POST", ["projects"]) => {
                w.projects.push(name());
                let n = w.projects.len() - 1;
                w.environments.push((n, "development".into(), false));
                answer(201, json!({ "id": format!("prj_{n}"), "name": name() }))
            }
            ("GET", ["projects", p, "environments"]) => {
                let of = number(p);
                let all = w.environments.iter().enumerate();
                let its = all.filter(|(_, (p, ..))| *p == of);
                list(
                    its.map(|(n, (_, name, _))| json!({ "id": format!("env_{n}"), "name": name }))
                        .collect(),
                )
            }
            ("POST", ["projects", p, "environments"]) => {
                let production = body["production"].as_bool().unwrap();
                w.environments.push((number(p), name(), production));
                answer(
                    201,
                    json!({ "id": format!("env_{}", w.environments.len() - 1) }),
                )
            }
            ("GET", ["projects", _, "environments", e, "seal-key"]) => {
                answer(200, self.seal_key(number(e), w.forged))
            }
            ("GET", ["projects", _, "environments", e, "secrets"]) => {
                let all = w.secrets.iter().enumerate();
                let its = all.filter(|(_, s)| s.environment == *e);
                list(
                    its.map(|(n, s)| {
                        json!({ "id": format!("sec_{n}"), "name": s.name, "version_count": s.versions.len(),
                                "seal_ref": URL_SAFE_NO_PAD.encode(secret_ref(n)) })
                    })
                    .collect(),
                )
            }
            ("POST", ["projects", _, "environments", e, "secrets"]) => {
                w.secrets.push(Kept {
                    environment: (*e).to_owned(),
                    name: name(),
                    versions: vec![],
                });
                let n = w.secrets.len() - 1;
                answer(
                    201,
                    json!({ "id": format!("sec_{n}"), "seal_ref": URL_SAFE_NO_PAD.encode(secret_ref(n)) }),
                )
            }
            ("POST", [.., "secrets", s, "sealed-versions"]) => {
                if w.writes_left == Some(0) {
                    return problem(503, "unavailable");
                }
                w.writes_left = w.writes_left.map(|n| n - 1);
                let client_ref = body["client_ref"].as_str().unwrap().to_owned();
                if w.approvals {
                    w.waiting.push(client_ref);
                    return problem(403, "approval-required");
                }
                let n = number(s);
                let version = body["version"].as_u64().unwrap();
                assert_eq!(version, w.secrets[n].versions.len() as u64 + 1);
                let value = self.open(n, version, body);
                w.secrets[n].versions.push((version, client_ref, value));
                answer(201, json!({ "version": version }))
            }
            ("GET", [.., "secrets", s, "writes", client_ref]) => {
                let client_ref = client_ref.replace("%3A", ":");
                let kept = &w.secrets[number(s)].versions;
                let saved = kept.iter().find(|(_, r, _)| *r == client_ref);
                match saved {
                    Some((v, ..)) if !w.forgets => {
                        answer(200, json!({ "state": "saved", "version": v }))
                    }
                    _ if w.waiting.contains(&client_ref) => {
                        answer(200, json!({ "state": "waiting_for_approval" }))
                    }
                    _ => problem(404, "not-found"),
                }
            }
            _ => panic!("nobody asked for {method} {path:?}"),
        }
    }
}

struct Handle(Arc<Server>);

impl Respond for Handle {
    fn respond(&self, r: &Request) -> ResponseTemplate {
        let s = &self.0;
        let at = |p: &str| format!("{}{p}", s.uri);
        let path = r.url.path();
        match path {
            "/config.json" => answer(
                200,
                json!({ "oidcIssuer": at("/realm"), "sealVerifyingKey": STANDARD.encode(s.signer.verifying_key()) }),
            ),
            "/realm/.well-known/openid-configuration" => answer(
                200,
                json!({ "issuer": at("/realm"), "token_endpoint": at("/token"),
                        "device_authorization_endpoint": at("/device") }),
            ),
            "/device" => answer(
                200,
                json!({ "device_code": "dev", "user_code": "WDJB-MJHT", "verification_uri": at("/activate"),
                        "expires_in": 60, "interval": 1 }),
            ),
            // Each token is near its end when it comes, so long work has to renew it.
            "/token" => answer(
                200,
                json!({ "access_token": "CANARY-TOKEN", "token_type": "Bearer", "expires_in": 40,
                        "refresh_token": "CANARY-R" }),
            ),
            _ => {
                let parts: Vec<&str> = path.strip_prefix("/v1/").unwrap().split('/').collect();
                assert_eq!(r.headers["authorization"], "Bearer CANARY-TOKEN");
                let body = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
                s.api(r.method.as_str(), &parts, &body)
            }
        }
    }
}

/// A desktop signed in to a workspace, and a vault.
struct Scene {
    desktop: Desktop,
    home: Home,
    mock: MockServer,
    server: Arc<Server>,
}

impl Scene {
    async fn new(secrets: &[(&str, &str, &str, &str)]) -> Option<Self> {
        let desktop = desktop().await?;
        let mock = MockServer::start().await;
        let server = Arc::new(Server {
            uri: mock.uri(),
            signer: SealKeySigner::from_seed(SecretKey32::from_bytes([7; 32])),
            key: SealPrivateKey::generate().unwrap(),
            state: Arc::default(),
        });
        Mock::given(any())
            .respond_with(Handle(server.clone()))
            .mount(&mock)
            .await;
        let home = Home::new();
        home.ready();
        for (project, env, name, value) in secrets {
            let _ = home.run(&["project", "add", project], "");
            let _ = home.run(&["env", "add", env, "-p", project], "");
            let o = home.run(&["add", name, "--stdin", "-p", project, "-e", env], value);
            assert!(o.status.success(), "{o:?}");
        }
        let scene = Self {
            desktop,
            home,
            mock,
            server,
        };
        let uri = scene.server.uri.clone();
        let sign_in = ["login", "--user", "--control-plane-url", &uri];
        let (code, out, err) = scene.desktop.smith(&scene.home, &sign_in, "").await;
        assert_eq!(code, 0, "{out}{err}");
        Some(scene)
    }

    async fn go(&self, args: &[&str]) -> (i32, String, String) {
        let args = [&["--passphrase-stdin", "vault", "move"], args].concat();
        self.desktop
            .smith(&self.home, &args, &format!("{PW}\n"))
            .await
    }

    fn server(&self) -> std::sync::MutexGuard<'_, Workspace> {
        self.server.state.lock().unwrap()
    }

    /// `project/environment/NAME=value`, a line for each version the workspace holds.
    fn holds(&self) -> Vec<String> {
        let w = self.server();
        let mut all = Vec::new();
        for s in &w.secrets {
            let (p, env, _) = &w.environments[number(&s.environment)];
            for (_, _, value) in &s.versions {
                all.push(format!("{}/{env}/{}={value}", w.projects[*p], s.name));
            }
        }
        all.sort();
        all
    }

    fn vault_is_there(&self) -> bool {
        self.home.vault().join("vault.header").exists()
    }
}

/// Made up, with the start that says which service it is for.
const LIVE: &str = "sk_live_CANARY1";

const TWO: &[(&str, &str, &str, &str)] = &[
    ("shop", "development", "STRIPE_KEY", LIVE),
    ("shop", "prod", "db.password", "CANARY2 with spaces"),
];

#[tokio::test(flavor = "multi_thread")]
async fn every_secret_moves_encrypted_and_then_the_vault_goes() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    let (code, out, err) = s.go(&["--dry-run"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("shop/prod to shop/prod (new project)")
            && err.contains("db.password  moves as DB_PASSWORD"),
        "{err}"
    );
    assert!(out.contains("Nothing was changed"), "{out}");
    assert!(s.server().projects.is_empty());

    // Nobody is there to say yes.
    let (code, _, err) = s.go(&[]).await;
    assert!(code != 0 && err.contains("nothing moved"), "{err}");
    assert!(s.server().projects.is_empty());

    let (code, out, err) = s.go(&["--yes"]).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("2 of 2 secret(s) are in the workspace") && out.contains("is unchanged"),
        "{out}"
    );
    let all = [
        format!("shop/development/STRIPE_KEY={LIVE}"),
        "shop/prod/DB_PASSWORD=CANARY2 with spaces".to_owned(),
    ];
    assert_eq!(s.holds(), all);
    // An environment with that name gets the production safeguards.
    let prod = s
        .server()
        .environments
        .iter()
        .any(|(_, n, p)| n == "prod" && *p);
    assert!(prod);
    for r in s.mock.received_requests().await.unwrap() {
        let said = format!("{} {}", r.url, String::from_utf8_lossy(&r.body));
        for value in ["CANARY1", "CANARY2"] {
            assert!(!said.contains(value), "sent readable: {said}");
        }
        if r.url.path().ends_with("sealed-versions") {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            let stripe = body["service"] == "stripe";
            assert!(stripe || body.get("service").is_none(), "{body}");
        }
    }
    assert!(s.vault_is_there());

    // Again: nothing is sent twice, and now the vault may go.
    let (code, out, err) = s.go(&["--yes", "--delete-vault", "--json"]).await;
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(s.holds(), all);
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said["vault_deleted"], true);
    assert_eq!(said["secrets"][1]["to_name"], "DB_PASSWORD");
    assert_eq!(said["secrets"][1]["state"], "moved");
    assert!(!s.home.vault().exists());
    let log = std::fs::read_to_string(said["audit_log"].as_str().unwrap()).unwrap();
    assert!(log.contains("MOVE") && log.contains("shop/prod/db.password"));
    assert!(!log.contains("CANARY"));
    // The chain can still be checked, up to the vault's own end.
    let events: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.last().unwrap()["action"], "DELETE_VAULT");
    for two in events.windows(2) {
        assert_eq!(two[0]["seq"].as_u64().unwrap() + 1, two[1]["seq"]);
    }
    for e in &events {
        assert_eq!(e["mac"].as_str().unwrap().len(), 64);
        assert_eq!(e["prev_hash"].as_str().unwrap().len(), 64);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_is_too_large_is_not_counted_as_moved_and_older_versions_are_named() {
    let large = "x".repeat(80 * 1024);
    let secrets = [
        ("shop", "development", "A_LARGE", large.as_str()),
        ("shop", "development", "B_SMALL", "CANARY3"),
    ];
    let Some(s) = Scene::new(&secrets).await else {
        return;
    };
    s.server().writes_left = Some(0);
    let (code, _, err) = s.go(&["--yes"]).await;
    assert!(code != 0 && err.contains("0 of 2 secret(s) moved"), "{err}");

    let again = [
        "add",
        "B_SMALL",
        "--stdin",
        "-p",
        "shop",
        "-e",
        "development",
    ];
    let o = s.home.run(&again, "CANARY4");
    assert!(o.status.success(), "{o:?}");
    s.server().writes_left = None;
    let (_, _, err) = s.go(&["--yes"]).await;
    assert!(err.contains("which stay in the vault"), "{err}");
    let (_, out, _) = s.go(&["--dry-run", "--json"]).await;
    let said: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(said["with_older_versions"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_move_that_was_interrupted_goes_on_and_sends_nothing_twice() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    s.server().writes_left = Some(1);
    let (code, _, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert!(code != 0 && err.contains("1 of 2 secret(s) moved"), "{err}");
    assert!(!err.contains("not to be shown"), "{err}");
    assert!(s.vault_is_there());
    assert_eq!(s.holds().len(), 1);

    s.server().writes_left = None;
    let (code, _, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds().len(), 2);
    assert_eq!(s.server().secrets.len(), 2, "no secret is made twice");
    assert!(!s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_the_workspace_has_stays_unless_a_new_version_is_asked_for() {
    let Some(s) = Scene::new(&TWO[..1]).await else {
        return;
    };
    {
        let mut w = s.server();
        w.projects.push("shop".into());
        w.environments.push((0, "development".into(), false));
        w.secrets.push(Kept {
            environment: "env_0".into(),
            name: "STRIPE_KEY".into(),
            versions: vec![(1, "by-hand".into(), "theirs".into())],
        });
    }
    let (code, out, err) = s.go(&["--yes", "--delete-vault"]).await;
    assert!(
        code != 0 && err.contains("does not have every secret"),
        "{err}"
    );
    assert!(out.contains("STRIPE_KEY  stays"), "{out}");
    assert!(s.vault_is_there());
    assert_eq!(s.holds(), ["shop/development/STRIPE_KEY=theirs"]);

    let (code, _, err) = s.go(&["--yes", "--new-version", "--delete-vault"]).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds().len(), 2);
    assert!(!s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_vault_stays_while_the_workspace_does_not_confirm_a_secret() {
    let Some(s) = Scene::new(&TWO[..1]).await else {
        return;
    };
    let delete = ["--yes", "--delete-vault"];
    // A key the server's signer did not sign: no value leaves.
    s.server().forged = true;
    let (code, _, err) = s.go(&delete).await;
    assert!(code != 0 && err.contains("could not be verified"), "{err}");
    let asked = s.mock.received_requests().await.unwrap();
    assert!(
        !asked
            .iter()
            .any(|r| r.url.path().ends_with("sealed-versions"))
    );

    s.server().forged = false;
    s.server().approvals = true;
    let (code, out, err) = s.go(&delete).await;
    assert!(code != 0 && out.contains("1 wait(s)"), "{out}{err}");
    assert!(s.vault_is_there());

    s.server().approvals = false;
    s.server().waiting.clear();
    s.server().forgets = true;
    let (code, _, err) = s.go(&delete).await;
    assert!(code != 0 && err.contains("does not confirm"), "{err}");
    assert!(s.vault_is_there());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_environment_can_go_to_another_place() {
    let Some(s) = Scene::new(TWO).await else {
        return;
    };
    let from = ["--project", "shop", "--env", "prod"];
    let to = ["--to-project", "store", "--to-env", "live", "--yes"];
    let (code, _, err) = s.go(&[&from[..], &to[..]].concat()).await;
    assert_eq!(code, 0, "{err}");
    assert_eq!(s.holds(), ["store/live/DB_PASSWORD=CANARY2 with spaces"]);
    assert!(s.vault_is_there());
    let (code, _, err) = s.go(&["--project", "nothing"]).await;
    assert!(code == 5 && err.contains("no secrets there"), "{err}");
    let (code, _, err) = s.go(&["--json"]).await;
    assert!(code == 2 && err.is_empty(), "{err}");
}
