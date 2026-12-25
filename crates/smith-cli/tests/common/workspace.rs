//! A stand-in for the server of a workspace. It keeps what it is sent and opens it with the environment's private key,
//! as the gateway does, so a test can say which values arrived.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_envelope::{
    Binding, DataKey, Header, KeyId, Purpose, SealKeySigner, SealPrivateKey, SecretKey32,
    open_dek_hpke, open_version, seal_key_message,
};
use serde_json::{Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const ORG: [u8; 16] = [1; 16];

/// A version: its number, the write's name, the value the gateway would open.
pub type Version = (u64, String, String);

pub struct Kept {
    pub environment: String,
    pub name: String,
    pub versions: Vec<Version>,
}

#[derive(Default)]
pub struct Workspace {
    pub projects: Vec<String>,
    /// The user is in a second workspace too.
    pub two_workspaces: bool,
    /// `project name`, by its id's number.
    pub environments: Vec<(usize, String, bool)>,
    pub secrets: Vec<Kept>,
    /// Answers 503 to every write after this many.
    pub writes_left: Option<usize>,
    /// Environments whose changes wait for approval.
    pub approvals: bool,
    pub waiting: Vec<String>,
    /// Says a write was never made, whatever was sent.
    pub forgets: bool,
    /// A key that no signer the server names has signed.
    pub forged: bool,
}

pub struct Server {
    pub uri: String,
    pub signer: SealKeySigner,
    pub key: SealPrivateKey,
    pub state: Arc<Mutex<Workspace>>,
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

pub fn number(id: &str) -> usize {
    id.split_once('_').unwrap().1.parse().unwrap()
}

impl Server {
    /// A new one, and where it answers.
    pub async fn start() -> (Arc<Self>, MockServer) {
        let mock = MockServer::start().await;
        let server = Arc::new(Self {
            uri: mock.uri(),
            signer: SealKeySigner::from_seed(SecretKey32::from_bytes([7; 32])),
            key: SealPrivateKey::generate().unwrap(),
            state: Arc::default(),
        });
        Mock::given(any())
            .respond_with(Handle(server.clone()))
            .mount(&mock)
            .await;
        (server, mock)
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, Workspace> {
        self.state.lock().unwrap()
    }

    /// `project/environment/NAME=value`, a line for each version the workspace holds.
    pub fn holds(&self) -> Vec<String> {
        let w = self.state();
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
            ("GET", ["orgs"]) => {
                let mut all = vec![json!({ "id": "org_a", "name": "Acme" })];
                if w.two_workspaces {
                    all.push(json!({ "id": "org_b", "name": "Side" }));
                }
                list(all)
            }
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
