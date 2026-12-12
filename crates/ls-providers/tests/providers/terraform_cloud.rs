//! HCP Terraform workspace variables
//! (https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspace-variables), a JSON:API: requests with
//! a body send `Content-Type: application/vnd.api+json` (a JSON:API server answers 415 to any other type). List
//! answers `data` (`id`, `type: "vars"`, `attributes.key`, `attributes.value`, which a sensitive variable never
//! shows again); create POSTs `data.type = "vars"` with `key`, `value`, `category` (`terraform` or `env`) and
//! `sensitive`, answering 201 and the new `data.id`; update PATCHes `/vars/{id}` with `data.id` matching the path;
//! delete answers 204. A key is unique per category (422 otherwise), and a sensitive variable cannot be made
//! non-sensitive. Tokens go in `Authorization: Bearer`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const WS: &str = "ws-a1b2c3d4";
const JSON_API: &str = "application/vnd.api+json";

#[derive(Clone, Debug, PartialEq)]
pub struct Var {
    pub key: String,
    pub value: String,
    pub category: String,
    pub sensitive: bool,
}

/// Variables by (workspace, id). Only workspaces in `workspaces` exist.
#[derive(Clone, Default)]
pub struct Tfc {
    pub vars: Arc<Mutex<BTreeMap<(String, String), Var>>>,
    pub workspaces: Arc<Mutex<Vec<String>>>,
    next: Arc<Mutex<u32>>,
}

fn errors(status: u16, title: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_raw(
        json!({"errors": [{"status": status.to_string(), "title": title}]}).to_string(),
        JSON_API,
    )
}

fn resource(id: &str, v: &Var) -> Value {
    json!({
        "id": id,
        "type": "vars",
        "attributes": {
            "key": v.key,
            "value": if v.sensitive { Value::Null } else { json!(v.value) },
            "category": v.category,
            "sensitive": v.sensitive,
            "hcl": false,
        },
    })
}

impl Tfc {
    pub fn with_workspace(ws: &str) -> Self {
        let t = Self::default();
        t.workspaces.lock().unwrap().push(ws.to_owned());
        t
    }

    pub fn seed(&self, ws: &str, v: Var) -> String {
        let id = self.id();
        self.vars.lock().unwrap().insert((ws.into(), id.clone()), v);
        id
    }

    pub fn find(&self, ws: &str, key: &str, category: &str) -> Option<Var> {
        self.vars
            .lock()
            .unwrap()
            .iter()
            .find(|((w, _), v)| w == ws && v.key == key && v.category == category)
            .map(|(_, v)| v.clone())
    }

    fn id(&self) -> String {
        let mut n = self.next.lock().unwrap();
        *n += 1;
        format!("var-{:016}", *n)
    }

    /// The `data` of a JSON:API request body.
    fn data(req: &Request) -> Result<Value, Box<ResponseTemplate>> {
        if header(req, "content-type") != Some(JSON_API) {
            return Err(Box::new(errors(415, "Unsupported Media Type")));
        }
        let data = json_body(req)
            .and_then(|b| b.get("data").cloned())
            .ok_or_else(|| Box::new(errors(400, "bad request")))?;
        if text(&data, "type") != Some("vars") {
            return Err(Box::new(errors(409, "type mismatch")));
        }
        Ok(data)
    }
}

impl Respond for Tfc {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return errors(401, "unauthorized");
        }
        let Some(seg) = segments(req, "/api/v2/workspaces") else {
            return errors(404, "not found");
        };
        let (ws, id) = match seg.as_slice() {
            [ws, "vars", rest @ ..] if rest.len() <= 1 => {
                (decode(ws), rest.first().map(|i| decode(i)))
            }
            _ => return errors(404, "not found"),
        };
        if !self.workspaces.lock().unwrap().contains(&ws) {
            return errors(404, "not found");
        }
        match (req.method.as_str(), id) {
            ("GET", None) => {
                let vars = self.vars.lock().unwrap();
                let data: Vec<Value> = vars
                    .iter()
                    .filter(|((w, _), _)| *w == ws)
                    .map(|((_, id), v)| resource(id, v))
                    .collect();
                ResponseTemplate::new(200).set_body_raw(json!({"data": data}).to_string(), JSON_API)
            }
            ("POST", None) => {
                let data = match Self::data(req) {
                    Ok(d) => d,
                    Err(e) => return *e,
                };
                let a = &data["attributes"];
                let (Some(key), Some(category)) = (text(a, "key"), text(a, "category")) else {
                    return errors(422, "invalid attribute");
                };
                if !matches!(category, "env" | "terraform") {
                    return errors(422, "invalid attribute");
                }
                if self.find(&ws, key, category).is_some() {
                    return errors(422, "invalid attribute: Key has already been taken");
                }
                let v = Var {
                    key: key.into(),
                    value: text(a, "value").unwrap_or_default().into(),
                    category: category.into(),
                    sensitive: a.get("sensitive").and_then(Value::as_bool).unwrap_or(false),
                };
                let id = self.id();
                let answer = json!({"data": resource(&id, &v)});
                self.vars.lock().unwrap().insert((ws, id), v);
                ResponseTemplate::new(201).set_body_raw(answer.to_string(), JSON_API)
            }
            ("PATCH", Some(id)) => {
                let data = match Self::data(req) {
                    Ok(d) => d,
                    Err(e) => return *e,
                };
                if text(&data, "id") != Some(id.as_str()) {
                    return errors(409, "id mismatch");
                }
                let mut vars = self.vars.lock().unwrap();
                let Some(v) = vars.get_mut(&(ws, id.clone())) else {
                    return errors(404, "not found");
                };
                let a = &data["attributes"];
                if let Some(s) = a.get("sensitive").and_then(Value::as_bool) {
                    if v.sensitive && !s {
                        return errors(422, "invalid attribute: sensitive cannot be unset");
                    }
                    v.sensitive = s;
                }
                if let Some(val) = text(a, "value") {
                    v.value = val.into();
                }
                if let Some(k) = text(a, "key") {
                    v.key = k.into();
                }
                ResponseTemplate::new(200)
                    .set_body_raw(json!({"data": resource(&id, v)}).to_string(), JSON_API)
            }
            ("DELETE", Some(id)) => match self.vars.lock().unwrap().remove(&(ws, id)) {
                Some(_) => ResponseTemplate::new(204),
                None => errors(404, "not found"),
            },
            _ => errors(405, "method not allowed"),
        }
    }
}

fn scope(server: &MockServer, ws: &str) -> Scope {
    Scope::new()
        .field("workspace_id", ws)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("terraform-cloud", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Tfc::with_workspace(WS)).await;
    conformance(&p(), &scope(&server, WS)).await;
}

#[tokio::test]
async fn writes_sensitive_env_variables_and_updates_by_id() {
    let fake = Tfc::with_workspace(WS);
    let server = serve(fake.clone()).await;
    let s = scope(&server, WS);
    let out = p()
        .put(
            &s,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(b"one".to_vec()),
            )],
        )
        .await
        .unwrap();
    let id = out[0].remote_id.clone().expect("create answers the new id");
    assert!(id.starts_with("var-"));
    let mut key = RemoteKey::named("API_KEY");
    key.remote_id = Some(id);
    p().put(&s, vec![Item::new(key, SecretBytes::new(b"two".to_vec()))])
        .await
        .unwrap();
    assert_eq!(
        fake.find(WS, "API_KEY", "env"),
        Some(Var {
            key: "API_KEY".into(),
            value: "two".into(),
            category: "env".into(),
            sensitive: true
        })
    );
    assert_eq!(
        fake.vars.lock().unwrap().len(),
        1,
        "the update did not create a second variable"
    );
}

#[tokio::test]
async fn leaves_terraform_variables_and_other_workspaces_alone() {
    let fake = Tfc::with_workspace(WS);
    fake.workspaces.lock().unwrap().push("ws-other".into());
    let tf = Var {
        key: "region".into(),
        value: "eu".into(),
        category: "terraform".into(),
        sensitive: false,
    };
    fake.seed(WS, tf.clone());
    let other = Var {
        key: "API_KEY".into(),
        value: "theirs".into(),
        category: "env".into(),
        sensitive: true,
    };
    fake.seed("ws-other", other.clone());
    let server = serve(fake.clone()).await;
    p().put(
        &scope(&server, WS),
        vec![Item::new(
            RemoteKey::named("API_KEY"),
            SecretBytes::new(b"ours".to_vec()),
        )],
    )
    .await
    .unwrap();
    assert_eq!(fake.find(WS, "region", "terraform"), Some(tf));
    assert_eq!(fake.find("ws-other", "API_KEY", "env"), Some(other));
    assert_eq!(fake.find(WS, "API_KEY", "env").unwrap().value, "ours");
}

#[tokio::test]
async fn a_refused_token_is_auth_and_a_duplicate_key_is_invalid() {
    let fake = Tfc::with_workspace(WS);
    fake.seed(
        WS,
        Var {
            key: "API_KEY".into(),
            value: "x".into(),
            category: "env".into(),
            sensitive: true,
        },
    );
    let server = serve(fake).await;
    let s = scope(&server, WS);
    let bad = provider_with("terraform-cloud", "token", "wrong");
    assert_eq!(bad.list(&s).await.unwrap_err(), ProviderError::Auth);
    // A key named without its id is a create; the API refuses a second variable with the same key.
    let err = p()
        .put(
            &s,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(b"v".to_vec()),
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(err, ProviderError::Invalid);
}
