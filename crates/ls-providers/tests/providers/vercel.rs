//! Vercel project environment variables
//! (https://vercel.com/docs/rest-api/reference/endpoints/projects/create-one-or-more-environment-variables and
//! https://vercel.com/docs/rest-api/projects/retrieve-the-environment-variables-of-a-project-by-id-or-name):
//! `GET /v10/projects/{idOrName}/env?teamId=` answers `{envs: [{id, key, type, target, value}], pagination}` with
//! every target's entries (an `encrypted` entry's value comes back encrypted); `POST` of `{key, value, type, target}`
//! (`type` one of system, encrypted, plain, sensitive; `target` production, preview, development) answers 201 with
//! `{created, failed}`, and with `upsert=true` updates the entry that has the key for that target instead of
//! refusing it. The token goes in `Authorization: Bearer`; `teamId` names the team it acts for.

use std::sync::{Arc, Mutex};

use ls_providers::testing::conformance;
use ls_providers::{Item, Provider, ProviderError, RemoteKey, Scope, SecretBytes};
use serde_json::{Value, json};
use wiremock::{MockServer, Request, Respond, ResponseTemplate};

use super::*;

const TEAM: &str = "team_a1b2c3d4";
const PROJECT: &str = "prj_a1b2c3";
const TARGETS: [&str; 3] = ["production", "preview", "development"];
const TYPES: [&str; 4] = ["system", "encrypted", "plain", "sensitive"];

#[derive(Clone, Debug, PartialEq)]
pub struct Env {
    pub id: String,
    pub key: String,
    pub value: String,
    pub kind: String,
    pub target: Vec<String>,
}

/// A project id and its entries.
type Project = (String, Vec<Env>);

/// Entries per project. Only projects in the list exist; every project belongs to `TEAM`.
#[derive(Clone, Default)]
pub struct Vercel(pub Arc<Mutex<Vec<Project>>>);

fn error(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"error": {"code": code, "message": code}}))
}

impl Vercel {
    pub fn with_project(p: &str) -> Self {
        let v = Self::default();
        v.0.lock().unwrap().push((p.to_owned(), Vec::new()));
        v
    }

    pub fn entries(&self, p: &str) -> Vec<Env> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == p)
            .map(|(_, e)| e.clone())
            .unwrap_or_default()
    }
}

impl Respond for Vercel {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        if !bearer_ok(req) {
            return error(403, "forbidden");
        }
        if query(req, "teamId").as_deref() != Some(TEAM) {
            return error(403, "forbidden");
        }
        let Some(seg) = segments(req, "/v10/projects") else {
            return error(404, "not_found");
        };
        let [p, "env"] = seg.as_slice() else {
            return error(404, "not_found");
        };
        let mut projects = self.0.lock().unwrap();
        let Some((_, envs)) = projects.iter_mut().find(|(id, _)| *id == decode(p)) else {
            return error(404, "not_found");
        };
        match req.method.as_str() {
            "GET" => {
                let list: Vec<Value> = envs
                    .iter()
                    .map(|e| {
                        // Only a plain entry's value comes back readable.
                        let value = if e.kind == "plain" { e.value.clone() } else { format!("enc:{}", e.id) };
                        json!({"id": e.id, "key": e.key, "type": e.kind, "target": e.target, "value": value,
                               "securityIssues": []})
                    })
                    .collect();
                ResponseTemplate::new(200).set_body_json(
                    json!({"envs": list, "pagination": {"count": envs.len(), "next": null, "prev": null}}),
                )
            }
            "POST" => {
                let Some(b) = json_body(req).filter(|b| is_json(req) && b.is_object()) else {
                    return error(400, "bad_request");
                };
                let target: Option<Vec<String>> =
                    b.get("target").and_then(Value::as_array).map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    });
                let (Some(key), Some(value), Some(kind), Some(target)) =
                    (text(&b, "key"), text(&b, "value"), text(&b, "type"), target)
                else {
                    return error(400, "bad_request");
                };
                // Vercel refuses some entries (a reserved name, a value too large) inside a 201.
                if key.starts_with("VERCEL_") {
                    return ResponseTemplate::new(201).set_body_json(json!({
                        "failed": [{"error": {"code": "system_env_api_conflict", "message": "reserved name",
                                              "key": key}}],
                    }));
                }
                if !TYPES.contains(&kind)
                    || target.is_empty()
                    || !target.iter().all(|t| TARGETS.contains(&t.as_str()))
                {
                    return error(400, "bad_request");
                }
                let upsert = query(req, "upsert").as_deref() == Some("true");
                let clash = envs
                    .iter_mut()
                    .find(|e| e.key == key && e.target.iter().any(|t| target.contains(t)));
                let created = match clash {
                    Some(_) if !upsert => return error(403, "ENV_ALREADY_EXISTS"),
                    Some(e) => {
                        e.value = value.into();
                        e.kind = kind.into();
                        e.clone()
                    }
                    None => {
                        let e = Env {
                            id: format!("env_{}", envs.len() + 1),
                            key: key.into(),
                            value: value.into(),
                            kind: kind.into(),
                            target,
                        };
                        envs.push(e.clone());
                        e
                    }
                };
                ResponseTemplate::new(201).set_body_json(json!({
                    "created": {"id": created.id, "key": created.key, "type": created.kind,
                                "target": created.target, "value": format!("enc:{}", created.id)},
                    "failed": [],
                }))
            }
            _ => error(405, "method_not_allowed"),
        }
    }
}

fn scope(server: &MockServer, target: &str) -> Scope {
    Scope::new()
        .field("project", PROJECT)
        .field("target", target)
        .config("team_id", TEAM)
        .config(FAKE_URL, &server.uri())
}

fn p() -> HttpProvider {
    provider("vercel", "token")
}

#[tokio::test]
async fn passes_conformance() {
    let server = serve(Vercel::with_project(PROJECT)).await;
    conformance(&p(), &scope(&server, "production")).await;
}

#[tokio::test]
async fn upserts_encrypted_entries_for_its_own_target_only() {
    let fake = Vercel::with_project(PROJECT);
    let preview = Env {
        id: "env_preview".into(),
        key: "API_KEY".into(),
        value: "preview-value".into(),
        kind: "encrypted".into(),
        target: vec!["preview".into()],
    };
    fake.0.lock().unwrap()[0].1.push(preview.clone());
    let server = serve(fake.clone()).await;
    let s = scope(&server, "production");
    for v in ["one", "two"] {
        p().put(
            &s,
            vec![Item::new(
                RemoteKey::named("API_KEY"),
                SecretBytes::new(v.as_bytes().to_vec()),
            )],
        )
        .await
        .unwrap();
    }
    let entries = fake.entries(PROJECT);
    assert_eq!(
        entries.len(),
        2,
        "one entry per target, the second write updated the first"
    );
    assert!(entries.contains(&preview), "the preview entry is untouched");
    let prod = entries.iter().find(|e| e.target == ["production"]).unwrap();
    assert_eq!(
        (prod.value.as_str(), prod.kind.as_str()),
        ("two", "encrypted")
    );
}

#[tokio::test]
async fn never_deletes_and_never_reads_values() {
    let fake = Vercel::with_project(PROJECT);
    let server = serve(fake).await;
    let s = scope(&server, "production");
    let k = RemoteKey::named("API_KEY");
    assert_eq!(
        p().delete(&s, std::slice::from_ref(&k)).await.unwrap_err(),
        ProviderError::Unsupported
    );
    assert_eq!(err(p().get(&s, &[k]).await), ProviderError::Unsupported);
}

#[tokio::test]
async fn a_refused_token_or_another_team_is_auth_and_a_rate_limit_is_kept() {
    let server = serve(Vercel::with_project(PROJECT)).await;
    let bad = provider_with("vercel", "token", "wrong");
    assert_eq!(
        bad.list(&scope(&server, "production")).await.unwrap_err(),
        ProviderError::Auth
    );
    let other_team = scope(&server, "production").config("team_id", "team_other");
    assert_eq!(
        p().list(&other_team).await.unwrap_err(),
        ProviderError::Auth
    );
    fail_once(&server, 429, Some("5")).await;
    assert_eq!(
        p().list(&scope(&server, "production")).await.unwrap_err(),
        ProviderError::RateLimited {
            retry_after: Some(std::time::Duration::from_secs(5))
        }
    );
}

#[tokio::test]
async fn an_entry_vercel_lists_as_failed_inside_a_201_is_a_refusal_not_a_success() {
    let fake = Vercel::with_project(PROJECT);
    let server = serve(fake.clone()).await;
    let refused = p()
        .put(
            &scope(&server, "production"),
            vec![Item::new(
                RemoteKey::named("VERCEL_URL"),
                SecretBytes::new(b"x".to_vec()),
            )],
        )
        .await
        .unwrap_err();
    assert_eq!(refused, ProviderError::Invalid);
    assert!(fake.entries(PROJECT).is_empty(), "nothing was written");
}
