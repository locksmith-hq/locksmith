//! The pickers of the built-in manifests (`[[ops.options]]`): one documented read that lists what a sync's scope
//! field may name, answered in the shape the provider documents, turned into value and name pairs sorted by name.

use ls_providers::{Choice, Provider, Scope, registry};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

struct Case {
    id: &'static str,
    auth: &'static str,
    field: &'static str,
    path: &'static str,
    config: &'static [(&'static str, &'static str)],
    instance: Option<&'static str>,
    answer: serde_json::Value,
    want: &'static [(&'static str, &'static str)],
}

fn cases() -> Vec<Case> {
    vec![
        // https://vercel.com/docs/rest-api/reference/endpoints/projects/retrieve-a-list-of-projects
        Case {
            id: "vercel",
            auth: "token",
            field: "project",
            path: "/v10/projects",
            config: &[("team_id", "team_a1")],
            instance: None,
            answer: json!({ "projects": [{ "id": "prj_2", "name": "web" }, { "id": "prj_1", "name": "api" }],
                            "pagination": { "count": 2, "next": null } }),
            want: &[("prj_1", "api"), ("prj_2", "web")],
        },
        // https://open-api.netlify.com/#tag/site/operation/listSitesForAccount
        Case {
            id: "netlify",
            auth: "token",
            field: "site_id",
            path: "/api/v1/acme/sites",
            config: &[("account", "acme")],
            instance: None,
            answer: json!([{ "id": "site-b", "name": "web", "account_slug": "acme" },
                           { "id": "site-a", "name": "docs", "account_slug": "acme" }]),
            want: &[("site-a", "docs"), ("site-b", "web")],
        },
        // https://api-docs.render.com/reference/list-services
        Case {
            id: "render",
            auth: "api_key",
            field: "service_id",
            path: "/v1/services",
            config: &[],
            instance: None,
            answer: json!([{ "cursor": "c1", "service": { "id": "srv-b", "name": "worker" } },
                           { "cursor": "c2", "service": { "id": "srv-a", "name": "api" } }]),
            want: &[("srv-a", "api"), ("srv-b", "worker")],
        },
        // https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/
        Case {
            id: "cloudflare-workers",
            auth: "token",
            field: "script",
            path: "/client/v4/accounts/acc1/workers/scripts",
            config: &[("account_id", "acc1")],
            instance: None,
            answer: json!({ "success": true, "result": [{ "id": "api-worker" }] }),
            want: &[("api-worker", "api-worker")],
        },
        // https://supabase.com/docs/reference/api/v1-list-all-projects
        Case {
            id: "supabase",
            auth: "token",
            field: "project_ref",
            path: "/v1/projects",
            config: &[],
            instance: None,
            answer: json!([{ "id": "abcdefghijklmnopqrst", "name": "shop" }]),
            want: &[("abcdefghijklmnopqrst", "shop")],
        },
        // https://docs.gitlab.com/api/projects/#list-all-projects
        Case {
            id: "gitlab",
            auth: "token",
            field: "project_id",
            path: "/api/v4/projects",
            config: &[],
            instance: Some("instance_url"),
            answer: json!([{ "id": 42, "path_with_namespace": "acme/web" }]),
            want: &[("42", "acme/web")],
        },
        // https://docs.databricks.com/api/workspace/secrets/listscopes
        Case {
            id: "databricks",
            auth: "token",
            field: "secret_scope",
            path: "/api/2.0/secrets/scopes/list",
            config: &[],
            instance: Some("workspace_url"),
            answer: json!({ "scopes": [{ "name": "app", "backend_type": "DATABRICKS" }] }),
            want: &[("app", "app")],
        },
    ]
}

#[tokio::test]
async fn pickers_list_what_a_sync_may_name_with_one_read() {
    for c in cases() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(c.path))
            .respond_with(ResponseTemplate::new(200).set_body_json(c.answer.clone()))
            .mount(&server)
            .await;
        let mut scope = Scope::new().config(c.instance.unwrap_or(FAKE_URL), &server.uri());
        for (k, v) in c.config {
            scope = scope.config(k, v);
        }
        let got = provider(c.id, c.auth)
            .options(c.field, &scope)
            .await
            .unwrap_or_else(|e| panic!("{}: {e:?}", c.id));
        let want: Vec<Choice> = c
            .want
            .iter()
            .map(|(v, l)| Choice {
                value: (*v).to_owned(),
                label: (*l).to_owned(),
            })
            .collect();
        assert_eq!(got, want, "{}", c.id);
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1, "{}: one read", c.id);
        assert!(
            provider(c.id, c.auth)
                .options("nope", &scope)
                .await
                .is_err(),
            "{}: only listed fields have a picker",
            c.id
        );
    }
    let with: Vec<&str> = registry::BUILTIN
        .iter()
        .map(|(id, _)| registry::find(id).unwrap())
        // Native adapters (GitHub) test their pickers with their own fake.
        .filter(|m| m.adapter == ls_providers::manifest::Adapter::Http)
        .filter(|m| !m.option_fields().is_empty())
        .map(|m| {
            registry::BUILTIN
                .iter()
                .find(|(id, _)| *id == m.id)
                .unwrap()
        })
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(
        with.len(),
        cases().len(),
        "every picker has a case: {with:?}"
    );
}

#[tokio::test]
async fn a_picker_follows_pages_and_sends_the_sign_in() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v10/projects"))
        .and(query_param("until", "1700"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "projects": [{ "id": "prj_9", "name": "zeta" }], "pagination": { "next": null } }),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v10/projects"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!({ "projects": [{ "id": "prj_1", "name": "alpha" }], "pagination": { "next": 1700 } }),
        ))
        .mount(&server)
        .await;
    let scope = Scope::new()
        .config(FAKE_URL, &server.uri())
        .config("team_id", "team_a1");
    let got = provider("vercel", "token")
        .options("project", &scope)
        .await
        .unwrap();
    let names: Vec<&str> = got.iter().map(|c| c.label.as_str()).collect();
    assert_eq!(names, ["alpha", "zeta"]);
}

#[test]
fn a_picker_cannot_name_a_sync_target() {
    let src = registry::BUILTIN
        .iter()
        .find(|(id, _)| *id == "vercel")
        .unwrap()
        .1
        .replace(
            "request = { path = \"/v10/projects\", query",
            "request = { path = \"/v10/projects/{{scope.target}}\", query",
        );
    let err = ls_providers::Manifest::parse(&src).unwrap_err();
    assert!(
        err.to_string().contains("cannot use a sync's scope"),
        "{err}"
    );
}
