//! The connection check of each built-in manifest (`[ops.check]`, run before a connection is saved): one read-only
//! call, on the path the provider documents, with the sign-in the manifest puts on every call. A refused credential is
//! an `auth` error, a missing account or target `not_found`, and nothing is written.

use ls_providers::{Provider, ProviderError, Scope};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

/// One provider's check: its auth field and header, the documented path, and the settings and target it needs.
struct Case {
    id: &'static str,
    field: &'static str,
    auth_header: &'static str,
    auth_value: String,
    path: &'static str,
    config: &'static [(&'static str, &'static str)],
    scope: &'static [(&'static str, &'static str)],
    /// The config field holding the instance URL, for a manifest whose base URL is a setting.
    instance: Option<&'static str>,
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

fn cases() -> Vec<Case> {
    vec![
        // https://vercel.com/docs/rest-api/teams/get-a-team
        Case {
            id: "vercel",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/v2/teams/team_a1b2c3d4",
            config: &[("team_id", "team_a1b2c3d4")],
            scope: &[],
            instance: None,
        },
        // https://open-api.netlify.com/#tag/accountMembership/operation/getAccount
        Case {
            id: "netlify",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/api/v1/accounts/acme",
            config: &[("account", "acme")],
            scope: &[],
            instance: None,
        },
        // https://api-docs.render.com/reference/list-owners
        Case {
            id: "render",
            field: "api_key",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/v1/owners",
            config: &[],
            scope: &[],
            instance: None,
        },
        // https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/list/
        Case {
            id: "cloudflare-workers",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/client/v4/accounts/acc123/workers/scripts",
            config: &[("account_id", "acc123")],
            scope: &[],
            instance: None,
        },
        // https://circleci.com/docs/api/v2/index.html#operation/getCurrentUser
        Case {
            id: "circleci",
            field: "token",
            auth_header: "circle-token",
            auth_value: TOKEN.to_owned(),
            path: "/api/v2/me",
            config: &[],
            scope: &[],
            instance: None,
        },
        // https://docs.gitlab.com/api/users/#get-the-current-user
        Case {
            id: "gitlab",
            field: "token",
            auth_header: "private-token",
            auth_value: TOKEN.to_owned(),
            path: "/api/v4/user",
            config: &[],
            scope: &[],
            instance: Some("instance_url"),
        },
        // https://supabase.com/docs/reference/api/v1-list-all-projects
        Case {
            id: "supabase",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/v1/projects",
            config: &[],
            scope: &[],
            instance: None,
        },
        // https://developer.atlassian.com/cloud/bitbucket/rest/api-group-repositories/#api-repositories-workspace-repo-slug-get
        Case {
            id: "bitbucket",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/2.0/repositories/acme/web",
            config: &[],
            scope: &[("workspace", "acme"), ("repo_slug", "web")],
            instance: None,
        },
        // https://developer.hashicorp.com/terraform/cloud-docs/api-docs/account
        Case {
            id: "terraform-cloud",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/api/v2/account/details",
            config: &[],
            scope: &[],
            instance: None,
        },
        // https://docs.databricks.com/api/workspace/secrets/listscopes
        Case {
            id: "databricks",
            field: "token",
            auth_header: "authorization",
            auth_value: bearer(),
            path: "/api/2.0/secrets/scopes/list",
            config: &[],
            scope: &[],
            instance: Some("workspace_url"),
        },
    ]
}

fn scope_for(c: &Case, server: &MockServer) -> Scope {
    let mut s = Scope::new().config(c.instance.unwrap_or(FAKE_URL), &server.uri());
    for (k, v) in c.config {
        s = s.config(k, v);
    }
    for (k, v) in c.scope {
        s = s.field(k, v);
    }
    s
}

async fn server_for(c: &Case) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(c.path))
        .and(header(c.auth_header, c.auth_value.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(c.path))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn every_builtin_manifest_checks_its_sign_in_with_one_read() {
    let cases = cases();
    // Native adapters (GitHub) test their check with their own fake.
    let http = registry::BUILTIN
        .iter()
        .filter(|(id, _)| {
            registry::find(id).unwrap().adapter == ls_providers::manifest::Adapter::Http
        })
        .count();
    assert_eq!(
        cases.len(),
        http,
        "every built-in HTTP manifest has a check case"
    );
    for c in &cases {
        let server = server_for(c).await;
        let scope = scope_for(c, &server);
        provider(c.id, c.field)
            .check(&scope)
            .await
            .unwrap_or_else(|e| panic!("{}: the check should pass, got {e:?}", c.id));
        let refused = provider_with(c.id, c.field, "wrong").check(&scope).await;
        assert!(
            matches!(refused, Err(ProviderError::Auth)),
            "{}: a wrong token is an auth error, got {refused:?}",
            c.id
        );
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 2, "{}: one call per check", c.id);
        assert!(
            reqs.iter().all(|r| r.method.as_str() == "GET"),
            "{}: reads only",
            c.id
        );
    }
}

#[test]
fn checks_that_need_a_target_say_which_fields() {
    for c in cases() {
        let m = registry::find(c.id).unwrap();
        let want: std::collections::BTreeSet<String> =
            c.scope.iter().map(|(k, _)| (*k).to_owned()).collect();
        assert_eq!(m.check_scope_fields(), want, "{}", c.id);
        assert_eq!(m.check_needs_target(), !want.is_empty(), "{}", c.id);
    }
    // A repository's own token is the only sign-in that cannot be tried before a sync names its target.
    let needs: Vec<&str> = registry::BUILTIN
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| registry::find(id).unwrap().check_needs_target())
        .collect();
    assert_eq!(needs, ["bitbucket"]);
}
