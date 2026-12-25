//! Deleting a secret knowingly: before the delete, admins see what uses it (MCP servers, bindings, integrations,
//! grants, shares); after it, each MCP server that signed in with it needs a new secret, and owners and admins are
//! told.

mod common;

use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use common::mcp::*;
use common::people::World;
use ls_control_plane::app::AgentOAuth;
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use ls_control_plane::notify::mailer::{MailFuture, Mailer, OutboundMail};
use secrecy::SecretString;
use serde_json::Value;
use uuid::Uuid;

/// A mailer that keeps what it was given.
#[derive(Default)]
struct Outbox(Mutex<Vec<OutboundMail>>);

impl Mailer for Outbox {
    fn kind(&self) -> &'static str {
        "test"
    }

    fn send<'a>(&'a self, mail: &'a OutboundMail) -> MailFuture<'a> {
        Box::pin(async move {
            self.0.lock().unwrap().push(mail.clone());
            Ok(())
        })
    }
}

async fn path_of(w: &World, secret: Uuid) -> String {
    let mut c = w.pg.admin().await;
    let (project, env): (Uuid, Uuid) =
        sql::query_as("SELECT project_id, environment_id FROM secrets WHERE id = $1")
            .bind(secret)
            .fetch_one(&mut c)
            .await
            .unwrap();
    format!("/v1/projects/{project}/environments/{env}/secrets/{secret}")
}

#[tokio::test]
async fn deleting_a_secret_lists_its_uses_first_and_tells_owners_and_admins() {
    let check = Arc::new(FakeCheck::default());
    let outbox = Arc::new(Outbox::default());
    let (probe, mailer) = (check.clone(), outbox.clone());
    let w = World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_project_access(Arc::new(RowAccess))
            .with_mcp_check(probe)
            .with_mailer(mailer)
            .with_agent_oauth(AgentOAuth::new("https://console.example.test", None))
    })
    .await;
    let x = workspace(&w, "usages").await;
    let [s1, s2, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    member(&w, x.id, "carol", "member").await;
    check.lists(&["get_issue"]);
    let linear = connect(&w, x.id, custom("linear", s1)).await;
    let path = path_of(&w, s1).await;

    // Admins see what uses it; to a member who may not delete it, it is not there.
    let seen = as_in(&w, "adam", x.id)
        .get(&format!("{path}/usages"))
        .await
        .expect(StatusCode::OK)
        .body;
    let items = seen["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{seen}");
    assert_eq!(items[0]["kind"], "mcp_server");
    assert_eq!(items[0]["name"], "linear");
    assert_eq!(items[0]["ref_id"], linear.to_string());
    assert_eq!(items[0]["breaks"], true);
    assert_eq!(items[0]["of_kind"], 1);
    as_in(&w, "carol", x.id)
        .get(&format!("{path}/usages"))
        .await
        .expect(StatusCode::NOT_FOUND);
    // A secret nothing uses has nothing to list.
    let other = path_of(&w, s2).await;
    let none = as_in(&w, "olga", x.id)
        .get(&format!("{other}/usages"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(none["items"], Value::Array(vec![]));

    // Deleted anyway: the server needs a new secret, and the ledger says so.
    as_in(&w, "olga", x.id)
        .delete(&path)
        .await
        .expect(StatusCode::NO_CONTENT);
    let server = as_in(&w, "olga", x.id)
        .get(&format!("{SERVERS}/{linear}"))
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(server["status"], "needs_sign_in");
    assert_eq!(server["secret_id"], Value::Null);
    let ledger = w.ledger(x.id).await;
    assert_eq!(
        ledger
            .iter()
            .filter(|e| e.0 == "mcp.server_needs_attention")
            .count(),
        1
    );

    // The owner and the admin are told, with the server's name and a link to its settings; a member is not.
    for who in ["olga", "adam"] {
        let page = as_in(&w, who, x.id)
            .get("/v1/notifications")
            .await
            .expect(StatusCode::OK)
            .body;
        let told: Vec<&Value> = page["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["kind"] == "mcp.server_needs_attention")
            .collect();
        assert_eq!(told.len(), 1, "{who}: {page}");
        assert_eq!(told[0]["title"], "linear needs a new secret");
        assert_eq!(told[0]["level"], "urgent");
        assert_eq!(
            told[0]["payload"]["link"],
            format!("/access/mcp-servers/{linear}/settings")
        );
    }
    let page = as_in(&w, "carol", x.id)
        .get("/v1/notifications")
        .await
        .expect(StatusCode::OK)
        .body;
    assert!(
        !page["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["kind"] == "mcp.server_needs_attention"),
        "{page}"
    );

    // The same words go by email to the owner and the admin, once each, linking to the server's settings by its public
    // id, the one the console knows.
    let public: String = sql::query_scalar("SELECT public_id FROM public_ids WHERE id = $1")
        .bind(linear)
        .fetch_one(&mut w.pg.admin().await)
        .await
        .unwrap();
    let mail = outbox.0.lock().unwrap().clone();
    let mut to: Vec<&str> = mail
        .iter()
        .filter(|m| m.subject.contains("linear needs a new secret"))
        .map(|m| m.to.as_str())
        .collect();
    to.sort_unstable();
    assert_eq!(
        to.len(),
        2,
        "{:?}",
        mail.iter().map(|m| (&m.to, &m.subject)).collect::<Vec<_>>()
    );
    assert!(
        to.iter()
            .all(|t| t.starts_with("olga@") || t.starts_with("adam@")),
        "{to:?}"
    );
    assert!(
        mail.iter()
            .filter(|m| m.subject.contains("linear needs a new secret"))
            .all(|m| m
                .text
                .contains(&format!("/access/mcp-servers/{public}/settings")))
    );

    // A new secret makes it active again by itself.
    check.lists(&["get_issue"]);
    let [_, _, s3] = x.secrets;
    let fixed = as_in(&w, "olga", x.id)
        .patch(
            &format!("{SERVERS}/{linear}"),
            serde_json::json!({ "credential": { "auth": "secret_header", "secret_id": s3 } }),
        )
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(fixed["status"], "active", "{fixed}");
}

/// Every kind of use is found by its own match, and what has expired or been revoked is left out.
#[tokio::test]
async fn usages_find_every_kind_and_skip_what_no_longer_works() {
    let check = Arc::new(FakeCheck::default());
    let w = world_checked(check).await;
    let x = workspace(&w, "every-use").await;
    let [s1, _, _] = x.secrets;
    member(&w, x.id, "adam", "admin").await;
    let path = path_of(&w, s1).await;
    {
        let mut c = w.pg.admin().await;
        let (org, project, env): (Uuid, Uuid, Uuid) =
            sql::query_as("SELECT org_id, project_id, environment_id FROM secrets WHERE id = $1")
                .bind(s1)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let user: Uuid =
            sql::query_scalar("SELECT user_id FROM memberships WHERE org_id = $1 LIMIT 1")
                .bind(org)
                .fetch_one(&mut c)
                .await
                .unwrap();
        let mut run = async |q: &str| {
            sql::query(sqlx_core::sql_str::AssertSqlSafe(q.to_owned()))
                .bind(org)
                .bind(project)
                .bind(env)
                .bind(s1)
                .bind(user)
                .execute(&mut c)
                .await
                .unwrap_or_else(|e| panic!("{q}: {e}"));
        };
        run(
            "INSERT INTO gateway_binding_defs (org_id, kind, name, spec) \
             SELECT $1, 'http', 'deploy-bot', jsonb_build_object('secret_id', $4::text) \
             WHERE $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL AND $5::uuid IS NOT NULL",
        )
        .await;
        run("INSERT INTO integration_connections (org_id, project_id, name, provider, auth_method, credentials) \
             SELECT $1, $2, 'Vercel', 'vercel', 'token', jsonb_build_object('token', jsonb_build_object('secret_id', $4::text)) \
             WHERE $3::uuid IS NOT NULL AND $5::uuid IS NOT NULL")
            .await;
        for (name, expires) in [
            ("live-agent", "NULL"),
            ("old-agent", "now() - interval '1 day'"),
        ] {
            run(&format!(
                "WITH a AS (INSERT INTO agents (org_id, name) \
                   SELECT $1, '{name}' WHERE $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL \
                   AND $5::uuid IS NOT NULL RETURNING id) \
                 INSERT INTO agent_grants (org_id, agent_id, secret_id, expires_at) SELECT $1, id, $4, {expires} FROM a"
            ))
            .await;
        }
        run("INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id, expires_at) \
             SELECT $1, $2, $3, $4, user_id, now() - interval '1 day' FROM memberships \
             WHERE org_id = $1 AND user_id <> $5 LIMIT 1")
            .await;
        run(
            "INSERT INTO access_grants (org_id, project_id, environment_id, secret_id, user_id) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .await;
        // Listed: a live link, and one with no expiration or view limit. Not listed: revoked, used up.
        for (label, views, max_views, expires, revoked) in [
            (
                "For the auditor",
                "0",
                "1",
                "now() + interval '1 day'",
                "NULL",
            ),
            ("Lasting link", "7", "NULL", "NULL", "NULL"),
            (
                "Revoked link",
                "0",
                "1",
                "now() + interval '1 day'",
                "now()",
            ),
            ("Used-up link", "2", "2", "NULL", "NULL"),
        ] {
            run(&format!(
                "INSERT INTO secret_shares (org_id, project_id, environment_id, secret_id, bind_id, lookup_hash, label, \
                   version, link_public_key, ciphertext, views, max_views, expires_at, revoked_at) \
                 SELECT $1, $2, $3, $4, $4, sha256(convert_to('{label}', 'UTF8')), '{label}', 1, \
                   decode(repeat('00', 1216), 'hex'), decode(repeat('00', 48), 'hex'), {views}, {max_views}, \
                   {expires}, {revoked} WHERE $5::uuid IS NOT NULL"
            ))
            .await;
        }
    }
    let seen = as_in(&w, "adam", x.id)
        .get(&format!("{path}/usages"))
        .await
        .expect(StatusCode::OK)
        .body;
    let got: Vec<(String, String, bool)> = seen["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["kind"].as_str().unwrap().to_owned(),
                i["name"].as_str().unwrap().to_owned(),
                i["breaks"].as_bool().unwrap(),
            )
        })
        .collect();
    let want = [
        ("binding", "deploy-bot", true),
        ("integration", "Vercel", true),
        ("agent_grant", "live-agent", false),
        ("access_grant", "A user", false),
        ("share", "For the auditor", false),
        ("share", "Lasting link", false),
    ];
    assert_eq!(got.len(), want.len(), "{seen}");
    for (k, n, b) in want {
        assert!(
            got.contains(&(k.to_owned(), n.to_owned(), b)),
            "missing {k} {n}: {seen}"
        );
    }
}
