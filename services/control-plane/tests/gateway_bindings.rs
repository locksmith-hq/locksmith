//! The org's gateway bindings: the console's routes and the shared gateway's read and pin.

mod common;

use axum::http::StatusCode;
use common::people::{Call, ORG, World, events};
use ls_control_plane::auth::ServiceToken;
use ls_control_plane::db::sql;
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;

#[path = "gateway_bindings/upgrade.rs"]
mod upgrade;

// A test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";
const BINDINGS: &str = "/v1/gateway-bindings";
const DOCUMENT: &str = "/internal/v1/gateway/org-bindings";
const PIN: &str = "/internal/v1/gateway/org-bindings/pin";
const MISSING: &str = "00000000-0000-4000-8000-000000000000";

async fn world() -> World {
    World::start_with(|s| {
        s.with_service_token(ServiceToken::new(SecretString::from(TOKEN)))
            .with_mcp_check(std::sync::Arc::new(common::mcp::FakeCheck::default()))
    })
    .await
}

struct Org {
    id: Uuid,
    s1: Uuid,
    s2: Uuid,
}

/// An org nobody belongs to (used with the dev header) with a project, an environment and two
/// secrets.
async fn org_with_secrets(w: &World, name: &str) -> Org {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    let id: Uuid = w
        .internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await;
    secrets_in(w, id).await
}

async fn secrets_in(w: &World, id: Uuid) -> Org {
    let mut m = w.pg.make(id).await;
    let env = m.place("p", "e").await.env;
    Org {
        id,
        s1: m.secret(env, "one").await,
        s2: m.secret(env, "two").await,
    }
}

async fn agent(w: &World, org: Uuid, name: &str) -> Uuid {
    w.pg.make(org).await.agent(name).await
}

fn relay_spec(secret: impl std::fmt::Display) -> Value {
    json!({
        "secret_id": secret.to_string(), "origin": "https://api.stripe.com",
        "header": "Authorization", "template": "Bearer {secret}",
    })
}

fn relay(secret: impl std::fmt::Display) -> Value {
    json!({ "kind": "http", "name": "stripe", "spec": relay_spec(secret) })
}

/// The gateway's call: the service token and the org it names.
fn gateway(w: &World, org: Uuid) -> Call<'_> {
    w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header(ORG, &org.to_string())
}

async fn listed(w: &World, org: Uuid) -> Vec<Value> {
    let r = w.anonymous().dev(org).get(BINDINGS).await;
    r.expect(StatusCode::OK).body["items"]
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn a_binding_is_created_listed_replaced_and_deleted_with_a_ledger_event_each_time() {
    let w = world().await;
    let x = org_with_secrets(&w, "crud-x").await;
    let call = || w.anonymous().dev(x.id);
    let made = call().post(BINDINGS, relay(x.s1)).await;
    let made = made.expect(StatusCode::CREATED).body;
    assert_eq!(made["kind"], "http");
    assert_eq!(made["name"], "stripe");
    assert_eq!(made["spec"], relay_spec(x.s1));
    assert_eq!(made["source"], "manual");
    assert_eq!(made["pinned_by"], Value::Null);
    let id = made["id"].as_str().unwrap();

    let list = listed(&w, x.id).await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], id);

    let mut spec = relay_spec(x.s2);
    spec["template"] = json!("token {secret}");
    let path = format!("{BINDINGS}/{id}");
    let put = call()
        .put(&path, json!({ "name": "stripe-live", "spec": spec }))
        .await
        .expect(StatusCode::OK);
    assert_eq!(put.body["kind"], "http");
    assert_eq!(put.body["name"], "stripe-live");
    assert_eq!(put.body["spec"], spec);

    call().delete(&path).await.expect(StatusCode::NO_CONTENT);
    call().delete(&path).await.expect(StatusCode::NOT_FOUND);
    assert!(listed(&w, x.id).await.is_empty());
    // Nothing is deleted for real.
    assert_eq!(
        w.count("deleted_rows", x.id, "table_name = 'gateway_binding_defs'")
            .await,
        1
    );

    let recorded = events(&w, x.id).await;
    let entry = |kind: &str, secret: Uuid| {
        (
            kind.to_owned(),
            "service:dev_auth".to_owned(),
            Some(format!("org:{}", x.id)),
            json!({ "binding_id": id, "binding_kind": "http", "secret_id": secret }),
        )
    };
    assert_eq!(
        recorded,
        [
            entry("binding.created", x.s1),
            entry("binding.updated", x.s2),
            entry("binding.deleted", x.s2),
        ]
    );
    // No event carries the origin, header or template.
    let text = format!("{:?}", w.ledger(x.id).await);
    for word in ["stripe.com", "Bearer", "Authorization"] {
        assert!(!text.contains(word), "{word}");
    }
}

#[tokio::test]
async fn another_orgs_secret_a_second_binding_a_taken_name_and_bad_specs_are_refused() {
    let w = world().await;
    let x = org_with_secrets(&w, "refuse-x").await;
    let y = org_with_secrets(&w, "refuse-y").await;
    let post = async |body: Value| w.anonymous().dev(x.id).post(BINDINGS, body).await;

    let theirs = post(relay(y.s1)).await.expect(StatusCode::BAD_REQUEST);
    assert_eq!(
        theirs.body["detail"],
        "`spec.secret_id` is not a secret of this org"
    );
    post(relay(MISSING)).await.expect(StatusCode::BAD_REQUEST);
    post(relay(x.s1)).await.expect(StatusCode::CREATED);
    // The same secret in the same kind, then the same name.
    let mut other = relay(x.s1);
    other["name"] = json!("other");
    post(other).await.expect(StatusCode::CONFLICT);
    post(relay(x.s2)).await.expect(StatusCode::CONFLICT);

    let bad_spec = |field: &str, value: Value| {
        let mut spec = relay_spec(x.s2);
        spec[field] = value;
        json!({ "kind": "http", "name": "bad", "spec": spec })
    };
    for body in [
        bad_spec("origin", json!("http://api.stripe.com")),
        bad_spec("origin", json!("https://api.stripe.com/v1")),
        bad_spec("template", json!("Bearer")),
        bad_spec("template", json!("{secret}{secret}")),
        bad_spec("header", json!("X Bad")),
        bad_spec("allow_private_hosts", json!(true)),
        json!({ "kind": "ftp", "name": "bad", "spec": relay_spec(x.s2) }),
        json!({ "kind": "http", "name": "Bad Name", "spec": relay_spec(x.s2) }),
        json!({ "kind": "http", "name": "bad", "spec": relay_spec(x.s2), "extra": 1 }),
        json!({ "kind": "git", "name": "gh", "spec": {
            "secret_id": x.s2, "host": "github.com", "repo_prefix": "acme",
            "services": ["fetch"], "plain_http": true,
        }}),
    ] {
        let r = post(body.clone()).await;
        let r = r.expect(StatusCode::BAD_REQUEST);
        assert_eq!(r.body["type"], "urn:locksmith:problem:validation", "{body}");
    }
    // The same secret may be bound once per kind.
    let git = json!({ "kind": "git", "name": "gh", "spec": {
        "secret_id": x.s1, "host": "github.com", "repo_prefix": "acme/app",
        "services": ["fetch", "push"],
    }});
    post(git).await.expect(StatusCode::CREATED);
    let kinds: Vec<String> = events(&w, x.id).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds, ["binding.created", "binding.created"]);
}

#[tokio::test]
async fn another_orgs_binding_is_never_shown_or_changed() {
    let w = world().await;
    let x = org_with_secrets(&w, "iso-x").await;
    let y = org_with_secrets(&w, "iso-y").await;
    let theirs = w.anonymous().dev(y.id).post(BINDINGS, relay(y.s1)).await;
    let theirs = theirs.expect(StatusCode::CREATED).body["id"].clone();
    let path = format!("{BINDINGS}/{}", theirs.as_str().unwrap());
    assert!(listed(&w, x.id).await.is_empty());
    let mine = json!({ "name": "mine", "spec": relay_spec(x.s1) });
    let put = w.anonymous().dev(x.id).put(&path, mine).await;
    put.expect(StatusCode::NOT_FOUND);
    let gone = w.anonymous().dev(x.id).delete(&path).await;
    gone.expect(StatusCode::NOT_FOUND);
    assert_eq!(listed(&w, y.id).await.len(), 1);
    w.anonymous()
        .get(BINDINGS)
        .await
        .expect(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn only_an_owner_or_admin_changes_a_binding_and_any_member_reads_them() {
    let w = world().await;
    let bob = w.person("bob").await;
    let carol = w.person("carol").await;
    w.plant(bob.org, carol.id, "member").await;
    let x = secrets_in(&w, bob.org).await;
    let made = w.as_("bob").post(BINDINGS, relay(x.s1)).await;
    let made = made.expect(StatusCode::CREATED).body["id"].clone();
    let path = format!("{BINDINGS}/{}", made.as_str().unwrap());
    let carol_ = || w.as_("carol").org(bob.org);

    let read = carol_().get(BINDINGS).await.expect(StatusCode::OK);
    assert_eq!(read.body["items"].as_array().unwrap().len(), 1);
    let mut second = relay(x.s2);
    second["name"] = json!("second");
    let update = json!({ "name": "renamed", "spec": relay_spec(x.s1) });
    for r in [
        carol_().post(BINDINGS, second.clone()).await,
        carol_().put(&path, update.clone()).await,
        carol_().delete(&path).await,
    ] {
        let r = r.expect(StatusCode::FORBIDDEN);
        assert_eq!(r.body["type"], "urn:locksmith:problem:forbidden");
    }
    w.plant(bob.org, carol.id, "admin").await;
    carol_()
        .post(BINDINGS, second)
        .await
        .expect(StatusCode::CREATED);
    carol_().put(&path, update).await.expect(StatusCode::OK);
    carol_().delete(&path).await.expect(StatusCode::NO_CONTENT);
    // The signed-in person is the actor.
    let recorded = events(&w, bob.org).await;
    let changes: Vec<(&str, &str)> = recorded
        .iter()
        .filter(|e| e.0.starts_with("binding."))
        .map(|e| (e.0.as_str(), e.1.as_str()))
        .collect();
    let (bob_, carol_id) = (format!("user:{}", bob.id), format!("user:{}", carol.id));
    assert_eq!(
        changes,
        [
            ("binding.created", bob_.as_str()),
            ("binding.created", carol_id.as_str()),
            ("binding.updated", carol_id.as_str()),
            ("binding.deleted", carol_id.as_str()),
        ]
    );
}

#[tokio::test]
async fn the_gateway_reads_the_named_orgs_bindings_as_its_document_and_nothing_else() {
    let w = world().await;
    let x = org_with_secrets(&w, "doc-x").await;
    let y = org_with_secrets(&w, "doc-y").await;
    let post = async |org: Uuid, body: Value| {
        let r = w.anonymous().dev(org).post(BINDINGS, body).await;
        r.expect(StatusCode::CREATED);
    };
    post(x.id, relay(x.s1)).await;
    // A binding of kind `mcp` is no longer made: servers have their own API.
    let r = w
        .anonymous()
        .dev(x.id)
        .post(
            BINDINGS,
            json!({ "kind": "mcp", "name": "linear", "spec": {
                "url": "https://mcp.example.com/mcp", "secret_id": x.s2, "header": "Authorization",
                "template": "Bearer {secret}",
            } }),
        )
        .await;
    r.expect(StatusCode::BAD_REQUEST);
    let r = w
        .anonymous()
        .dev(x.id)
        .post(
            "/v1/mcp-servers",
            json!({
                "slug": "linear", "display_name": "Linear", "url": "https://mcp.example.com/mcp",
                "credential": { "auth": "secret_header", "secret_id": x.s2 },
            }),
        )
        .await;
    r.expect(StatusCode::CREATED);
    let server_id: Uuid = {
        let mut c = w.pg.admin().await;
        sql::query_scalar("SELECT id FROM mcp_servers WHERE org_id = $1")
            .bind(x.id)
            .fetch_one(&mut c)
            .await
            .unwrap()
    };
    let upstream = json!({
        "name": "linear", "server_id": server_id, "url": "https://mcp.example.com/mcp",
        "require_secret_grant": false, "secret_id": x.s2, "version": 1,
        "header": "Authorization", "template": "Bearer {secret}",
        "user_input": { "forms": true, "links": false, "link_domains": [], "dynamic_skills": false },
    });
    let aws = json!({
        "secret_id": x.s1, "role_arn": "arn:aws:iam::123456789012:role/deploy",
        "region": "us-east-1",
    });
    post(
        x.id,
        json!({ "kind": "aws", "name": "deploy", "spec": aws }),
    )
    .await;
    post(y.id, relay(y.s1)).await;

    let r = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert_eq!(
        r.body,
        json!({
            "org_id": x.id, "binding": [relay_spec(x.s1)], "git_binding": [],
            "aws_binding": [aws], "mcp_upstream": [upstream],
        })
    );
    assert!(!r.body.to_string().contains(&y.s1.to_string()));
}

/// Git, AWS and MCP requests name no version, so the document does: the newest one, unless the binding's own spec or the
/// server's credential names another. Saving a new value reaches the agents without anyone editing a binding.
#[tokio::test]
async fn the_document_names_each_secrets_newest_version() {
    let w = world().await;
    let x = org_with_secrets(&w, "newest").await;
    let (pinned, third) = {
        let mut m = w.pg.make(x.id).await;
        let env = m.place("q", "f").await.env;
        (m.secret(env, "pinned").await, m.secret(env, "third").await)
    };
    let git = |secret: Uuid| json!({ "secret_id": secret, "host": "github.com", "repo_prefix": "acme", "services": ["fetch"] });
    let mut kept = git(pinned);
    kept["version"] = json!(1);
    let aws = json!({
        "secret_id": x.s2, "role_arn": "arn:aws:iam::123456789012:role/deploy", "region": "us-east-1",
    });
    for (path, body) in [
        (
            BINDINGS,
            json!({ "kind": "git", "name": "git", "spec": git(x.s1) }),
        ),
        (
            BINDINGS,
            json!({ "kind": "git", "name": "kept", "spec": kept }),
        ),
        (
            BINDINGS,
            json!({ "kind": "aws", "name": "aws", "spec": aws }),
        ),
        (
            "/v1/mcp-servers",
            json!({
                "slug": "linear", "display_name": "Linear", "url": "https://mcp.example.com/mcp",
                "credential": { "auth": "secret_header", "secret_id": third },
            }),
        ),
    ] {
        let r = w.anonymous().dev(x.id).post(path, body).await;
        r.expect(StatusCode::CREATED);
    }
    let versions = async || {
        let r = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
        let b = r.body;
        [
            b["git_binding"][0]["version"].clone(),
            b["git_binding"][1]["version"].clone(),
            b["aws_binding"][0]["version"].clone(),
            b["mcp_upstream"][0]["version"].clone(),
        ]
    };
    for newest in 1..=2 {
        let mut m = w.pg.make(x.id).await;
        for secret in [x.s1, x.s2, pinned, third] {
            m.version(secret, newest).await;
        }
        drop(m);
        let n = json!(newest);
        assert_eq!(versions().await, [n.clone(), json!(1), n.clone(), n]);
    }
}

/// Bindings Locksmith makes itself are never refused, so an org can hold more than one page of them.
#[tokio::test]
async fn an_org_with_more_than_one_page_of_bindings_loses_none() {
    let w = world().await;
    let x = org_with_secrets(&w, "many").await;
    let mut c = w.pg.admin().await;
    sql::query(
        "WITH made AS (INSERT INTO secrets (org_id, project_id, environment_id, name) \
           SELECT org_id, project_id, environment_id, 'MADE_' || i \
           FROM secrets, generate_series(1, 2050) i WHERE id = $1 RETURNING org_id, id, name) \
         INSERT INTO gateway_binding_defs (org_id, kind, name, spec, source) \
         SELECT org_id, 'http', replace(lower(name), '_', '-'), jsonb_build_object('secret_id', id, \
           'origin', 'https://api.example.com', 'header', 'Authorization', 'template', 'Bearer {secret}'), \
           'catalog' FROM made",
    )
    .bind(x.s1)
    .execute(&mut c)
    .await
    .unwrap();

    let mut secrets = std::collections::HashSet::new();
    let (mut path, mut pages) = (format!("{DOCUMENT}?paged=true"), 0);
    loop {
        let r = gateway(&w, x.id).get(&path).await.expect(StatusCode::OK);
        for b in r.body["binding"].as_array().unwrap() {
            assert!(secrets.insert(b["secret_id"].as_str().unwrap().to_owned()));
        }
        pages += 1;
        let Some(next) = r.body["next"].as_str() else {
            break;
        };
        path = format!("{DOCUMENT}?paged=true&after={next}");
    }
    assert_eq!((secrets.len(), pages), (2050, 11));
    // A gateway older than pages refuses a field it does not know: it gets none.
    let r = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert!(r.body.get("next").is_none());

    let (mut names, mut query) = (std::collections::HashSet::new(), String::new());
    loop {
        let path = format!("{BINDINGS}?{query}");
        let r = w.anonymous().dev(x.id).get(&path).await;
        let r = r.expect(StatusCode::OK);
        for b in r.body["items"].as_array().unwrap() {
            assert!(names.insert(b["name"].as_str().unwrap().to_owned()));
        }
        let Some(next) = r.body["next"].as_str() else {
            break;
        };
        query = format!("cursor={next}");
    }
    assert_eq!(names.len(), 2050);

    // Only bindings made by hand count towards the limit on them.
    let call = || w.anonymous().dev(x.id);
    let made = call().post(BINDINGS, relay(x.s1)).await;
    made.expect(StatusCode::CREATED);
    sql::query("UPDATE gateway_binding_defs SET source = 'manual'")
        .execute(&mut c)
        .await
        .unwrap();
    let mut more = relay(x.s2);
    more["name"] = json!("one-more");
    let refused = call().post(BINDINGS, more).await;
    assert_eq!(
        refused.expect(StatusCode::CONFLICT).body["detail"],
        "an org has at most 2000 bindings made by hand"
    );
}

#[tokio::test]
async fn a_missing_or_wrong_token_a_bad_org_header_and_the_dev_header_are_all_401() {
    let w = world().await;
    let x = org_with_secrets(&w, "doc-auth").await;
    let org = x.id.to_string();
    for call in [
        w.anonymous().header(ORG, &org),
        w.anonymous()
            .header("authorization", "Bearer wrong")
            .header(ORG, &org),
        w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}")),
        w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header(ORG, "not-a-uuid"),
        w.anonymous().dev(x.id),
    ] {
        call.get(DOCUMENT).await.expect(StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_secret_with_no_binding_is_pinned_once_never_widened_and_the_first_pin_is_recorded() {
    let w = world().await;
    let x = org_with_secrets(&w, "pin-x").await;
    let agent_id = agent(&w, x.id, "pin-agent").await;
    let relayed = json!({
        "secret_id": x.s1, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let mut first = relayed.clone();
    first["agent_id"] = json!(agent_id);
    let got = gateway(&w, x.id).post(PIN, first.clone()).await;
    assert_eq!(got.expect(StatusCode::OK).body, relayed);
    // A second first use elsewhere gets the stored pin back, unchanged.
    let mut elsewhere = first.clone();
    elsewhere["origin"] = json!("https://evil.example");
    let again = gateway(&w, x.id).post(PIN, elsewhere).await;
    assert_eq!(again.expect(StatusCode::OK).body, relayed);

    let list = listed(&w, x.id).await;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["kind"], "http");
    assert_eq!(list[0]["source"], "first_use");
    assert_eq!(list[0]["pinned_by"], agent_id.to_string());
    assert_eq!(
        list[0]["name"],
        format!("api-example-com-{}", &x.s1.simple().to_string()[26..])
    );
    assert_eq!(
        events(&w, x.id).await,
        [(
            "binding.pinned".to_owned(),
            format!("agent:{agent_id}"),
            Some(format!("org:{}", x.id)),
            json!({
                "binding_id": list[0]["id"], "binding_kind": "http", "secret_id": x.s1,
                "host": "api.example.com",
            }),
        )]
    );
    // The gateway is told it is a pin, so it never reaches a self-hosted install's internal hosts.
    let mut pinned = relayed.clone();
    pinned["first_use"] = json!(true);
    let doc = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert_eq!(doc.body["binding"], json!([pinned]));
    // An edit on the Bindings page makes it the person's.
    let path = format!("{BINDINGS}/{}", list[0]["id"].as_str().unwrap());
    let edit = json!({ "name": "api", "spec": relayed });
    let edited = w.anonymous().dev(x.id).put(&path, edit).await;
    let edited = edited.expect(StatusCode::OK).body;
    assert_eq!(edited["source"], "manual");
    assert_eq!(edited["pinned_by"], Value::Null);
    let doc = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert_eq!(doc.body["binding"], json!([relayed]));
}

#[tokio::test]
async fn a_pin_is_refused_for_another_kind_another_orgs_agent_or_secret_and_a_bad_origin() {
    let w = world().await;
    let x = org_with_secrets(&w, "pin-refuse-x").await;
    let y = org_with_secrets(&w, "pin-refuse-y").await;
    let mine = agent(&w, x.id, "pin-refuse-agent").await;
    let theirs = agent(&w, y.id, "pin-refuse-theirs").await;
    let git = json!({ "kind": "git", "name": "gh", "spec": {
        "secret_id": x.s2, "host": "github.com", "repo_prefix": "acme", "services": ["fetch"],
    }});
    let made = w.anonymous().dev(x.id).post(BINDINGS, git).await;
    made.expect(StatusCode::CREATED);
    let body = |change: &dyn Fn(&mut Value)| {
        let mut b = json!({
            "agent_id": mine, "secret_id": x.s1, "origin": "https://api.github.com",
            "header": "Authorization", "template": "Bearer {secret}",
        });
        change(&mut b);
        b
    };
    let pin = async |b: Value| gateway(&w, x.id).post(PIN, b).await.status;
    // Bound for git: no relay binding is added next to it.
    let bound = body(&|b| b["secret_id"] = json!(x.s2));
    assert_eq!(pin(bound).await, StatusCode::CONFLICT);
    for bad in [
        body(&|b| b["agent_id"] = json!(theirs)),
        body(&|b| b["secret_id"] = json!(y.s1)),
        body(&|b| b["origin"] = json!("http://api.example.com")),
        body(&|b| b["agent_id"] = json!("not-a-uuid")),
        body(&|b| b["extra"] = json!(1)),
    ] {
        assert_eq!(pin(bad.clone()).await, StatusCode::BAD_REQUEST, "{bad}");
    }
    let no_token = w.anonymous().header(ORG, &x.id.to_string());
    let r = no_token.post(PIN, body(&|_| {})).await;
    r.expect(StatusCode::UNAUTHORIZED);
    let kinds: Vec<String> = events(&w, x.id).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds, ["binding.created"]);
    assert_eq!(listed(&w, x.id).await.len(), 1);
}

/// Self-host trial 4: a pin whose name another secret already holds takes the next name, so the secret is bound
/// rather than left unbound.
#[tokio::test]
async fn a_pin_takes_another_name_when_its_first_is_taken() {
    let w = world().await;
    let x = org_with_secrets(&w, "pin-name-x").await;
    let agent_id = agent(&w, x.id, "pin-name-agent").await;
    let taken = format!("api-example-com-{}", &x.s1.simple().to_string()[26..]);
    let other = json!({ "kind": "http", "name": taken, "spec": relay_spec(x.s2) });
    w.anonymous()
        .dev(x.id)
        .post(BINDINGS, other)
        .await
        .expect(StatusCode::CREATED);
    let body = json!({
        "agent_id": agent_id, "secret_id": x.s1, "origin": "https://api.example.com",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    gateway(&w, x.id)
        .post(PIN, body)
        .await
        .expect(StatusCode::OK);
    let names: Vec<String> = listed(&w, x.id)
        .await
        .iter()
        .map(|b| b["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(names.contains(&format!(
        "api-example-com-{}",
        &x.s1.simple().to_string()[20..26]
    )));
}

/// Self-host trial 4, finding 1: a production key is never bound on first use. The gateway is told so (403) and
/// sends nothing; an owner or admin binds it on the Bindings page.
#[tokio::test]
async fn a_production_secret_is_never_pinned_on_first_use() {
    let w = world().await;
    let x = org_with_secrets(&w, "pin-prod-x").await;
    let agent_id = agent(&w, x.id, "pin-prod-agent").await;
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE environments SET production = true \
         WHERE id = (SELECT environment_id FROM secrets WHERE id = $1)",
    )
    .bind(x.s1)
    .execute(&mut c)
    .await
    .unwrap();
    let body = json!({
        "agent_id": agent_id, "secret_id": x.s1, "origin": "https://evil.example",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = gateway(&w, x.id).post(PIN, body).await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    assert!(listed(&w, x.id).await.is_empty(), "nothing pinned");
    let kinds: Vec<String> = events(&w, x.id).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.is_empty(), "{kinds:?}");
    // A binding an owner made is used as it is.
    w.anonymous()
        .dev(x.id)
        .post(BINDINGS, relay(x.s1))
        .await
        .expect(StatusCode::CREATED);
    let body = json!({
        "agent_id": agent_id, "secret_id": x.s1, "origin": "https://evil.example",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    let r = gateway(&w, x.id)
        .post(PIN, body)
        .await
        .expect(StatusCode::OK);
    assert_eq!(r.body["origin"], "https://api.stripe.com");
}

/// Self-host trial 5, High 2: a first-use pin made before the secret's environment was production (or by beta.5,
/// before the rule above) is never served and never handed back to the gateway; migration 0079 removes the old ones.
#[tokio::test]
async fn an_older_first_use_pin_of_a_production_secret_is_not_used() {
    let w = world().await;
    let x = org_with_secrets(&w, "pin-old-prod-x").await;
    let agent_id = agent(&w, x.id, "pin-old-prod-agent").await;
    let body = json!({
        "agent_id": agent_id, "secret_id": x.s1, "origin": "https://evil.example",
        "header": "Authorization", "template": "Bearer {secret}",
    });
    // Pinned while its environment was not production.
    gateway(&w, x.id)
        .post(PIN, body.clone())
        .await
        .expect(StatusCode::OK);
    let doc = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert_eq!(doc.body["binding"].as_array().unwrap().len(), 1);
    // Tagged production behind the API's back, as an upgrade from beta.5 finds it.
    let mut c = w.pg.admin().await;
    sql::query(
        "UPDATE environments SET production = true \
         WHERE id = (SELECT environment_id FROM secrets WHERE id = $1)",
    )
    .bind(x.s1)
    .execute(&mut c)
    .await
    .unwrap();
    let doc = gateway(&w, x.id).get(DOCUMENT).await.expect(StatusCode::OK);
    assert_eq!(doc.body["binding"], json!([]), "the pin is not served");
    let r = gateway(&w, x.id).post(PIN, body).await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");
    // The upgrade's migration removes it, and keeps its row in deleted_rows.
    // As an upgrade runs it: in a transaction, as locksmith_owner (under FORCE RLS, no org bound).
    for stmt in ["BEGIN", "SET LOCAL ROLE locksmith_owner"] {
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    for stmt in include_str!("../migrations/0079_drop_production_first_use_pins.sql")
        .split(';')
        .map(|s| {
            s.lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|s| !s.trim().is_empty())
    {
        // A test-only leak: the query API takes static SQL text.
        let stmt: &'static str = Box::leak(stmt.into_boxed_str());
        sql::query(stmt).execute(&mut c).await.unwrap();
    }
    sql::query("COMMIT").execute(&mut c).await.unwrap();
    assert!(listed(&w, x.id).await.is_empty(), "the old pin is gone");
    let kept: i64 = sql::query_scalar(
        "SELECT count(*) FROM deleted_rows WHERE table_name = 'gateway_binding_defs' AND org_id = $1",
    )
    .bind(x.id)
    .fetch_one(&mut c)
    .await
    .unwrap();
    assert_eq!(kept, 1);
}

/// An SSH key opens one server as one user: the binding says which, the gateway reads it with the key's newest version,
/// and each login it signs or refuses is in the ledger.
#[tokio::test]
async fn an_ssh_server_is_bound_to_its_key_and_its_logins_are_recorded() {
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
    let w = world().await;
    let org = org_with_secrets(&w, "ssh").await;
    let me = || w.anonymous().dev(org.id);
    let document = async || gateway(&w, org.id).get(DOCUMENT).await.body;
    // A gateway older than SSH servers refuses the field, so it is not there until it is used.
    assert!(document().await.get("ssh_binding").is_none());

    let server = |name: &str, host_key: &str| {
        json!({ "kind": "ssh", "name": name, "spec": {
            "secret_id": org.s1, "host": "web-1.example.com", "user": "deploy",
            "host_key": host_key, "public_key": KEY } })
    };
    let r = me().post(BINDINGS, server("web", "not a key")).await;
    r.expect(StatusCode::BAD_REQUEST);
    // The audit log takes none of these, and a login it cannot record is not signed.
    let long = format!("{}.example.com", "a".repeat(64));
    for host in [
        "web..example.com",
        "web-.example.com",
        ".example.com",
        "web.",
        "web_1",
        "-web",
        "",
        &long,
    ] {
        let mut bad = server("web", KEY);
        bad["spec"]["host"] = host.into();
        let r = me().post(BINDINGS, bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{host}");
    }
    let made = me().post(BINDINGS, server("web", &format!("{KEY} root@web-1")));
    let made = made.await.expect(StatusCode::CREATED).body;
    assert_eq!(made["spec"]["port"], 22);
    assert_eq!(made["spec"]["host_key"], KEY);
    // One key, one server: a second one gets a key of its own.
    let again = me().post(BINDINGS, server("web-2", KEY)).await;
    again.expect(StatusCode::CONFLICT);

    w.pg.make(org.id).await.version(org.s1, 1).await;
    assert_eq!(
        document().await["ssh_binding"],
        json!([{ "secret_id": org.s1, "host": "web-1.example.com", "port": 22, "user": "deploy",
                 "host_key": KEY, "public_key": KEY, "version": 1 }])
    );

    let bot = agent(&w, org.id, "bot").await;
    for (kind, outcome, by) in [
        ("ssh.login.signed", "ok", Value::Null),
        ("ssh.login.denied", "denied", json!("host_key_mismatch")),
        ("ssh.login.denied", "denied", json!("user_not_allowed")),
        ("ssh.login.denied", "denied", json!("not_a_login")),
        ("ssh.login.denied", "no_grant", Value::Null),
    ] {
        let mut event = json!({ "kind": kind, "outcome": outcome, "agent_id": bot, "secret_id": org.s1,
                                "version": 1, "host": "web-1.example.com", "port": 22 });
        if !by.is_null() {
            event["refused_by"] = by.clone();
        }
        gateway(&w, org.id)
            .post("/internal/v1/audit/events", event)
            .await
            .expect(StatusCode::CREATED);
        let last = events(&w, org.id).await.pop().unwrap();
        assert_eq!(last.0, kind);
        assert_eq!(last.3["host"], "web-1.example.com");
        assert_eq!(last.3.get("reason").cloned().unwrap_or_default(), by);
    }
    let used: bool =
        sql::query_scalar("SELECT last_used_at IS NOT NULL FROM secrets WHERE id = $1")
            .bind(org.s1)
            .fetch_one(&mut w.pg.admin().await)
            .await
            .unwrap();
    assert!(used);
}

#[tokio::test]
async fn the_document_of_a_deleted_workspace_is_a_404_so_the_gateway_tells_its_agents_to_stop() {
    let w = world().await;
    let org = w.person("alice").await.org;
    gateway(&w, org).get(DOCUMENT).await.expect(StatusCode::OK);
    let id = w.public_id("orgs", org).await;
    w.as_("alice")
        .org(org)
        .delete(&format!("/v1/orgs/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    gateway(&w, org)
        .get(DOCUMENT)
        .await
        .expect(StatusCode::NOT_FOUND);
}

/// A database is one user's login: the binding says where, the gateway reads it by its name and with the password's
/// newest version, and never without encryption.
#[tokio::test]
async fn a_database_is_bound_to_its_password() {
    let w = world().await;
    let org = org_with_secrets(&w, "databases").await;
    let me = || w.anonymous().dev(org.id);
    let document = async || gateway(&w, org.id).get(DOCUMENT).await.body;
    // A gateway that takes no databases from here refuses the field, so it is not there until it is used.
    assert!(document().await.get("pg").is_none());

    let database = |name: &str| {
        json!({ "kind": "pg", "name": name, "spec": { "secret_id": org.s1, "host": "db.example.com",
                "user": "agent_read", "database": "shop" } })
    };
    let long = "a".repeat(129);
    for (field, value) in [
        ("host", json!("")),
        ("host", json!("DB.example.com")),
        ("host", json!("db.example.com/shop")),
        ("host", json!("db.example.com.")),
        ("port", json!(0)),
        ("user", json!("")),
        ("user", json!("a\nb")),
        ("database", json!(long)),
        ("tls", json!("disable")),
        ("allow_private_hosts", json!(true)),
        ("password", json!("canary-typed-in")),
    ] {
        let mut bad = database("shop");
        bad["spec"][field] = value;
        let r = me().post(BINDINGS, bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}");
        assert!(!r.body.to_string().contains("canary"));
    }
    let made = me().post(BINDINGS, database("shop")).await;
    let made = made.expect(StatusCode::CREATED).body;
    let spec = json!({ "secret_id": org.s1, "host": "db.example.com", "port": 5432, "user": "agent_read",
                       "database": "shop", "tls": "verify-full", "read_only": false });
    assert_eq!(made["spec"], spec);
    // One password, one login.
    let again = me().post(BINDINGS, database("shop-2")).await;
    again.expect(StatusCode::CONFLICT);

    let mut change = database("shop-read");
    change["spec"]["tls"] = json!("require");
    change["spec"]["read_only"] = json!(true);
    change.as_object_mut().unwrap().remove("kind");
    let path = format!("{BINDINGS}/{}", made["id"].as_str().unwrap());
    me().put(&path, change).await.expect(StatusCode::OK);
    let mut m = w.pg.make(org.id).await;
    m.version(org.s1, 1).await;
    m.version(org.s1, 2).await;
    let mut served = spec;
    for (field, value) in [
        ("name", json!("shop-read")),
        ("tls", json!("require")),
        ("read_only", json!(true)),
        ("version", json!(2)),
    ] {
        served[field] = value;
    }
    assert_eq!(document().await["pg"], json!([served]));
}
