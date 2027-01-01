//! Secret sharing by link (owner decision 2026-12-06): pasted values, saved secrets through the gateway, opening
//! by link, revoking, roles and the internal route the gateway reads a share from.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use common::entities;
use common::people::World;
use ls_control_plane::auth::{OrgRole, ServiceToken};
use ls_control_plane::db::sql;
use ls_control_plane::project_access::{
    AccessFuture, Caller, ProjectAccessSource, ProjectRole, ProjectScope,
};
use ls_control_plane::share_rewrap::{RewrapError, RewrapFuture, ShareRewrap};
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use std::collections::BTreeMap;
use uuid::Uuid;

// Test-only token value.
const TOKEN: &str = "test-only-gateway-service-token-0123456789";

/// Stands in for the gateway: records what it was asked and answers with a sealed-key-shaped blob.
#[derive(Default)]
struct FakeGateway {
    down: AtomicBool,
    asked: Mutex<Vec<(Uuid, Uuid)>>,
}

fn hpke_blob() -> Vec<u8> {
    let mut b = vec![0x4c, 0x53, 1, 4];
    b.resize(1188, 0x5a);
    b
}

impl ShareRewrap for FakeGateway {
    fn rewrap(&self, org_id: Uuid, share_id: Uuid) -> RewrapFuture<'_> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org_id, share_id));
            if self.down.load(Ordering::SeqCst) {
                return Err(RewrapError::Unavailable);
            }
            Ok(hpke_blob())
        })
    }
}

/// Project roles from `project_members` rows given to a person directly; owners and admins are admins everywhere.
struct RowAccess;

impl ProjectAccessSource for RowAccess {
    fn scope<'a>(
        &'a self,
        c: &'a mut PgConnection,
        caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async move {
            if caller.user.is_none()
                || matches!(
                    caller.org_role,
                    None | Some(OrgRole::Owner | OrgRole::Admin)
                )
            {
                return Ok(ProjectScope {
                    everywhere: Some(ProjectRole::Admin),
                    projects: BTreeMap::new(),
                    only: None,
                });
            }
            let rows: Vec<(Uuid, String)> =
                sql::query_as("SELECT project_id, role FROM project_members WHERE user_id = $1")
                    .bind(caller.user)
                    .fetch_all(c)
                    .await?;
            let projects = rows
                .into_iter()
                .map(|(p, r)| {
                    let role = match r.as_str() {
                        "admin" => ProjectRole::Admin,
                        "developer" => ProjectRole::Developer,
                        _ => ProjectRole::Viewer,
                    };
                    (p, role)
                })
                .collect();
            Ok(ProjectScope {
                everywhere: None,
                projects,
                only: None,
            })
        })
    }
}

struct Setup {
    w: World,
    gw: Arc<FakeGateway>,
    org: Uuid,
    other: Uuid,
    project: Uuid,
    env: Uuid,
    prod: Uuid,
    secret: Uuid,
    prod_secret: Uuid,
}

async fn new_org(w: &World, name: &str) -> Uuid {
    let r = w
        .anonymous()
        .post("/v1/orgs", json!({ "name": name }))
        .await;
    w.internal_id(r.expect(StatusCode::CREATED).body["id"].as_str().unwrap())
        .await
}

async fn setup(name: &str) -> Setup {
    setup_with(name, false).await
}

/// `paid`: project roles come from `project_members` rows, as a paid build reads them.
async fn setup_with(name: &str, paid: bool) -> Setup {
    let gw = Arc::new(FakeGateway::default());
    let source: Arc<dyn ShareRewrap> = gw.clone();
    let w = World::start_with(|s| {
        let s = s
            .with_share_rewrap(source)
            .with_service_token(ServiceToken::new(SecretString::from(TOKEN)));
        if paid {
            s.with_project_access(Arc::new(RowAccess))
        } else {
            s
        }
    })
    .await;
    let org = new_org(&w, name).await;
    let other = new_org(&w, &format!("{name}-other")).await;
    let mut m = w.pg.make(org).await;
    let entities::Place { project, env } = m.place("p", "development").await;
    let prod = m.production(project, "production").await;
    let secret = m.secret(env, "API_KEY").await;
    let prod_secret = m.secret(prod, "API_KEY").await;
    for v in [1, 2] {
        m.version(secret, v).await;
        m.version(prod_secret, v).await;
    }
    Setup {
        w,
        gw,
        org,
        other,
        project,
        env,
        prod,
        secret,
        prod_secret,
    }
}

/// A link: the lookup the page sends, and the public key the API stores.
fn link(seed: u8) -> (String, String) {
    (
        URL_SAFE_NO_PAD.encode([seed; 32]),
        B64.encode([seed.wrapping_add(1); 1216]),
    )
}

fn pasted(seed: u8, max_views: i32) -> Value {
    let (lookup, public) = link(seed);
    let mut ct = vec![0x4c, 0x53, 1, 1];
    ct.resize(60, 0x11);
    json!({
        "label": "Staging DB for the contractor",
        "expires_in_seconds": 86400,
        "max_views": max_views,
        "lookup": lookup,
        "link_public_key": public,
        "pasted": {
            "bind_ref": ls_control_plane::public_id::to_ref(Uuid::now_v7()),
            "ciphertext": B64.encode(ct),
            "wrapped_dek": B64.encode(hpke_blob()),
        },
    })
}

fn saved(seed: u8, s: &Setup, env: Uuid, secret: Uuid, confirm: bool) -> Value {
    let (lookup, public) = link(seed);
    json!({
        "label": "API key for the agency",
        "expires_in_seconds": 3600,
        "max_views": 2,
        "lookup": lookup,
        "link_public_key": public,
        "secret": {
            "project_id": s.project,
            "environment_id": env,
            "secret_id": secret,
            "confirm_production": confirm,
        },
    })
}

async fn open(w: &World, seed: u8) -> common::people::Reply {
    w.anonymous()
        .post("/v1/shares/open", json!({ "lookup": link(seed).0 }))
        .await
}

#[tokio::test]
async fn a_pasted_value_opens_until_its_views_run_out_and_is_recorded() {
    let s = setup("share-pasted").await;
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/shares", pasted(1, 1))
            .await;
    let made = made.expect(StatusCode::CREATED).body;
    assert_eq!(made["kind"], "value");
    assert_eq!(made["state"], "active");
    assert_eq!(made["views"], 0);
    // Neither the link, its lookup nor any blob is ever listed.
    let text = made.to_string();
    assert!(!text.contains(&link(1).0) && !text.contains("ciphertext"));

    let opened = open(&s.w, 1).await.expect(StatusCode::OK).body;
    assert_eq!(
        opened["org_ref"],
        ls_control_plane::public_id::to_ref(s.org)
    );
    assert_eq!(opened["version"], 1);
    assert_eq!(opened["views_left"], 0);
    assert_eq!(opened["wrapped_dek"], B64.encode(hpke_blob()));
    // Used up: the same 404 as a link that never existed.
    open(&s.w, 1).await.expect(StatusCode::NOT_FOUND);
    open(&s.w, 99).await.expect(StatusCode::NOT_FOUND);

    let list = s.w.anonymous().dev(s.org).get("/v1/shares").await;
    let list = list.expect(StatusCode::OK).body;
    assert_eq!(list["items"][0]["state"], "used");
    assert_eq!(list["items"][0]["views"], 1);
    // Another org sees none of it.
    let theirs = s.w.anonymous().dev(s.other).get("/v1/shares").await;
    assert_eq!(theirs.expect(StatusCode::OK).body["items"], json!([]));

    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.ends_with(&["share.created".to_owned(), "share.opened".to_owned()]));
    // The gateway is never asked for a pasted value.
    assert!(s.gw.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn checking_a_link_says_only_whether_it_opens_and_counts_no_view() {
    let s = setup("share-check").await;
    let check = |seed: u8| {
        let w = &s.w;
        async move {
            w.anonymous()
                .post("/v1/shares/check", json!({ "lookup": link(seed).0 }))
                .await
        }
    };
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/shares", pasted(1, 1))
        .await
        .expect(StatusCode::CREATED);
    for _ in 0..3 {
        let live = check(1).await.expect(StatusCode::NO_CONTENT);
        assert!(live.text.is_empty(), "{}", live.text);
    }
    open(&s.w, 1).await.expect(StatusCode::OK);
    // Used up, and never made: the same answer.
    let used = check(1).await.expect(StatusCode::NOT_FOUND);
    let unknown = check(99).await.expect(StatusCode::NOT_FOUND);
    assert_eq!(used.body["title"], unknown.body["title"]);
    assert_eq!(used.body["detail"], unknown.body["detail"]);
    // The checks left no trace in the count or the ledger.
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds.iter().filter(|k| *k == "share.opened").count(), 1);
}

#[tokio::test]
async fn a_link_of_a_deleted_workspace_opens_nothing() {
    let s = setup("share-deleted").await;
    s.w.anonymous()
        .dev(s.org)
        .post("/v1/shares", pasted(1, 1))
        .await
        .expect(StatusCode::CREATED);
    s.w.exec("UPDATE orgs SET deleted_at = now() WHERE id = $1", &[s.org])
        .await;
    s.w.anonymous()
        .post("/v1/shares/check", json!({ "lookup": link(1).0 }))
        .await
        .expect(StatusCode::NOT_FOUND);
    open(&s.w, 1).await.expect(StatusCode::NOT_FOUND);
    // Restored, the link still has its one view.
    s.w.exec("UPDATE orgs SET deleted_at = NULL WHERE id = $1", &[s.org])
        .await;
    open(&s.w, 1).await.expect(StatusCode::OK);
}

#[tokio::test]
async fn a_link_can_have_its_own_expiration_and_view_limit_or_none() {
    let s = setup("share-limits").await;
    let post = |body: Value| {
        let w = &s.w;
        let org = s.org;
        async move { w.anonymous().dev(org).post("/v1/shares", body).await }
    };

    // No expiration and no view limit: it opens again and again, and says it has neither.
    let mut body = pasted(40, 1);
    body["expires_in_seconds"] = Value::Null;
    body["max_views"] = Value::Null;
    let made = post(body).await.expect(StatusCode::CREATED).body;
    assert_eq!(made["expires_at"], Value::Null);
    assert_eq!(made["max_views"], Value::Null);
    assert_eq!(made["state"], "active");
    for _ in 0..3 {
        let opened = open(&s.w, 40).await.expect(StatusCode::OK).body;
        assert_eq!(opened["expires_at"], Value::Null);
        assert_eq!(opened["views_left"], Value::Null);
    }
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert_eq!(kinds.iter().filter(|k| *k == "share.opened").count(), 3);

    // A time of the maker's choosing (90 minutes) and 999 views.
    let mut body = pasted(41, 999);
    body["expires_in_seconds"] = json!(5400);
    let made = post(body).await.expect(StatusCode::CREATED).body;
    assert_eq!(made["max_views"], 999);
    let opened = open(&s.w, 41).await.expect(StatusCode::OK).body;
    assert_eq!(opened["views_left"], 998);
    let expires = time::OffsetDateTime::parse(
        opened["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let left = expires - time::OffsetDateTime::now_utc();
    assert!(left > time::Duration::minutes(88) && left <= time::Duration::minutes(90));

    // No expiration still stops at its view limit.
    let mut body = pasted(42, 1);
    body["expires_in_seconds"] = Value::Null;
    post(body).await.expect(StatusCode::CREATED);
    open(&s.w, 42).await.expect(StatusCode::OK);
    open(&s.w, 42).await.expect(StatusCode::NOT_FOUND);

    // Out of range, or a limit left out, is refused.
    for (ttl, views) in [
        (json!(59), json!(1)),
        (json!(3600), json!(1000)),
        (json!(3600), json!(0)),
    ] {
        let mut body = pasted(43, 1);
        body["expires_in_seconds"] = ttl;
        body["max_views"] = views;
        post(body).await.expect(StatusCode::BAD_REQUEST);
    }
    let mut body = pasted(43, 1);
    body.as_object_mut().unwrap().remove("expires_in_seconds");
    assert!(post(body).await.status.is_client_error());
}

#[tokio::test]
async fn a_saved_secret_is_shared_at_its_current_version_once_the_gateway_sealed_its_key() {
    let s = setup("share-saved").await;
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/shares", saved(2, &s, s.env, s.secret, false))
            .await;
    let made = made.expect(StatusCode::CREATED).body;
    assert_eq!(made["kind"], "secret");
    assert_eq!(made["secret_name"], "API_KEY");
    assert_eq!(made["version"], 2);
    let id: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(*s.gw.asked.lock().unwrap(), [(s.org, id)]);

    let opened = open(&s.w, 2).await.expect(StatusCode::OK).body;
    assert_eq!(
        opened["bind_ref"],
        ls_control_plane::public_id::to_ref(s.secret)
    );
    assert_eq!(opened["version"], 2);
    // The stored ciphertext of v2, as it is.
    assert_eq!(opened["ciphertext"], B64.encode(vec![2u8; 60]));
    assert_eq!(opened["views_left"], 1);

    // Revoked: the link opens nothing from now on.
    let del =
        s.w.anonymous()
            .dev(s.org)
            .delete(&format!("/v1/shares/{id}"))
            .await;
    del.expect(StatusCode::NO_CONTENT);
    open(&s.w, 2).await.expect(StatusCode::NOT_FOUND);
    // Another org cannot revoke it (and learns nothing).
    let theirs =
        s.w.anonymous()
            .dev(s.other)
            .delete(&format!("/v1/shares/{id}"))
            .await;
    theirs.expect(StatusCode::NOT_FOUND);
    let kinds: Vec<String> = s.w.ledger(s.org).await.into_iter().map(|e| e.0).collect();
    assert!(kinds.ends_with(&[
        "share.created".to_owned(),
        "share.opened".to_owned(),
        "share.revoked".to_owned()
    ]));
}

/// A saved secret's link has no key until the gateway sealed one: that is not a link somebody revoked.
#[tokio::test]
async fn a_link_without_its_key_is_being_prepared_and_then_failed() {
    let s = setup("share-preparing").await;
    let call = || s.w.anonymous().dev(s.org);
    let made = call()
        .post("/v1/shares", saved(6, &s, s.env, s.secret, false))
        .await
        .expect(StatusCode::CREATED)
        .body;
    let id: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    s.w.exec(
        "UPDATE secret_shares SET wrapped_dek = NULL WHERE id = $1",
        &[id],
    )
    .await;
    let state = async || call().get("/v1/shares").await.body["items"][0]["state"].clone();
    assert_eq!(state().await, "preparing");
    s.w.exec(
        "UPDATE secret_shares SET created_at = now() - interval '2 minutes' WHERE id = $1",
        &[id],
    )
    .await;
    assert_eq!(state().await, "failed");
    open(&s.w, 6).await.expect(StatusCode::NOT_FOUND);
    call()
        .delete(&format!("/v1/shares/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(state().await, "revoked");
}

#[tokio::test]
async fn production_needs_a_confirmation_and_a_gateway_failure_shares_nothing() {
    let s = setup("share-prod").await;
    let call = || s.w.anonymous().dev(s.org);
    let r = call()
        .post("/v1/shares", saved(3, &s, s.prod, s.prod_secret, false))
        .await;
    r.expect(StatusCode::BAD_REQUEST);
    assert_eq!(s.w.count("secret_shares", s.org, "true").await, 0);

    s.gw.down.store(true, Ordering::SeqCst);
    let r = call()
        .post("/v1/shares", saved(3, &s, s.prod, s.prod_secret, true))
        .await;
    r.expect(StatusCode::SERVICE_UNAVAILABLE);
    // The pending share is revoked, so it never opens.
    assert_eq!(
        s.w.count("secret_shares", s.org, "revoked_at IS NOT NULL")
            .await,
        1
    );
    open(&s.w, 3).await.expect(StatusCode::NOT_FOUND);

    s.gw.down.store(false, Ordering::SeqCst);
    let r = call()
        .post("/v1/shares", saved(4, &s, s.prod, s.prod_secret, true))
        .await;
    r.expect(StatusCode::CREATED);
    open(&s.w, 4).await.expect(StatusCode::OK);
}

#[tokio::test]
async fn only_those_who_manage_the_project_share_a_saved_secret_and_members_see_their_own() {
    let s = setup("share-roles").await;
    let owner = s.w.person("share-owner").await;
    let member = s.w.person("share-member").await;
    s.w.plant(s.org, owner.id, "owner").await;
    s.w.plant(s.org, member.id, "member").await;

    let r =
        s.w.as_("share-member")
            .org(s.org)
            .post("/v1/shares", saved(5, &s, s.env, s.secret, false))
            .await;
    let r = r.expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], "urn:locksmith:problem:policy-denied");

    // A pasted value: any member.
    s.w.as_("share-member")
        .org(s.org)
        .post("/v1/shares", pasted(6, 5))
        .await
        .expect(StatusCode::CREATED);
    s.w.as_("share-owner")
        .org(s.org)
        .post("/v1/shares", saved(7, &s, s.env, s.secret, false))
        .await
        .expect(StatusCode::CREATED);

    let mine = s.w.as_("share-member").org(s.org).get("/v1/shares").await;
    let mine = mine.expect(StatusCode::OK).body;
    assert_eq!(mine["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        mine["items"][0]["created_by"],
        s.w.user_public(member.id).await
    );
    let all = s.w.as_("share-owner").org(s.org).get("/v1/shares").await;
    assert_eq!(
        all.expect(StatusCode::OK).body["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // A member cannot revoke the owner's share.
    let owners = all_ids(&s, "share-owner").await;
    let theirs = owners.iter().find(|(_, by)| *by == owner.id).unwrap().0;
    s.w.as_("share-member")
        .org(s.org)
        .delete(&format!("/v1/shares/{theirs}"))
        .await
        .expect(StatusCode::NOT_FOUND);
}

async fn all_ids(s: &Setup, who: &str) -> Vec<(Uuid, Uuid)> {
    let r = s.w.as_(who).org(s.org).get("/v1/shares").await;
    let mut out = Vec::new();
    for i in r.expect(StatusCode::OK).body["items"].as_array().unwrap() {
        out.push((
            i["id"].as_str().unwrap().parse().unwrap(),
            s.w.internal_id(i["created_by"].as_str().unwrap()).await,
        ));
    }
    out
}

#[tokio::test]
async fn the_gateway_reads_only_a_pending_share_of_its_org() {
    let s = setup("share-internal").await;
    let (_, public) = link(8);
    let mut c = s.w.pg.admin().await;
    let pending: Uuid = sql::query_scalar(
        "INSERT INTO secret_shares (org_id, lookup_hash, label, project_id, environment_id, secret_id, bind_id, \
             version, link_public_key, ciphertext, max_views, expires_at) \
         VALUES ($1, $2, 'x', $3, $4, $5, $5, 2, $6, $7, 1, now() + interval '1 hour') RETURNING id",
    )
    .bind(s.org)
    .bind(vec![8u8; 32])
    .bind(s.project)
    .bind(s.env)
    .bind(s.secret)
    .bind(B64.decode(&public).unwrap())
    .bind(vec![2u8; 60])
    .fetch_one(&mut c)
    .await
    .unwrap();
    let uri = format!("/internal/v1/shares/{pending}");
    let as_gateway = |org: Uuid| {
        s.w.anonymous()
            .header("authorization", &format!("Bearer {TOKEN}"))
            .header("x-locksmith-org", &org.to_string())
    };
    let t = as_gateway(s.org)
        .get(&uri)
        .await
        .expect(StatusCode::OK)
        .body;
    assert_eq!(t["secret_id"], s.secret.to_string());
    assert_eq!(t["version"], 2);
    assert_eq!(t["link_public_key"], public);
    // Another org, no token, or a share that already has its key: nothing.
    as_gateway(s.other)
        .get(&uri)
        .await
        .expect(StatusCode::NOT_FOUND);
    s.w.anonymous()
        .get(&uri)
        .await
        .expect(StatusCode::UNAUTHORIZED);
    sql::query("UPDATE secret_shares SET wrapped_dek = $2 WHERE id = $1")
        .bind(pending)
        .bind(hpke_blob())
        .execute(&mut c)
        .await
        .unwrap();
    as_gateway(s.org)
        .get(&uri)
        .await
        .expect(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn without_a_gateway_a_saved_secret_cannot_be_shared_but_a_pasted_value_can() {
    let w = World::start().await;
    let org = new_org(&w, "share-no-gw").await;
    let body = json!({
        "label": "x",
        "expires_in_seconds": 3600,
        "max_views": 1,
        "lookup": link(9).0,
        "link_public_key": link(9).1,
        "secret": { "project_id": Uuid::nil(), "environment_id": Uuid::nil(), "secret_id": Uuid::nil() },
    });
    let r = w.anonymous().dev(org).post("/v1/shares", body).await;
    r.expect(StatusCode::SERVICE_UNAVAILABLE);
    w.anonymous()
        .dev(org)
        .post("/v1/shares", pasted(10, 1))
        .await
        .expect(StatusCode::CREATED);
}

fn pasted_in(seed: u8, project: Uuid) -> Value {
    let mut body = pasted(seed, 1);
    body["pasted"]["project_id"] = json!(project);
    body
}

fn ids(v: &Value) -> Vec<String> {
    let mut ids: Vec<String> = v["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

#[tokio::test]
async fn a_project_lists_its_own_links_and_its_admin_revokes_them() {
    let s = setup_with("share-project", true).await;
    let padmin = s.w.person("share-padmin").await;
    let dev = s.w.person("share-dev").await;
    let outsider = s.w.person("share-outsider").await;
    for p in [&padmin, &dev, &outsider] {
        s.w.plant(s.org, p.id, "member").await;
    }
    let mut c = s.w.pg.admin().await;
    for (who, role) in [(padmin.id, "admin"), (dev.id, "developer")] {
        sql::query("INSERT INTO project_members (org_id, project_id, user_id, role) VALUES ($1, $2, $3, $4)")
            .bind(s.org)
            .bind(s.project)
            .bind(who)
            .bind(role)
            .execute(&mut c)
            .await
            .unwrap();
    }
    let as_ = |who: &'static str| s.w.as_(who).org(s.org);

    // A value pasted on the project's page belongs to it; only someone who opens the project may do that.
    let devs = as_("share-dev")
        .post("/v1/shares", pasted_in(20, s.project))
        .await
        .expect(StatusCode::CREATED)
        .body;
    assert_eq!(devs["project_id"], s.project.to_string());
    as_("share-outsider")
        .post("/v1/shares", pasted_in(21, s.project))
        .await
        .expect(StatusCode::NOT_FOUND);
    // The owner shares a saved secret of the project and a value from the workspace page.
    let saved_share =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/shares", saved(22, &s, s.env, s.secret, false))
            .await
            .expect(StatusCode::CREATED)
            .body;
    let workspace =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/shares", pasted(23, 1))
            .await
            .expect(StatusCode::CREATED)
            .body;

    let in_project = format!("/v1/shares?project_id={}", s.project);
    let mut both = vec![
        devs["id"].as_str().unwrap().to_owned(),
        saved_share["id"].as_str().unwrap().to_owned(),
    ];
    both.sort();
    // The owner: the project's two links, not the workspace one.
    let r = s.w.anonymous().dev(s.org).get(&in_project).await;
    assert_eq!(ids(&r.expect(StatusCode::OK).body), both);
    // The project's admin: every link of the project, here and in the whole list (nothing else).
    let r = as_("share-padmin").get(&in_project).await;
    assert_eq!(ids(&r.expect(StatusCode::OK).body), both);
    let r = as_("share-padmin").get("/v1/shares").await;
    assert_eq!(ids(&r.expect(StatusCode::OK).body), both);
    // A developer: their own. Someone outside the project: nothing to see.
    let r = as_("share-dev").get(&in_project).await;
    assert_eq!(
        ids(&r.expect(StatusCode::OK).body),
        vec![devs["id"].as_str().unwrap().to_owned()]
    );
    as_("share-outsider")
        .get(&in_project)
        .await
        .expect(StatusCode::NOT_FOUND);

    // The developer cannot revoke the owner's link; the project's admin revokes the developer's, and not the
    // workspace one.
    let saved_id = saved_share["id"].as_str().unwrap();
    as_("share-dev")
        .delete(&format!("/v1/shares/{saved_id}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    let dev_id = devs["id"].as_str().unwrap();
    as_("share-padmin")
        .delete(&format!("/v1/shares/{dev_id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    as_("share-padmin")
        .delete(&format!("/v1/shares/{}", workspace["id"].as_str().unwrap()))
        .await
        .expect(StatusCode::NOT_FOUND);
    open(&s.w, 20).await.expect(StatusCode::NOT_FOUND);
    open(&s.w, 23).await.expect(StatusCode::OK);
    let r = as_("share-dev").get(&in_project).await;
    assert_eq!(
        r.expect(StatusCode::OK).body["items"][0]["state"],
        "revoked"
    );
}

#[tokio::test]
async fn revoking_drops_the_links_key_and_keeps_the_gateway_out() {
    let s = setup("share-revoke-key").await;
    let made =
        s.w.anonymous()
            .dev(s.org)
            .post("/v1/shares", pasted(30, 5))
            .await
            .expect(StatusCode::CREATED)
            .body;
    let id = made["id"].as_str().unwrap();
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/shares/{id}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    assert_eq!(
        s.w.count("secret_shares", s.org, "wrapped_dek IS NOT NULL")
            .await,
        0
    );
    open(&s.w, 30).await.expect(StatusCode::NOT_FOUND);

    // A share of a saved secret revoked while it waits for its key: the gateway can no longer read it.
    let (_, public) = link(31);
    let mut c = s.w.pg.admin().await;
    let pending: Uuid = sql::query_scalar(
        "INSERT INTO secret_shares (org_id, lookup_hash, label, project_id, environment_id, secret_id, bind_id, \
             version, link_public_key, ciphertext, max_views, expires_at) \
         VALUES ($1, $2, 'x', $3, $4, $5, $5, 2, $6, $7, 1, now() + interval '1 hour') RETURNING id",
    )
    .bind(s.org)
    .bind(vec![31u8; 32])
    .bind(s.project)
    .bind(s.env)
    .bind(s.secret)
    .bind(B64.decode(&public).unwrap())
    .bind(vec![2u8; 60])
    .fetch_one(&mut c)
    .await
    .unwrap();
    s.w.anonymous()
        .dev(s.org)
        .delete(&format!("/v1/shares/{pending}"))
        .await
        .expect(StatusCode::NO_CONTENT);
    s.w.anonymous()
        .header("authorization", &format!("Bearer {TOKEN}"))
        .header("x-locksmith-org", &s.org.to_string())
        .get(&format!("/internal/v1/shares/{pending}"))
        .await
        .expect(StatusCode::NOT_FOUND);
    // The database refuses a revoked share that keeps its key.
    let err = sql::query("UPDATE secret_shares SET wrapped_dek = $2 WHERE id = $1")
        .bind(pending)
        .bind(hpke_blob())
        .execute(&mut c)
        .await;
    assert!(err.is_err());
}

#[tokio::test]
async fn a_plan_can_shorten_links_cap_their_views_and_how_many_are_open() {
    let s = setup("share-plan").await;
    let post = async |body: Value| s.w.anonymous().dev(s.org).post("/v1/shares", body).await;
    // Made while the plan had no limit: it keeps what it was made with.
    let mut lasting = pasted(70, 1);
    lasting["expires_in_seconds"] = Value::Null;
    lasting["max_views"] = Value::Null;
    post(lasting.clone()).await.expect(StatusCode::CREATED);
    s.w.exec(
        r#"UPDATE plans SET limits = '{"share_link_days": 30, "share_link_views": 100, "share_links": 2}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    open(&s.w, 70).await.expect(StatusCode::OK);

    let refused = async |ttl: Value, views: Value| {
        let mut body = pasted(71, 1);
        body["expires_in_seconds"] = ttl;
        body["max_views"] = views;
        let r = post(body).await.expect(StatusCode::FORBIDDEN);
        assert_eq!(r.body["type"], "urn:locksmith:problem:plan-limit");
        r.body["detail"].as_str().unwrap().to_owned()
    };
    let days = "The Free plan includes 30 days for a share link";
    assert_eq!(refused(Value::Null, json!(1)).await, days);
    assert_eq!(refused(json!(30 * 86_400 + 1), json!(1)).await, days);
    let views = "The Free plan includes 100 views of a share link";
    assert_eq!(refused(json!(60), Value::Null).await, views);
    assert_eq!(refused(json!(60), json!(101)).await, views);
    // A saved secret's link follows the same plan, and the gateway is not asked to seal one that is refused.
    let mut long = saved(72, &s, s.env, s.secret, false);
    long["expires_in_seconds"] = json!(31 * 86_400);
    post(long).await.expect(StatusCode::FORBIDDEN);
    assert!(s.gw.asked.lock().unwrap().is_empty());

    // The longest the plan allows is allowed, and it takes the second place.
    let mut most = pasted(73, 100);
    most["expires_in_seconds"] = json!(30 * 86_400);
    let id = post(most).await.expect(StatusCode::CREATED).body["id"].clone();
    let full = post(pasted(74, 1)).await.expect(StatusCode::FORBIDDEN);
    assert_eq!(
        full.body["detail"],
        "The Free plan includes 2 open share links"
    );
    // A revoked link gives its place back, and so does one that is used up.
    let path = format!("/v1/shares/{}", id.as_str().unwrap());
    let gone = s.w.anonymous().dev(s.org).delete(&path).await;
    assert!(gone.status.is_success(), "{}", gone.body);
    post(pasted(74, 1)).await.expect(StatusCode::CREATED);
    post(pasted(75, 1)).await.expect(StatusCode::FORBIDDEN);
    open(&s.w, 74).await.expect(StatusCode::OK);
    post(pasted(75, 1)).await.expect(StatusCode::CREATED);
}
