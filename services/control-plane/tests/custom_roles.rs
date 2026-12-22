//! A member who holds one more role (`member_roles`): what the role gives, on every route, and what it never gives.
//! Roles come from a source installed as a paid build installs its own.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::http::{Method, StatusCode};
use common::people::{ORG, Person, World};
use ls_control_plane::app;
use ls_control_plane::authz::roles::{Registered, RoleSource};
use ls_control_plane::authz::routes::{Need, need_of};
use ls_control_plane::authz::{Area, Holder, Permission, grantable};
use ls_control_plane::db::sql::{self, PgConnection};
use ls_control_plane::problem::ApiError;
use ls_control_plane::project_access::AccessFuture;
use serde_json::json;
use uuid::Uuid;

static THINGS: Registered =
    Registered::new(0, grantable("things.view", Area("things"), "see things"));
const ADDED: &[Permission] = &[Permission::Registered(&THINGS)];

/// The role that holds every key there is, reserved ones and an unknown one included.
const ALL_KEYS: Uuid = Uuid::from_u128(0xa11);
/// The role that cannot be read.
const BROKEN: Uuid = Uuid::from_u128(0xbad);

fn every() -> Vec<Permission> {
    Permission::ALL
        .into_iter()
        .chain(ADDED.iter().copied())
        .collect()
}

/// The role that holds only `p`.
fn role_of(p: Permission) -> Uuid {
    let place = every().iter().position(|q| *q == p).unwrap();
    Uuid::from_u128(0x1000 + place as u128)
}

struct TestRoles;

impl RoleSource for TestRoles {
    fn permissions(&self) -> &'static [Permission] {
        ADDED
    }

    fn keys<'a>(&'a self, _: &'a mut PgConnection, role: Uuid) -> AccessFuture<'a, Vec<String>> {
        Box::pin(async move {
            if role == BROKEN {
                return Err(ApiError::bare(ls_control_plane::problem::Kind::Unavailable));
            }
            let all = every();
            Ok(match all.iter().find(|p| role_of(**p) == role) {
                Some(p) => vec![p.key().to_owned()],
                None if role == ALL_KEYS => all
                    .iter()
                    .map(|p| p.key().to_owned())
                    .chain(["things.unknown".to_owned()])
                    .collect(),
                None => Vec::new(),
            })
        })
    }
}

async fn world() -> World {
    World::start_with(|s| s.with_role_source(Arc::new(TestRoles))).await
}

/// A workspace of `boss`, with `name` as a member of it.
async fn member(w: &World, name: &str) -> (Person, Person) {
    let boss = w.person(&format!("{name}-boss")).await;
    let me = w.person(name).await;
    w.plant(boss.org, me.id, "member").await;
    (boss, me)
}

async fn assign(c: &mut PgConnection, org: Uuid, user: Uuid, role: Uuid, ends: Option<&str>) {
    sql::query(
        "INSERT INTO member_roles (org_id, user_id, role_id, ends_at) VALUES ($1, $2, $3, now() + $4::interval) \
         ON CONFLICT (org_id, user_id) DO UPDATE SET role_id = $3, ends_at = now() + $4::interval",
    )
    .bind(org)
    .bind(user)
    .bind(role)
    .bind(ends.map(str::to_owned))
    .execute(c)
    .await
    .unwrap();
}

/// The permission keys the API says `name` holds in `org`.
async fn mine(w: &World, name: &str, org: Uuid) -> BTreeSet<String> {
    let r = w
        .as_(name)
        .org(org)
        .get("/v1/orgs/current/permissions")
        .await
        .expect(StatusCode::OK);
    r.body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect()
}

fn keys(of: impl IntoIterator<Item = Permission>) -> BTreeSet<String> {
    of.into_iter().map(|p| p.key().to_owned()).collect()
}

/// `p` and what it includes, when a role can give it.
fn gives(p: Permission) -> BTreeSet<String> {
    if p.spec().holder != Holder::Grantable {
        return BTreeSet::new();
    }
    keys(p.spec().includes.iter().copied().chain([p]))
}

#[tokio::test]
async fn the_api_says_what_each_role_holds() {
    let w = world().await;
    let (boss, _) = member(&w, "mia").await;
    let admin = w.person("ada").await;
    w.plant(boss.org, admin.id, "admin").await;
    assert_eq!(mine(&w, "mia-boss", boss.org).await, keys(every()));
    let admins = every()
        .into_iter()
        .filter(|p| p.spec().holder != Holder::OwnerOnly);
    assert_eq!(mine(&w, "ada", boss.org).await, keys(admins));
    assert!(mine(&w, "mia", boss.org).await.is_empty());
}

/// One role for each permission: a member who holds it is refused by every route that asks for another one, and never
/// by the check of a route that asks for theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_with_one_permission_opens_its_routes_and_no_others() {
    let w = world().await;
    let (boss, me) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    let public = w.public_id("orgs", boss.org).await;
    let bearer = format!("Bearer {}", w.token("mia"));
    let spec = app::openapi();
    // Each route that asks for a permission, with ids that name nothing and no body: a caller past the check gets an
    // answer about the request (`400`, `404`, `200`), so nothing here changes what the next call sees.
    let mut routes = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let id = op["operationId"].as_str().unwrap();
            if let Some(Need::Permission(p)) = need_of(id) {
                let path: Vec<&str> = path
                    .split('/')
                    .map(|part| {
                        if part.starts_with('{') {
                            "nothing"
                        } else {
                            part
                        }
                    })
                    .collect();
                let method: Method = method.to_uppercase().parse().unwrap();
                routes.push((id.to_owned(), p, method, path.join("/")));
            }
        }
    }
    assert!(routes.len() > 40, "{}", routes.len());
    let refusal = "Only an owner";
    let mut wrong = Vec::new();
    for p in every() {
        assign(&mut admin, boss.org, me.id, role_of(p), None).await;
        let held = gives(p);
        assert_eq!(mine(&w, "mia", boss.org).await, held, "{}", p.key());
        for (id, asks, method, path) in &routes {
            let body = (*method != Method::GET && *method != Method::DELETE).then(|| json!([]));
            let r = w
                .anonymous()
                .header("authorization", &bearer)
                .header(ORG, &public)
                .send(method.clone(), path, body)
                .await;
            let refused = r.status == StatusCode::FORBIDDEN
                && r.body["detail"]
                    .as_str()
                    .is_some_and(|d| d.starts_with(refusal));
            if refused == held.contains(asks.key()) {
                wrong.push(format!(
                    "{id} asks for {}, a role with {} got {} {}",
                    asks.key(),
                    p.key(),
                    r.status,
                    r.body["detail"]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_reserved_or_unknown_key_gives_nothing() {
    let w = world().await;
    let (boss, me) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    assign(&mut admin, boss.org, me.id, ALL_KEYS, None).await;
    let can = every()
        .into_iter()
        .filter(|p| p.spec().holder == Holder::Grantable);
    assert_eq!(mine(&w, "mia", boss.org).await, keys(can));
    // A role nobody knows.
    assign(&mut admin, boss.org, me.id, Uuid::from_u128(9), None).await;
    assert!(mine(&w, "mia", boss.org).await.is_empty());
}

#[tokio::test]
async fn a_role_that_cannot_be_read_fails_the_request() {
    let w = world().await;
    let (boss, me) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    assign(&mut admin, boss.org, me.id, BROKEN, None).await;
    let r = w.as_("mia").org(boss.org).get("/v1/projects").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The same token, before and after: removal and the end date count from the next request.
#[tokio::test]
async fn a_role_ends_at_once_and_on_its_date_and_stays_in_its_workspace() {
    let w = world().await;
    let (boss, me) = member(&w, "mia").await;
    let other = w.person("olga").await;
    w.plant(other.org, me.id, "member").await;
    let mut admin = w.pg.admin().await;
    let audit = role_of(Permission::AuditView);

    assign(&mut admin, boss.org, me.id, audit, Some("1 hour")).await;
    assert!(mine(&w, "mia", boss.org).await.contains("audit.view"));
    assert!(mine(&w, "mia", other.org).await.is_empty());

    assign(&mut admin, boss.org, me.id, audit, Some("-1 second")).await;
    assert!(mine(&w, "mia", boss.org).await.is_empty());

    assign(&mut admin, boss.org, me.id, audit, None).await;
    assert!(mine(&w, "mia", boss.org).await.contains("audit.view"));
    sql::query("DELETE FROM member_roles WHERE user_id = $1")
        .bind(me.id)
        .execute(&mut admin)
        .await
        .unwrap();
    assert!(mine(&w, "mia", boss.org).await.is_empty());
}

async fn rows(c: &mut PgConnection, user: Uuid) -> i64 {
    sql::query_scalar("SELECT count(*) FROM member_roles WHERE user_id = $1")
        .bind(user)
        .fetch_one(c)
        .await
        .unwrap()
}

/// Made an admin through the API, then a member again: the old role does not come back. The app's own database role
/// does the clearing.
#[tokio::test]
async fn a_promotion_clears_the_role() {
    let w = world().await;
    let (boss, me) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    assign(
        &mut admin,
        boss.org,
        me.id,
        role_of(Permission::AuditView),
        None,
    )
    .await;
    let path = format!(
        "/v1/orgs/current/members/{}",
        w.public_id("users", me.id).await
    );
    for role in ["admin", "member"] {
        w.as_("mia-boss")
            .org(boss.org)
            .send(Method::PATCH, &path, Some(json!({ "role": role })))
            .await
            .expect(StatusCode::OK);
        assert_eq!(rows(&mut admin, me.id).await, 0, "{role}");
    }
    assert!(mine(&w, "mia", boss.org).await.is_empty());
    let kept: i64 =
        sql::query_scalar("SELECT count(*) FROM deleted_rows WHERE table_name = 'member_roles'")
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(kept, 1);
}

#[tokio::test]
async fn an_owner_or_admin_cannot_be_given_a_role() {
    let w = world().await;
    let (boss, _) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    let refused =
        sql::query("INSERT INTO member_roles (org_id, user_id, role_id) VALUES ($1, $2, $3)")
            .bind(boss.org)
            .bind(boss.id)
            .bind(role_of(Permission::AuditView))
            .execute(&mut admin)
            .await
            .unwrap_err();
    let sql::Error::Database(e) = refused else {
        panic!("{refused}")
    };
    assert_eq!(e.code().as_deref(), Some("23514"));
}

/// The open build installs no source: a row left by another build gives nothing.
#[tokio::test]
async fn without_a_source_a_role_gives_nothing() {
    let w = World::start().await;
    let (boss, me) = member(&w, "mia").await;
    let mut admin = w.pg.admin().await;
    assign(
        &mut admin,
        boss.org,
        me.id,
        role_of(Permission::AuditView),
        None,
    )
    .await;
    assert!(mine(&w, "mia", boss.org).await.is_empty());
}
