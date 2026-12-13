//! Invites that give groups and project roles (bulk invite, owner 2026-12-13): the open build refuses them, a build
//! whose project access source applies them takes them on a plan with groups, lists them, and gives them when the
//! invite is accepted, leaving out a group or project deleted since.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::db::sql::{self, Row as _};
use ls_control_plane::project_access::{
    AccessFuture, Caller, InviteAccess, ProjectAccessSource, ProjectRole, ProjectScope,
};
use serde_json::{Value, json};
use sqlx_postgres::PgConnection;
use uuid::Uuid;

const INVITES: &str = "/v1/orgs/current/invites";
const ACCEPT: &str = "/v1/invites/accept";
const PLAN_FEATURE: &str = "urn:locksmith:problem:plan-feature";

/// A paid-like source: everyone is an admin everywhere (roles are not under test here), and an accepted invite's
/// groups and project roles become `group_members` and `project_members` rows, as the paid build writes them.
struct JoiningAccess;

impl ProjectAccessSource for JoiningAccess {
    fn scope<'a>(
        &'a self,
        _c: &'a mut PgConnection,
        _caller: Caller,
    ) -> AccessFuture<'a, ProjectScope> {
        Box::pin(async {
            Ok(ProjectScope {
                everywhere: Some(ProjectRole::Admin),
                projects: Default::default(),
            })
        })
    }

    fn applies_invite_access(&self) -> bool {
        true
    }

    fn joined<'a>(
        &'a self,
        c: &'a mut PgConnection,
        org_id: Uuid,
        user: Uuid,
        access: &'a InviteAccess,
    ) -> AccessFuture<'a, ()> {
        Box::pin(async move {
            sql::query(
                "INSERT INTO group_members (org_id, group_id, user_id) \
                 SELECT $1, g.id, $2 FROM groups g WHERE g.id = ANY($3)",
            )
            .bind(org_id)
            .bind(user)
            .bind(&access.groups)
            .execute(&mut *c)
            .await?;
            for p in &access.projects {
                let role = match p.role {
                    ProjectRole::Admin => "admin",
                    ProjectRole::Developer => "developer",
                    ProjectRole::Viewer => "viewer",
                };
                sql::query(
                    "INSERT INTO project_members (org_id, project_id, user_id, role) \
                     SELECT $1, p.id, $2, $3 FROM projects p WHERE p.id = $4",
                )
                .bind(org_id)
                .bind(user)
                .bind(role)
                .bind(p.project)
                .execute(&mut *c)
                .await?;
            }
            Ok(())
        })
    }
}

/// Alice's personal workspace on Team (when `team`), with two groups and two projects; dave signed in elsewhere.
struct Shop {
    w: World,
    org: Uuid,
    dave: Uuid,
    groups: [(Uuid, String); 2],
    projects: [(Uuid, String); 2],
}

async fn shop(paid: bool, team: bool) -> Shop {
    let w = if paid {
        World::start_with(|s| s.with_project_access(Arc::new(JoiningAccess))).await
    } else {
        World::start().await
    };
    let alice = w.person("alice").await;
    let dave = w.person("dave").await.id;
    let org = alice.org;
    if team {
        w.exec(
            "INSERT INTO org_plans (org_id, plan_id, seats, source) VALUES ($1, 'team', 10, 'assigned')",
            &[org],
        )
        .await;
    }
    let mut projects = Vec::new();
    for name in ["payments", "web"] {
        let r = w
            .as_("alice")
            .post("/v1/projects", json!({ "name": name }))
            .await
            .expect(StatusCode::CREATED);
        let public = r.body["id"].as_str().unwrap().to_owned();
        projects.push((w.internal_id(&public).await, public));
    }
    let mut groups = Vec::new();
    for (statement, name) in [
        (
            "INSERT INTO groups (org_id, name) VALUES ($1, 'Platform')",
            "Platform",
        ),
        (
            "INSERT INTO groups (org_id, name) VALUES ($1, 'Support')",
            "Support",
        ),
    ] {
        w.exec(statement, &[org]).await;
        let id: Uuid = w
            .row("SELECT id FROM groups WHERE name = $1", name)
            .await
            .try_get("id")
            .unwrap();
        groups.push((id, w.public_id("groups", id).await));
    }
    Shop {
        w,
        org,
        dave,
        groups: groups.try_into().unwrap(),
        projects: projects.try_into().unwrap(),
    }
}

impl Shop {
    fn body(&self, email: &str) -> Value {
        json!({
            "email": email,
            "role": "member",
            "groups": [self.groups[0].1, self.groups[1].1],
            "projects": [
                { "project_id": self.projects[0].1, "role": "developer" },
                { "project_id": self.projects[1].1, "role": "viewer" },
            ],
        })
    }
}

#[tokio::test]
async fn the_open_build_refuses_an_invite_that_gives_groups_or_project_roles() {
    let s = shop(false, true).await;
    let r =
        s.w.as_("alice")
            .post(INVITES, s.body("dave@acme.test"))
            .await
            .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], PLAN_FEATURE);
    assert_eq!(s.w.count("invites", s.org, "true").await, 0);
    // A plain invite still works, and lists no groups or project roles.
    s.w.as_("alice")
        .post(
            INVITES,
            json!({ "email": "dave@acme.test", "role": "member" }),
        )
        .await
        .expect(StatusCode::CREATED);
    let list = s.w.as_("alice").get(INVITES).await.expect(StatusCode::OK);
    assert_eq!(list.body["items"][0]["groups"], json!([]));
    assert_eq!(list.body["items"][0]["projects"], json!([]));
}

#[tokio::test]
async fn a_plan_without_groups_refuses_them() {
    let s = shop(true, false).await;
    let r =
        s.w.as_("alice")
            .post(INVITES, s.body("dave@acme.test"))
            .await
            .expect(StatusCode::FORBIDDEN);
    assert_eq!(r.body["type"], PLAN_FEATURE);
    assert_eq!(s.w.count("invites", s.org, "true").await, 0);
}

#[tokio::test]
async fn an_invite_lists_what_it_gives_and_gives_it_on_accept_without_what_was_deleted() {
    let s = shop(true, true).await;
    let made =
        s.w.as_("alice")
            .post(INVITES, s.body("dave@acme.test"))
            .await
            .expect(StatusCode::CREATED);
    assert_eq!(
        made.body["invite"]["groups"],
        json!([s.groups[0].1, s.groups[1].1])
    );
    assert_eq!(
        made.body["invite"]["projects"],
        json!([
            { "project_id": s.projects[0].1, "role": "developer" },
            { "project_id": s.projects[1].1, "role": "viewer" },
        ])
    );
    let token = made.body["token"].as_str().unwrap().to_owned();
    // A group deleted before the invite is accepted is left out of the list and of what accepting gives.
    s.w.exec("DELETE FROM groups WHERE id = $1", &[s.groups[1].0])
        .await;
    let list = s.w.as_("alice").get(INVITES).await.expect(StatusCode::OK);
    assert_eq!(list.body["items"][0]["groups"], json!([s.groups[0].1]));

    s.w.as_("dave")
        .post(ACCEPT, json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let mine = format!("user_id = '{}'", s.dave);
    assert_eq!(s.w.count("group_members", s.org, &mine).await, 1);
    assert_eq!(
        s.w.count(
            "group_members",
            s.org,
            &format!("{mine} AND group_id = '{}'", s.groups[0].0)
        )
        .await,
        1
    );
    assert_eq!(s.w.count("project_members", s.org, &mine).await, 2);
    assert_eq!(
        s.w.count(
            "project_members",
            s.org,
            &format!(
                "{mine} AND project_id = '{}' AND role = 'developer'",
                s.projects[0].0
            )
        )
        .await,
        1
    );
}

#[tokio::test]
async fn an_invite_names_only_this_workspaces_groups_and_projects_each_project_once() {
    let s = shop(true, true).await;
    let mut twice = s.body("dave@acme.test");
    twice["projects"] = json!([
        { "project_id": s.projects[0].1, "role": "developer" },
        { "project_id": s.projects[0].1, "role": "viewer" },
    ]);
    s.w.as_("alice")
        .post(INVITES, twice)
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    // Dave's own workspace's project is not Alice's to give.
    let theirs =
        s.w.as_("dave")
            .post("/v1/projects", json!({ "name": "elsewhere" }))
            .await
            .expect(StatusCode::CREATED);
    let mut foreign = s.body("frank@acme.test");
    foreign["projects"] = json!([{ "project_id": theirs.body["id"], "role": "admin" }]);
    s.w.as_("alice")
        .post(INVITES, foreign)
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    let mut unknown = s.body("frank@acme.test");
    unknown["groups"] = json!(["grp_00000000000000"]);
    s.w.as_("alice")
        .post(INVITES, unknown)
        .await
        .expect(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(s.w.count("invites", s.org, "true").await, 0);
}

/// A self-hosted install (one workspace) on Team with the paid-like source: ada owns it, with a group and a project.
async fn install() -> (World, Uuid, (Uuid, String), (Uuid, String)) {
    let single = Arc::new(ls_control_plane::install::SingleWorkspace::new(
        "Acme vault".into(),
    ));
    let token = serde_json::to_value(single.open_setup().unwrap()).unwrap();
    let w = World::start_with(move |s| {
        s.with_single_workspace(single)
            .with_project_access(Arc::new(JoiningAccess))
    })
    .await;
    let done = w
        .as_("ada")
        .post("/v1/setup", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let org = w.internal_id(done.body["org_id"].as_str().unwrap()).await;
    w.exec(
        "INSERT INTO org_plans (org_id, plan_id, seats, source) VALUES ($1, 'team', 10, 'assigned')",
        &[org],
    )
    .await;
    w.exec(
        "INSERT INTO groups (org_id, name) VALUES ($1, 'Platform')",
        &[org],
    )
    .await;
    let group: Uuid = w
        .row("SELECT id FROM groups WHERE name = $1", "Platform")
        .await
        .try_get("id")
        .unwrap();
    let group = (group, w.public_id("groups", group).await);
    let made = w
        .as_("ada")
        .org(org)
        .post("/v1/projects", json!({ "name": "payments" }))
        .await
        .expect(StatusCode::CREATED);
    let public = made.body["id"].as_str().unwrap().to_owned();
    let project = (w.internal_id(&public).await, public);
    (w, org, group, project)
}

async fn user_id(w: &World, subject: &str) -> Uuid {
    w.row("SELECT id FROM users WHERE subject = $1", subject)
        .await
        .try_get("id")
        .unwrap()
}

/// Both self-hosted accept paths give the invite's groups and project roles: the first sign-in of an invited,
/// verified address, and the link of an address the issuer did not verify (subjects starting with `x`).
#[tokio::test]
async fn a_self_hosted_first_sign_in_and_link_sign_up_give_the_invites_access() {
    let (w, org, group, project) = install().await;
    for (subject, email) in [("bob", "bob@acme.test"), ("xbob", "xbob@acme.test")] {
        let made = w
            .as_("ada")
            .org(org)
            .post(
                INVITES,
                json!({
                    "email": email,
                    "role": "member",
                    "groups": [group.1],
                    "projects": [{ "project_id": project.1, "role": "viewer" }],
                }),
            )
            .await
            .expect(StatusCode::CREATED);
        if subject == "bob" {
            // The first sign-in accepts the invite (`accept_install_invite`).
            w.as_(subject).get("/v1/orgs").await.expect(StatusCode::OK);
        } else {
            // The link signs the unverified address up and accepts it (`accept_invite_link`).
            w.as_(subject)
                .post(ACCEPT, json!({ "token": made.body["token"] }))
                .await
                .expect(StatusCode::OK);
        }
        let me = format!("user_id = '{}'", user_id(&w, subject).await);
        assert_eq!(
            w.count(
                "group_members",
                org,
                &format!("{me} AND group_id = '{}'", group.0)
            )
            .await,
            1,
            "{subject}"
        );
        assert_eq!(
            w.count(
                "project_members",
                org,
                &format!("{me} AND project_id = '{}' AND role = 'viewer'", project.0)
            )
            .await,
            1,
            "{subject}"
        );
    }
}
