//! Making a workspace for somebody else (`ls_control_plane::new_workspace`), as a paid build's own route does it.

mod common;

use axum::http::StatusCode;
use common::people::World;
use ls_control_plane::app::AppState;
use ls_control_plane::db::sql;
use ls_control_plane::new_workspace;
use ls_control_plane::problem::{ApiError, Kind};
use serde_json::json;
use uuid::Uuid;

async fn world() -> (World, AppState) {
    let mut kept = None;
    let w = World::start_with(|s| {
        kept = Some(s.clone());
        s
    })
    .await;
    (w, kept.unwrap())
}

/// The new workspace's id and the invite token its owner gets.
async fn make(state: &AppState, by: Uuid, owner: &'static str) -> Result<(Uuid, String), ApiError> {
    let id = Uuid::now_v7();
    let policy = state.sign_in_policy();
    let invite = state
        .db()
        .with_org(id, move |c| {
            Box::pin(async move {
                new_workspace::create(c, id, "Payments", by).await?;
                new_workspace::invite_owner(c, &policy, id, by, owner).await
            })
        })
        .await?;
    let sent = serde_json::to_value(invite.send(state).await).unwrap();
    assert_eq!(sent["invite"]["role"], "owner");
    assert_eq!(sent["emailed"], false, "this server sends no email");
    Ok((id, sent["token"].as_str().unwrap().to_owned()))
}

#[tokio::test]
async fn the_invited_owner_gets_the_workspace_and_its_maker_does_not() {
    let (w, state) = world().await;
    let (olga, dana) = (w.person("olga").await, w.person("dana").await);
    let (id, token) = make(&state, olga.id, "dana@acme.test").await.unwrap();

    // The one who made it is no user of it.
    w.as_("olga")
        .org(id)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::NOT_FOUND);
    w.as_("dana")
        .post("/v1/invites/accept", json!({ "token": token }))
        .await
        .expect(StatusCode::OK);
    let seen = w
        .as_("dana")
        .org(id)
        .get("/v1/orgs/current")
        .await
        .expect(StatusCode::OK);
    assert_eq!(seen.body["name"], "Payments");
    assert_eq!(w.role_of(id, dana.id).await.as_deref(), Some("owner"));
    assert_eq!(w.role_of(id, olga.id).await, None);
}

async fn workspaces(w: &World) -> i64 {
    let mut c = w.pg.admin().await;
    sql::query_scalar("SELECT count(*) FROM orgs")
        .fetch_one(&mut c)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refused_invite_leaves_no_workspace() {
    let (w, state) = world().await;
    let olga = w.person("olga").await;
    let before = workspaces(&w).await;
    w.exec(
        r#"UPDATE plans SET limits = '{"users": 0}' WHERE id = 'free'"#,
        &[],
    )
    .await;
    let refused = make(&state, olga.id, "dana@acme.test").await.unwrap_err();
    assert_eq!(refused.kind, Kind::PlanLimit);
    assert_eq!(workspaces(&w).await, before);
}

#[test]
fn a_name_and_an_address_are_checked_as_everywhere_else() {
    assert!(new_workspace::check_name("Payments").is_ok());
    assert!(new_workspace::check_name(" ").is_err());
    assert_eq!(
        new_workspace::clean_email(" Dana@Acme.test ").unwrap(),
        "dana@acme.test"
    );
    assert!(new_workspace::clean_email("dana").is_err());
}
