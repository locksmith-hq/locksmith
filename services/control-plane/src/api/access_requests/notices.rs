//! Requests that ran out, and asking the other approvers.

use super::*;

/// Ends the bound org's requests that nobody answered in time, so whoever asked hears it. Run by the fan-out and before
/// a request is answered; reads work it out from the time.
pub(crate) async fn expire_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    close(
        c,
        org_id,
        Actor::Service(ls_audit::service::CONTROL_PLANE),
        "expired",
        None,
    )
    .await
}

/// Takes back every waiting request that is for `user`, and passes on those that wait for them as a manager: they are
/// leaving the workspace.
pub(crate) async fn withdraw_all_of(
    c: &mut PgConnection,
    org_id: Uuid,
    user: Uuid,
    actor: Actor,
) -> Result<(), sql::Error> {
    close(c, org_id, actor, "withdrawn", Some(user)).await?;
    ask_others(c, org_id, Some(user)).await
}

/// Asks the others who may answer where the manager who was asked first has not answered in time. Run by the fan-out.
pub(crate) async fn ask_others_due(c: &mut PgConnection, org_id: Uuid) -> Result<(), sql::Error> {
    ask_others(c, org_id, None).await
}

/// Asks the others about the open requests that wait for `manager`, else about those whose time has come. The service
/// writes the event: that is how the fan-out knows that the manager was told before.
async fn ask_others(
    c: &mut PgConnection,
    org_id: Uuid,
    manager: Option<Uuid>,
) -> Result<(), sql::Error> {
    let rows = sql::query(
        "UPDATE access_requests SET ask_others_at = NULL \
         WHERE state = 'open' AND ask_others_at IS NOT NULL AND closes_at > now() \
           AND CASE WHEN $1::uuid IS NULL THEN ask_others_at <= now() ELSE asked_first = $1 END \
         RETURNING id, project_id, environment_id, server_id, user_id, agent_id",
    )
    .bind(manager)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let actor = Actor::Service(ls_audit::service::CONTROL_PLANE);
        let event = audit::access_request_sent(actor, org_id, &facts_in(r)?);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}

/// When the workspace's next request has to go to the others; `None` when none waits for a manager.
pub(crate) async fn others_due(
    c: &mut PgConnection,
    org_id: Uuid,
) -> Result<Option<OffsetDateTime>, sql::Error> {
    sql::query_scalar(
        "SELECT min(ask_others_at) FROM access_requests \
         WHERE org_id = $1 AND state = 'open' AND ask_others_at IS NOT NULL AND closes_at > now()",
    )
    .bind(org_id)
    .fetch_one(c)
    .await
}

fn facts_in(r: &sql::PgRow) -> Result<AccessRequestFacts, sql::Error> {
    Ok(AccessRequestFacts {
        request_id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        environment_id: r.try_get("environment_id")?,
        server_id: r.try_get("server_id")?,
        user: r.try_get("user_id")?,
        agent: r.try_get("agent_id")?,
    })
}

/// Closes waiting requests: those of `user`, else those past their time.
async fn close(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    state: &'static str,
    user: Option<Uuid>,
) -> Result<(), sql::Error> {
    let rows = sql::query(
        "UPDATE access_requests SET state = $1, decided_at = now() \
         WHERE state IN ('draft', 'open') AND CASE WHEN $2::uuid IS NULL THEN closes_at <= now() ELSE user_id = $2 END \
         RETURNING id, project_id, environment_id, server_id, user_id, agent_id",
    )
    .bind(state)
    .bind(user)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let event =
            audit::access_request_decided(actor, org_id, &facts_in(r)?, Code::new(state), None);
        audit::append(&mut *c, org_id, &event).await?;
    }
    Ok(())
}
