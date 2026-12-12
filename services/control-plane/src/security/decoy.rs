//! Decoy secrets (the honey secrets of migration 0021): what happens when something reaches for
//! one. Nothing in the open build makes a decoy; a paid build plants them. Wherever one exists, it
//! is never served: every route that would use or hand on its value refuses it and records who
//! reached for it.

use ls_audit::{Actor, Attrs, Code, Event, Target, attr, kind, outcome};
use uuid::Uuid;

use crate::db::sql::{self, PgConnection};

/// Whether `secret_id` is a decoy of the bound org.
pub async fn is_decoy(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, sql::Error> {
    Ok(
        sql::query_scalar::<_, bool>("SELECT kind = 'honey' FROM secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_optional(c)
            .await?
            .unwrap_or(false),
    )
}

/// How long one trip by one actor stands for every later one: a retry loop is one alert.
pub const TRIP_QUIET_SECS: i64 = 120;

/// `honey.triggered`: `actor` reached for the decoy `secret_id` through `via` (a ledger kind, or
/// `material`). Refused, always.
pub fn triggered(actor: Actor, secret_id: Uuid, via: Code) -> Event {
    Event {
        kind: kind::HONEY_TRIGGERED,
        actor,
        target: Some(Target::Secret(secret_id)),
        outcome: outcome::DENIED,
        attrs: Attrs::new().code(attr::VIA, via),
    }
}

/// Writes `honey.triggered` in the caller's transaction unless one for the same decoy (and, with
/// `same_actor`, the same actor) was written in the last [`TRIP_QUIET_SECS`]. Returns whether it
/// wrote one.
pub async fn trip(
    c: &mut PgConnection,
    org_id: Uuid,
    actor: Actor,
    secret_id: Uuid,
    via: Code,
    same_actor: bool,
) -> Result<bool, sql::Error> {
    let target = Target::Secret(secret_id).to_text();
    let recent: bool = sql::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE org_id = $1 AND kind = 'honey.triggered' \
         AND target = $2 AND at > now() - make_interval(secs => $3) AND ($4::text IS NULL OR actor = $4))",
    )
    .bind(org_id)
    .bind(&target)
    .bind(TRIP_QUIET_SECS as f64)
    .bind(same_actor.then(|| actor.to_text()))
    .fetch_one(&mut *c)
    .await?;
    if recent {
        return Ok(false);
    }
    crate::audit::append(c, org_id, &triggered(actor, secret_id, via)).await?;
    Ok(true)
}
