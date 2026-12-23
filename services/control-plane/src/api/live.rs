//! `GET /v1/live/stream`: an open console hears that something changed ([`crate::live`]), as server-sent events.
//!
//! Each event is `{"v":1,"topics":["sessions"]}`: what to read again, never what changed in it. The first one names no
//! topic and says the stream is open, so whoever reads the page's data after it misses nothing.
//!
//! The stream is a normal request: same sign-in, same membership check. It ends when its user leaves the workspace,
//! when the server stops, and after [`LIFETIME`], so a sign-in that has ended meanwhile is found at the next request.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderName, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use serde::Serialize;
use tokio::sync::broadcast::Receiver;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;
use uuid::Uuid;

use super::responses::ReadErrors;
use crate::app::AppState;
use crate::auth::OrgBinding;
use crate::db::{Database, sql};
use crate::live::{Change, Live, LiveBus, Place, Topic};
use crate::problem::{ApiError, Kind};

/// How long one stream lasts before the console opens the next.
const LIFETIME: Duration = Duration::from_secs(30 * 60);
/// How often a quiet stream sends a comment line, well inside the minute after which proxies drop a silent connection.
const KEEP_ALIVE: Duration = Duration::from_secs(15);

/// One event's data.
#[derive(Serialize)]
struct Message<'a> {
    v: u8,
    topics: &'a BTreeSet<Topic>,
}

fn event(topics: &BTreeSet<Topic>) -> Event {
    Event::default()
        .json_data(Message { v: 1, topics })
        .unwrap_or_default()
}

struct Open {
    bus: LiveBus,
    db: Database,
    org: OrgBinding,
    user: Uuid,
    changes: Receiver<Change>,
    until: Instant,
    greeted: bool,
    _place: Place,
}

impl Open {
    /// The topics of the next message; `None` ends the stream.
    async fn next(&mut self) -> Option<BTreeSet<Topic>> {
        if !self.greeted {
            self.greeted = true;
            // Checked again now that it listens: a removal since the request's own check would go unheard.
            return self.still_a_member().await.then(BTreeSet::new);
        }
        loop {
            let change = tokio::select! {
                () = self.bus.closed() => return None,
                () = tokio::time::sleep_until(self.until) => return None,
                change = self.changes.recv() => change,
            };
            match change {
                Ok(change) => {
                    if change.org_id != self.org.org_id
                        || change.user.is_some_and(|u| u != self.user)
                    {
                        continue;
                    }
                    if change.left && !self.still_a_member().await {
                        return None;
                    }
                    if !change.topics.is_empty() {
                        return Some(change.topics);
                    }
                }
                // It fell behind and does not know what it missed: everything may have changed.
                Err(RecvError::Lagged(_)) => return Some(Topic::ALL.into()),
                Err(RecvError::Closed) => return None,
            }
        }
    }

    /// Whether the user still belongs to the workspace: every tenant transaction of a member checks it. A database
    /// that does not answer counts as no, and the console's next request finds out.
    async fn still_a_member(&self) -> bool {
        self.db
            .with_org(self.org, |_| Box::pin(async { Ok::<_, sql::Error>(()) }))
            .await
            .is_ok()
    }
}

/// Hear about changes in the workspace as they happen. Each event names what to read again (`inbox`, `connect`,
/// `sessions`, `syncs`, `approvals`, `holds`, `access`; ignore others) and carries no data. The first names nothing: the
/// stream is open. Nothing is replayed, so read again after connecting. A server without live updates answers `404`
/// (`live_updates` of `GET /v1/me` says so beforehand).
#[utoipa::path(
    get,
    path = "/v1/live/stream",
    operation_id = "open_live_stream",
    tag = "live",
    summary = "Hear about changes as they happen",
    responses(
        (status = 200, description = "A stream of events, each `{\"v\":1,\"topics\":[…]}`", body = String,
            content_type = "text/event-stream"),
        ReadErrors,
    ),
    security(("bearer" = []))
)]
pub async fn stream(State(state): State<AppState>, org: OrgBinding) -> Result<Response, ApiError> {
    let user = org.user.ok_or_else(ApiError::unauthenticated)?;
    let Some(Live::Bus(bus)) = state.db().live().cloned() else {
        return Err(ApiError::not_found());
    };
    let place = bus.admit(user).ok_or_else(|| {
        ApiError::new(
            Kind::TooManyRequests,
            "This user has too many live streams open. Close one and try again.",
        )
    })?;
    let open = Open {
        changes: bus.subscribe(),
        bus,
        db: state.db().clone(),
        org,
        user,
        until: Instant::now() + LIFETIME,
        greeted: false,
        _place: place,
    };
    let events = stream::unfold(open, |mut open| async move {
        let topics = open.next().await?;
        Some((Ok::<_, Infallible>(event(&topics)), open))
    });
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            // nginx holds a response back to fill its buffers unless told not to.
            (HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Sse::new(events).keep_alive(KeepAlive::new().interval(KEEP_ALIVE)),
    )
        .into_response())
}
