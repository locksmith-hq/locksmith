//! Background work of one workspace, started by whoever knows there is some.
//!
//! A server that runs all the time finds its work by itself: it wakes on each change ([`crate::live`]) and looks again
//! every few seconds or minutes ([`crate::server`]). A process that sleeps between requests cannot, so its build puts a
//! [`Job`] on a queue when a change makes one ([`crate::live::Change`]) and has the queue call [`run`]. The work itself
//! lives in the database and is claimed there, so a job that runs twice, late or with nothing to do is harmless.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::app::AppState;
use crate::db::{Database, OrgDeleted, sql};
use crate::notify::{self, fanout::Reached};
use crate::problem::db_error_type;
use crate::sync_auto::{AUTO_DELAY_SECS, AutoSync};

/// The shortest wait before a job runs again. Work can be due and still have to wait (a workspace that sent its share
/// of emails this minute, a run another process has), and it must not come straight back.
const SHORTEST_WAIT: Duration = Duration::from_secs(5);

/// What a workspace may have to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    /// Tell people about new events, in their inbox and by email. It also ends the requests nobody answered in time,
    /// asks others about the ones a manager has not answered, and reminds people of sign-ins that end soon. No change starts those: a build that wants them on time while nobody
    /// uses the workspace queues this job on a schedule too.
    Notify,
    /// Run the syncs that run by themselves and are due.
    Syncs,
}

impl Job {
    /// How long after the change the work is due: a sync waits, so a burst of edits makes one run.
    pub fn delay(self) -> Duration {
        match self {
            Self::Notify => Duration::ZERO,
            Self::Syncs => Duration::from_secs_f64(AUTO_DELAY_SECS),
        }
    }
}

/// Does what is due now, and says how long to wait before the job has to run again: an email or a sync that failed and
/// is tried later, or work that did not fit in this pass. `None` when nothing waits. A failure of the work itself is
/// logged and kept by the work; an `Err` means only that it could not tell what waits, so run the job again.
pub async fn run(
    state: &AppState,
    org_id: Uuid,
    job: Job,
) -> Result<Option<Duration>, WaitUnknown> {
    let db = state.db().for_background();
    let due = match job {
        Job::Notify => {
            let mailer = state.mailer();
            match notify::catch_up(&db, org_id, mailer, state.console_url()).await {
                Reached::Part => return Ok(Some(SHORTEST_WAIT)),
                Reached::Deleted => return Ok(None),
                Reached::End => {}
            }
            let email = match mailer {
                Some(_) => notify::delivery::next_due(&db, org_id).await,
                None => Ok(None),
            };
            match (email, others_due(&db, org_id).await) {
                (Ok(email), Ok(others)) => Ok(email.into_iter().chain(others).min()),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        }
        Job::Syncs => {
            let Some(runner) = state.sync_runner() else {
                return Ok(None);
            };
            let syncs = AutoSync::new(db, runner.clone());
            syncs.run_org(org_id).await;
            syncs.next_due(org_id).await
        }
    }
    .map_err(|e| {
        tracing::warn!(org_id = %org_id, error.type = %db_error_type(&e), "could not read when work is due next");
        WaitUnknown
    })?;
    Ok(due.map(|at| {
        Duration::try_from(at - OffsetDateTime::now_utc())
            .unwrap_or_default()
            .max(SHORTEST_WAIT)
    }))
}

/// When a request for access that a manager has not answered goes to the others.
async fn others_due(db: &Database, org_id: Uuid) -> Result<Option<OffsetDateTime>, sql::Error> {
    let due = db
        .with_org(org_id, move |c| {
            Box::pin(async move { crate::api::access_requests::others_due(c, org_id).await })
        })
        .await;
    match due {
        Err(sql::Error::Configuration(e)) if e.is::<OrgDeleted>() => Ok(None),
        due => due,
    }
}

/// [`run`] could not read when the work is due next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitUnknown;
