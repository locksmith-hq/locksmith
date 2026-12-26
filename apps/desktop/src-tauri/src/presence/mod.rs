//! Part of the app: approving an agent's request, with proof that the user is there.
//!
//! An agent runs as the user and can click in the window, so a click approves nothing. [`approve`] reads the request
//! from the server itself, asks the user through the system ([`system`]: Touch ID or the password on macOS, polkit on
//! Linux) in words the window cannot change ([`what`]), and only then tells the server. Refusing needs no proof and is
//! an ordinary request of the window (`api.rs`).
//!
//! The proof stays on this computer: the server sees an approval by the signed-in user, as from the console.

mod system;
mod what;

use crate::api::{self, Answer};
use crate::error::{Kind, Result, err};
use crate::session::Session;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, TryLockError};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, State, Wry};
use url::form_urlencoded::byte_serialize;
use what::Approval;

/// The server closes an agent's 21st open request, so this many pages of 100 is more than any workspace has.
const MAX_PAGES: usize = 50;

pub fn init() -> TauriPlugin<Wry> {
    Builder::new("presence")
        .invoke_handler(tauri::generate_handler![approve, send_code, enter_code])
        .build()
}

/// Asks the system whether the user is there. Blocks until they answer.
trait Ask {
    /// `reason` completes "Locksmith is trying to ...".
    fn ask(&self, reason: &str) -> Result<()>;
}

/// What the user lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum Pass {
    /// This exact request, once.
    Call,
    /// Requests like it, for so many minutes.
    Rule { minutes: u16 },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Approved,
    /// The approval counts, and the call needs so many more from other users.
    Waiting {
        left: u32,
    },
    /// Nothing is approved yet: the server wants a two-factor code first ([`enter_code`]), then the approval again.
    CodeNeeded,
}

/// One question at a time, so the one on screen is the one the user reads.
static ASKING: Mutex<()> = Mutex::new(());

/// Whether a request is being approved right now, the system's question included.
pub fn is_asking() -> bool {
    matches!(ASKING.try_lock(), Err(TryLockError::WouldBlock))
}

fn approve_with(session: &Session, asker: &dyn Ask, id: &str, pass: Pass) -> Result<Outcome> {
    let _one = match ASKING.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            return Err(err(
                Kind::BadRequest,
                "Your computer is already asking about a request. Answer that first.",
            ));
        }
    };
    let approval = find(session, id)?;
    if !approval.can_approve {
        return Err(not_yours());
    }
    let offered = match pass {
        Pass::Call => approval.can_approve_once,
        Pass::Rule { minutes } => {
            approval.can_approve_for_a_while && (15..=1440).contains(&minutes)
        }
    };
    if !offered {
        return Err(err(
            Kind::BadRequest,
            "This request cannot be approved that way.",
        ));
    }
    asker.ask(&what::sentence(&approval, pass))?;
    let body = serde_json::to_string(&pass)
        .map_err(|_| err(Kind::BadRequest, "Unknown way to approve."))?;
    let path = format!("/v1/agent-approvals/{}/approve", approval.id);
    let answer = api::send(session, "POST", &path, Some(&body))?;
    match answer.status {
        200 => Ok(what_became(&answer)),
        403 if problem(&answer).ends_with(":step-up-required") => Ok(Outcome::CodeNeeded),
        403 => Err(not_yours()),
        404 | 409 => Err(no_longer_open()),
        status => Err(refused(status)),
    }
}

/// What the server says of an approval it took: another user may have given one while the system asked.
fn what_became(answer: &api::Answer) -> Outcome {
    #[derive(Deserialize)]
    struct Taken {
        state: String,
        approvals_needed: u32,
        approvals_given: u32,
    }
    match serde_json::from_str::<Taken>(&answer.body) {
        Ok(a) if a.state == "open" => Outcome::Waiting {
            left: a.approvals_needed.saturating_sub(a.approvals_given).max(1),
        },
        _ => Outcome::Approved,
    }
}

/// The open request `id`, as the server tells it. The window's word is taken for the id only.
fn find(session: &Session, id: &str) -> Result<Approval> {
    #[derive(Deserialize)]
    struct Page {
        items: Vec<Approval>,
        #[serde(default)]
        next: Option<String>,
    }
    let mut path = "/v1/agent-approvals?state=open&limit=100".to_owned();
    for _ in 0..MAX_PAGES {
        let answer = api::send(session, "GET", &path, None)?;
        if answer.status != 200 {
            return Err(refused(answer.status));
        }
        let page: Page = serde_json::from_str(&answer.body)
            .map_err(|_| err(Kind::Unavailable, "Locksmith's answer could not be read."))?;
        if let Some(a) = page.items.into_iter().find(|a| a.id == id) {
            return Ok(a);
        }
        let Some(next) = page.next else { break };
        let next: String = byte_serialize(next.as_bytes()).collect();
        path = format!("/v1/agent-approvals?state=open&limit=100&cursor={next}");
    }
    Err(no_longer_open())
}

/// The `type` of a problem answer.
fn problem(answer: &Answer) -> String {
    #[derive(Deserialize)]
    struct Problem {
        r#type: String,
    }
    serde_json::from_str::<Problem>(&answer.body).map_or(String::new(), |p| p.r#type)
}

fn not_yours() -> crate::error::Error {
    err(
        Kind::BadRequest,
        "A workspace owner or admin approves this request.",
    )
}

fn no_longer_open() -> crate::error::Error {
    err(
        Kind::BadRequest,
        "This request is no longer waiting for an answer.",
    )
}

fn refused(status: u16) -> crate::error::Error {
    match status {
        401 => crate::error::signed_out(),
        429 => err(
            Kind::Unavailable,
            "Too many tries. Wait a few minutes and try again.",
        ),
        _ => err(
            Kind::Unavailable,
            "Locksmith did not accept that. Try again in a moment.",
        ),
    }
}

/// Emails the user a two-factor code. For one whose codes come from an authenticator app there is nothing to send.
fn send_code_with(session: &Session) -> Result<()> {
    let answer = api::send(session, "POST", "/v1/me/sign-in-code/step-up", Some("{}"))?;
    match answer.status {
        200 | 409 => Ok(()),
        429 => Err(err(
            Kind::Unavailable,
            "A code was sent a moment ago. Wait a little before asking for another.",
        )),
        status => Err(refused(status)),
    }
}

fn enter_code_with(session: &Session, code: &str) -> Result<()> {
    let body = serde_json::json!({ "code": code }).to_string();
    let answer = api::send(session, "POST", "/v1/me/sign-in-code/verify", Some(&body))?;
    match answer.status {
        200 => Ok(()),
        400 => Err(err(
            Kind::BadRequest,
            "That code is not right, or it no longer works.",
        )),
        status => Err(refused(status)),
    }
}

/// Approves the open request `id`, once the user has proven to the system that they are there.
#[tauri::command]
async fn approve(
    app: AppHandle,
    session: State<'_, Arc<Session>>,
    id: String,
    pass: Pass,
) -> Result<Outcome> {
    let outcome = run(app.clone(), session, move |s| {
        approve_with(s, &system::System, &id, pass)
    })
    .await;
    crate::panel::take_back_focus(&app);
    outcome
}

#[tauri::command]
async fn send_code(app: AppHandle, session: State<'_, Arc<Session>>) -> Result<()> {
    run(app, session, send_code_with).await
}

#[tauri::command]
async fn enter_code(app: AppHandle, session: State<'_, Arc<Session>>, code: String) -> Result<()> {
    run(app.clone(), session, move |s| enter_code_with(s, &code)).await?;
    // Live updates may have been refused until now, and would wait before trying again.
    crate::listen(&app);
    Ok(())
}

async fn run<T: Send + 'static>(
    app: AppHandle,
    session: State<'_, Arc<Session>>,
    f: impl FnOnce(&Session) -> Result<T> + Send + 'static,
) -> Result<T> {
    let s = session.inner().clone();
    let out = crate::blocking(move || f(&s)).await;
    if out.as_ref().is_err_and(|e| e.kind == Kind::SignedOut) {
        // As in the `api` command: listening again tells the window and the menu bar.
        crate::listen(&app);
    }
    out
}

#[cfg(test)]
mod tests;
