//! Agent Audit's recordings of this computer. What is on it is read from the recorder ([`local`]), on every plan. On Team
//! and Enterprise a server keeps them too, and is asked for what is no longer here ([`both`]). The window may not ask the
//! API for those paths (`src/api.rs` allows none of them), so this part asks for them with the signed-in user's session
//! (`crate::api::send`) and hands the JSON to the page. A server that keeps none is never asked.
//!
//! It only reads, and shows no secret value: the recorder removed secrets before each line was written, and the server
//! never returns one. [`follow`] tells the window that there is news. Recording this computer itself is in [`here`], and
//! keeping secret files from agents in [`guard`]; other computers are in the console.

mod both;
mod follow;
mod guard;
mod here;
mod local;
mod mirror;
/// What a search finds. This one file of the recorder's crate, without what the rest of it brings.
#[path = "../../../../../agent-audit/crates/agent-audit-core/src/names.rs"]
mod names;
mod open;
mod temporary;

use crate::api;
use crate::error::{Kind, Result, err};
use crate::findings::store::Store;
use crate::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{AppHandle, Emitter, Runtime, State};

pub use open::{after_quit, quits};

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("recordings")
        .setup(|_, _| {
            open::start();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            recordings_list,
            recording_page,
            recording_about,
            recorded_here,
            working_here,
            temporary_here,
            temporary_file,
            temporary_open,
            temporary_remove,
            temporary_dismiss,
            recordings_looked,
            recordings_look,
            here::recorder_here,
            here::recorder_late,
            here::recorder_here_on,
            here::recorder_here_off,
            here::recorder_here_update,
            here::recorder_here_allow,
            guard::recorder_here_block,
            open::recorder_after_quit,
            open::recorder_after_quit_set,
            open::recorder_pauses,
        ])
        .build()
}

/// What the user looks for among the recordings, in the server's words. A field left out is not asked about.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Looking {
    /// Words in the name of a site, a changed file, a command or the project.
    q: Option<String>,
    /// What was done, with commas.
    did: Option<String>,
    /// One on each line, as `project`.
    agent: Option<String>,
    project: Option<String>,
    since: Option<String>,
    /// `true`: only the ones that have to do with secrets.
    secrets: Option<String>,
    /// Only the ones with this conversation, by the agent's own id.
    conversation: Option<String>,
}

impl Looking {
    /// The conversation it asks for, or none for every recording. None when anything else is looked for.
    fn only_conversation(&self) -> Option<Option<&str>> {
        let given = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.is_empty());
        let others = [
            &self.q,
            &self.did,
            &self.agent,
            &self.project,
            &self.since,
            &self.secrets,
        ];
        (!others.into_iter().any(given))
            .then(|| self.conversation.as_deref().filter(|c| !c.is_empty()))
    }

    /// `&q=…&did=…`, encoded, so that nothing in it can become another parameter.
    fn query(&self) -> String {
        let mut url = tauri::Url::parse("https://localhost").expect("a fixed address");
        for (name, value) in [
            ("q", &self.q),
            ("did", &self.did),
            ("agent", &self.agent),
            ("project", &self.project),
            ("since", &self.since),
            ("secrets", &self.secrets),
            ("conversation", &self.conversation),
        ] {
            if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
                url.query_pairs_mut().append_pair(name, value);
            }
        }
        url.query().map_or(String::new(), |q| format!("&{q}"))
    }
}

/// The last row of an answer.
#[derive(Deserialize)]
struct Last {
    id: String,
    /// Its file.
    name: String,
}

/// The recordings of this computer, newest first: those that are on it, and those that only the server still has
/// ([`both`], `GET /v1/recordings?computer=…`). One answer has a limited count; `before` is the last one of the answer
/// before. The app is about the computer it runs on whatever the user's role: an owner or admin sees everyone's in the
/// console. `looking` is what the user searches for; the server checks it.
///
/// `free`: the workspace's plan keeps no recordings, so the server is not asked. Nor is it while this computer is not
/// connected. `local`: only the recorder here had news. `opened`: the row whose conversation is asked for. `had`: the `token` of the answer that the window has, which gets only what is new since.
#[tauri::command]
#[allow(clippy::too_many_arguments)] // They are what the window sends, by name.
async fn recordings_list<R: Runtime>(
    app: AppHandle<R>,
    session: State<'_, Arc<Session>>,
    before: Option<Last>,
    looking: Option<Looking>,
    opened: Option<String>,
    free: bool,
    local: bool,
    had: Option<String>,
) -> Result<mirror::News> {
    follow::start(&app);
    let looking = looking.unwrap_or_default();
    let this = here::this_one(&app, &session)?;
    let session = session.inner().clone();
    crate::blocking(move || {
        let here = |computer: &str, before: Option<&str>| {
            local::list(computer, before, local::LISTED, &looking)
        };
        let (before, before_name) = before.map(|b| (b.id, b.name)).unzip();
        let before = before.as_deref();
        // It records again, but for this computer only.
        let apart = |off: bool| off && local::sends() == Some(false);
        let on_server = this.filter(|t| !free && !apart(t.off));
        let Some(this) = on_server else {
            // One that sends to somewhere else has its recordings there.
            let ours = free || local::sends() == Some(false);
            let rows = if ours { here("here", before)? } else { vec![] };
            return Ok(mirror::tell(had.as_deref(), rows));
        };
        let query = looking.query();
        let path = format!("/v1/recordings?computer={}{query}", public_id(&this.id)?);
        let server: both::Server = Arc::new(move |before| {
            let before = before.map(public_id).transpose()?;
            let before = before.map_or(String::new(), |b| format!("&before={b}"));
            match request(&session, &format!("{path}{before}"))? {
                Value::Array(rows) => Ok(rows),
                _ => Err(err(Kind::Unavailable, "Agent Audit could not be read.")),
            }
        });
        let wanted = both::Wanted {
            key: match looking.conversation {
                Some(_) => this.id.clone(),
                None => format!("{}{query}", this.id),
            },
            before,
            before_name: before_name.as_deref(),
            // Without the time nothing is known to be from before.
            only_until: this.off.then(|| this.since.as_deref().unwrap_or_default()),
            local,
            conversation: looking.conversation.as_deref(),
            opened: opened.as_deref(),
        };
        let names = local::names().unwrap_or_default();
        let news = move || {
            let _ = app.emit("live", [follow::WRITTEN]);
        };
        let all = both::list(
            &said(),
            &wanted,
            |b| here(&this.id, b),
            names,
            &server,
            news,
        )?;
        Ok(mirror::tell(had.as_deref(), all))
    })
    .await
}

/// What the server said of its recordings, for the user who is signed in.
static SAID: Mutex<Option<Arc<both::Memory>>> = Mutex::new(None);
fn said() -> Arc<both::Memory> {
    let mut now = SAID.lock().unwrap_or_else(PoisonError::into_inner);
    now.get_or_insert_default().clone()
}
/// Another user may sign in. An answer that is still on its way goes nowhere then.
pub fn forget() {
    *SAID.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// What agents did with secrets on this computer, for the app's Home. On every plan it comes from the recorder here, which
/// keeps 30 days and knows the time of each: the server's list has none. None when nothing records here.
#[tauri::command]
async fn recorded_here<R: Runtime>(app: AppHandle<R>) -> Result<Option<Vec<Value>>> {
    follow::start(&app);
    crate::blocking(local::recorded).await
}

/// Which agents are open here and which of them work, by what the recorder has of them. None when nothing records here.
#[tauri::command]
async fn working_here<R: Runtime>(app: AppHandle<R>) -> Result<Option<Vec<Value>>> {
    follow::start(&app);
    crate::blocking(local::working).await
}

/// The secrets that agents left in temporary files on this computer, the newest first. Names only. None when nothing records
/// here.
#[tauri::command]
async fn temporary_here<R: Runtime>(app: AppHandle<R>) -> Result<Option<Vec<Value>>> {
    follow::start(&app);
    crate::blocking(|| temporary::list(&ls_core::config_dir())).await
}

/// What was recorded of the file of one of them, by its `key`.
#[tauri::command]
async fn temporary_file(key: String) -> Result<Value> {
    crate::blocking(move || temporary::about(&key)).await
}

/// Opens the file of one of them, by its `key`, in the user's text editor.
#[tauri::command]
async fn temporary_open(key: String) -> Result<()> {
    crate::blocking(move || {
        crate::findings::edit(&temporary::to_open(&ls_core::config_dir(), &key)?)
            .map_err(|_| err(Kind::Unavailable, "The file could not be opened."))
    })
    .await
}

/// Takes one of them out of its file, by its `key`, when the user said so. Fails when it is not sure what to take out.
#[tauri::command]
async fn temporary_remove(key: String) -> Result<()> {
    crate::blocking(move || temporary::remove(&ls_core::config_dir(), &key)).await
}

/// Hides these from the list, or shows them again with `on` false. The recordings stay as they are.
#[tauri::command]
async fn temporary_dismiss(keys: Vec<String>, on: bool) -> Result<()> {
    crate::blocking(move || temporary::dismiss(&ls_core::config_dir(), &keys, on)).await
}

/// The marks of the recordings that the user has looked at, as [`recordings_look`] was given them.
#[tauri::command]
async fn recordings_looked() -> Result<Vec<String>> {
    crate::blocking(|| Ok(Store::at(&ls_core::config_dir()).looked())).await
}

#[tauri::command]
async fn recordings_look(marks: Vec<String>) -> Result<()> {
    crate::blocking(move || {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0, |d| d.as_millis() as u64);
        let kept = Store::open(&ls_core::config_dir()).and_then(|mut s| s.look(&marks, now));
        kept.map_err(|_| {
            err(
                Kind::Unavailable,
                "This could not be saved on this computer.",
            )
        })
    })
    .await
}

/// `GET /v1/recordings/{id}`: one recording's lines, a page at a time from its end back. `before` is the `next` of
/// the page before; without it, the newest page. `after`: from there on instead, the `end` of what was read before, so that
/// a recording that goes on is not read again from its beginning.
#[tauri::command]
async fn recording_page(
    session: State<'_, Arc<Session>>,
    id: String,
    before: Option<i64>,
    after: Option<i64>,
) -> Result<Value> {
    let session = session.inner().clone();
    crate::blocking(move || {
        if local::is_here(&id) {
            return match after {
                Some(after) => local::rest(&id, after.try_into().unwrap_or(0)),
                None => local::page(&id, before.and_then(|b| b.try_into().ok())),
            };
        }
        let id = public_id(&id)?;
        let page = match after {
            Some(after) => request(&session, &format!("/v1/recordings/{id}?after={after}"))?,
            None => {
                let before = before.unwrap_or(i64::MAX).max(1);
                request(&session, &format!("/v1/recordings/{id}?before={before}"))?
            }
        };
        Ok(with_end(page, after))
    })
    .await
}

/// The page of a recording on this computer that last tells of this secret. None when it is not here or does not say.
#[tauri::command]
async fn recording_about(
    id: String,
    conversation: Option<String>,
    secret: local::Secret,
) -> Result<Option<Value>> {
    crate::blocking(move || local::about(&id, conversation.as_deref(), &secret)).await
}

/// The server's page, with how many lines of the recording come before what follows it.
fn with_end(mut page: Value, after: Option<i64>) -> Value {
    let lines = page["body"]
        .as_str()
        .map_or(0, |b| b.lines().count() as i64);
    let begins = after.or(page["next"].as_i64()).unwrap_or(0);
    page["end"] = (begins + lines).into();
    page
}

/// A server public id is a prefix and base62 (`se_...`, `rec_...`, `rcc_...`), so it is safe in a path. Anything else is
/// refused rather than put in a URL.
fn public_id(id: &str) -> Result<&str> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    ok.then_some(id)
        .ok_or_else(|| err(Kind::BadRequest, "That is not a valid id."))
}

/// Asks the server and reads the answer as JSON. It blocks.
fn request(session: &Session, path: &str) -> Result<Value> {
    let answer = api::send(session, "GET", path, None)?;
    interpret(answer.status, &answer.body)
}

/// Turns the server's answer into JSON for the window, or a message for the user. The body is never shown to the user:
/// a failed request gives a fixed message, so a server error cannot leak through it.
fn interpret(status: u16, body: &str) -> Result<Value> {
    match status {
        200 => serde_json::from_str(body)
            .map_err(|_| err(Kind::Unavailable, "Agent Audit could not be read.")),
        401 => Err(crate::error::signed_out()),
        403 => Err(err(Kind::Denied, "You do not have access to Agent Audit.")),
        404 => Err(err(Kind::BadRequest, "That is no longer here.")),
        _ => Err(err(Kind::Unavailable, "Agent Audit could not be loaded.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_public_id_goes_into_a_path() {
        assert_eq!(public_id("rec_12ab").unwrap(), "rec_12ab");
        assert_eq!(public_id("rcc_9").unwrap(), "rcc_9");
        for bad in ["", "a/b", "a?x=1", "a b", "a..b", &"x".repeat(65)] {
            assert_eq!(public_id(bad).unwrap_err().kind, Kind::BadRequest);
        }
    }

    #[test]
    fn what_is_looked_for_is_encoded_and_cannot_ask_for_more() {
        assert_eq!(Looking::default().query(), "");
        let looking: Looking = serde_json::from_str(
            r#"{"q":"a b&computer=x","did":"site,file","agent":"Codex\nCursor","project":""}"#,
        )
        .unwrap();
        assert_eq!(
            looking.query(),
            "&q=a+b%26computer%3Dx&did=site%2Cfile&agent=Codex%0ACursor"
        );
        assert!(serde_json::from_str::<Looking>(r#"{"computer":"x"}"#).is_err());
    }

    #[test]
    fn a_page_says_where_the_next_lines_begin() {
        let page = |next: Value| serde_json::json!({ "body": "a\nb\n", "next": next });
        assert_eq!(with_end(page(7.into()), None)["end"], 9);
        assert_eq!(with_end(page(Value::Null), None)["end"], 2);
        // From the start on, `next` is what comes after it.
        assert_eq!(with_end(page(12.into()), Some(10))["end"], 12);
        let nothing = serde_json::json!({ "body": "", "next": null });
        assert_eq!(with_end(nothing, Some(10))["end"], 10);
    }

    #[test]
    fn the_answer_is_json_on_ok_and_a_fixed_message_otherwise() {
        assert_eq!(interpret(200, "[]").unwrap(), serde_json::json!([]));
        assert_eq!(
            interpret(200, r#"{"id":"rec_1"}"#).unwrap()["id"],
            serde_json::json!("rec_1")
        );
        // A body that is not JSON does not reach the user.
        assert_eq!(
            interpret(200, "not json").unwrap_err().kind,
            Kind::Unavailable
        );
        assert_eq!(interpret(401, "{}").unwrap_err().kind, Kind::SignedOut);
        assert_eq!(interpret(403, "{}").unwrap_err().kind, Kind::Denied);
        assert_eq!(interpret(404, "{}").unwrap_err().kind, Kind::BadRequest);
        // No server body is carried in the message.
        let e = interpret(500, "secret-ish detail").unwrap_err();
        assert_eq!(e.kind, Kind::Unavailable);
        assert!(!e.message.contains("secret-ish"));
    }
}
