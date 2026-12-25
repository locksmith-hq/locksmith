//! Live updates: one stream to the server (`GET /v1/live/stream`) for the whole app. It says what changed, never what
//! it became; the menu bar and the open page then read again. Nothing asks on a timer.

use crate::error::{Kind, Result, err};
use crate::session::Session;
use secrecy::ExposeSecret;
use serde::Deserialize;
use std::io::{BufRead, BufReader};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const FIRST_WAIT: Duration = Duration::from_secs(2);
const LONGEST_WAIT: Duration = Duration::from_secs(60);

/// What the stream tells the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// It is open: read everything again, whatever was missed.
    Open,
    /// These things changed.
    Changed(Vec<String>),
    /// The user is no longer in the workspace shown, or it is gone.
    NoWorkspace,
    /// The server cannot be reached.
    Offline,
    /// Nobody is signed in, or the sign-in ended.
    SignedOut,
}

#[derive(Deserialize)]
struct Message {
    topics: Vec<String>,
}

fn parse(line: &str) -> Option<Event> {
    let m: Message = serde_json::from_str(line.strip_prefix("data:")?.trim()).ok()?;
    Some(if m.topics.is_empty() {
        Event::Open
    } else {
        Event::Changed(m.topics)
    })
}

/// How one try at the stream ended.
enum Ended {
    /// It closed or failed: open it again.
    Closed,
    /// This server has no stream.
    None,
}

/// Whether the server offers a stream, as `live_updates` of `GET /v1/me` says it.
fn offered(session: &Session) -> Result<bool> {
    let me = crate::api::send(session, "GET", "/v1/me", None)?;
    let me: serde_json::Value = serde_json::from_str(&me.body)
        .ok()
        .filter(|_| me.status == 200)
        .ok_or_else(|| err(Kind::Unavailable, "Locksmith did not answer."))?;
    Ok(me["live_updates"] == "stream")
}

/// Reads one stream until it ends or is no longer `current`.
fn read(
    session: &Session,
    tell: &mut dyn FnMut(Event),
    current: &dyn Fn() -> bool,
) -> Result<Ended> {
    if !offered(session)? {
        // Reachable, but without live updates: read once now, and again when asked to.
        tell(Event::Open);
        return Ok(Ended::None);
    }
    let http = crate::http::Http::open_ended()?;
    let mut fresh = false;
    loop {
        let pass = session.pass(fresh)?;
        let mut req = http
            .0
            .get(format!("{}/v1/live/stream", pass.server))
            .bearer_auth(pass.token.expose_secret())
            .header("accept", "text/event-stream");
        if let Some(w) = &pass.workspace {
            req = req.header("x-locksmith-org", w);
        }
        let status = match req.send() {
            Ok(resp) if resp.status() == 200 => {
                let lines = BufReader::new(resp).lines();
                for line in lines.map_while(std::result::Result::ok) {
                    // Asked on the keep-alive lines too, so a replaced stream closes within seconds.
                    if !current() {
                        break;
                    }
                    if let Some(e) = parse(&line) {
                        tell(e);
                    }
                }
                return Ok(Ended::Closed);
            }
            Ok(resp) => resp.status().as_u16(),
            Err(_) => 0,
        };
        if status == 401 && !fresh {
            fresh = true;
            continue;
        }
        tell(if status == 404 {
            Event::NoWorkspace
        } else {
            Event::Offline
        });
        return Ok(Ended::Closed);
    }
}

/// The app's one stream. Starting it over (the user signed in or out, or chose another workspace) leaves the old one to
/// end by itself: from then on nothing it hears is passed on.
#[derive(Default)]
pub struct Live(Arc<AtomicU64>);

impl Live {
    pub fn restart(&self, session: Arc<Session>, tell: impl Fn(Event) + Send + 'static) {
        let mine = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        let latest = self.0.clone();
        std::thread::spawn(move || {
            follow(&session, FIRST_WAIT, &tell, &|| {
                latest.load(Ordering::SeqCst) == mine
            });
        });
    }
}

/// Keeps a stream open until it is no longer `current`, nobody is signed in, or the server turns out to have none.
fn follow(
    session: &Session,
    first_wait: Duration,
    tell: &dyn Fn(Event),
    current: &dyn Fn() -> bool,
) {
    let mut wait = first_wait;
    while current() {
        let mut opened = false;
        let ended = read(
            session,
            &mut |e| {
                opened |= e == Event::Open;
                if current() {
                    tell(e);
                }
            },
            current,
        );
        if !current() {
            return;
        }
        match ended {
            Ok(Ended::Closed) => {}
            Ok(Ended::None) => return,
            Err(e) if e.kind == Kind::SignedOut => return tell(Event::SignedOut),
            Err(_) => tell(Event::Offline),
        }
        if opened {
            wait = first_wait;
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{Mem, Server};
    use std::cell::RefCell;

    const PATH: &str = "/v1/live/stream";

    /// Everything told until `n` events came (or the stream gave up).
    fn told(session: &Session, n: usize) -> Vec<Event> {
        let seen = RefCell::new(Vec::new());
        follow(
            session,
            Duration::from_millis(1),
            &|e| seen.borrow_mut().push(e),
            &|| seen.borrow().len() < n,
        );
        seen.into_inner()
    }

    const YES: &str = r#"{"live_updates":"stream"}"#;

    fn server(stream: &[(u16, &str)]) -> Server {
        let server = Server::start();
        server.answer("/v1/me", &[(200, YES)]);
        server.answer(PATH, stream);
        server
    }

    const OPEN: &str = "data: {\"v\":1,\"topics\":[]}\n\n";

    #[test]
    fn says_what_changed_and_opens_again_when_it_ends() {
        let first =
            format!("{OPEN}: still here\n\ndata: {{\"v\":1,\"topics\":[\"approvals\"]}}\n\n");
        let server = server(&[(200, &first), (200, OPEN)]);
        assert_eq!(
            told(&server.signed_in(), 3),
            [
                Event::Open,
                Event::Changed(vec!["approvals".into()]),
                Event::Open
            ]
        );
    }

    #[test]
    fn a_server_without_a_stream_is_read_once_and_never_asked_for_one() {
        for me in [r#"{"live_updates":null}"#, r#"{"live_updates":"ticket"}"#] {
            let server = Server::start();
            server.answer("/v1/me", &[(200, me)]);
            assert_eq!(told(&server.signed_in(), 9), [Event::Open]);
            assert_eq!(server.last(PATH), "");
        }
    }

    #[test]
    fn a_lost_workspace_or_an_error_is_said_and_then_it_tries_again() {
        let server = server(&[(404, "{}"), (503, "{}"), (200, OPEN)]);
        assert_eq!(
            told(&server.signed_in(), 3),
            [Event::NoWorkspace, Event::Offline, Event::Open]
        );
    }

    #[test]
    fn a_server_that_fails_is_offline() {
        let server = server(&[(200, OPEN)]);
        server.answer("/v1/me", &[(502, "<html>"), (200, YES)]);
        assert_eq!(told(&server.signed_in(), 2), [Event::Offline, Event::Open]);
    }

    #[test]
    fn a_refused_token_is_renewed_once() {
        let server = server(&[(401, "{}"), (200, OPEN)]);
        assert_eq!(told(&server.signed_in(), 1), [Event::Open]);
        assert!(server.last(PATH).contains("Bearer at-2"));
    }

    #[test]
    fn a_replaced_stream_closes_on_its_next_keep_alive_line() {
        let server = server(&[(200, ": still here\n: still here\n")]);
        let asked = std::cell::Cell::new(0);
        let current = || {
            asked.set(asked.get() + 1);
            asked.get() < 2
        };
        let heard = RefCell::new(Vec::new());
        follow(
            &server.signed_in(),
            Duration::from_secs(60),
            &|e| heard.borrow_mut().push(e),
            &current,
        );
        assert_eq!(*heard.borrow(), []);
    }

    #[test]
    fn nobody_signed_in_ends_it() {
        assert_eq!(told(&Session::new(Mem::default()), 9), [Event::SignedOut]);
    }

    #[test]
    fn a_line_that_is_not_a_message_is_nothing() {
        for line in ["", ": keep-alive", "event: x", "data: nope", "data: {}"] {
            assert_eq!(parse(line), None, "{line}");
        }
    }
}
