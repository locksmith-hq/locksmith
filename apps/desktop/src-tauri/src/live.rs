//! Live updates: one stream to the server (`GET /v1/live/stream`) for the whole app. It says what changed, never what
//! it became; the menu bar and the open page then read again. Nothing asks on a timer.

use crate::error::{Kind, Result};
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

/// Reads one stream until it ends or `tell` says to stop. `Ok(false)`: this server has no stream.
fn read(session: &Session, tell: &mut dyn FnMut(Event) -> bool) -> Result<bool> {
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
        let Ok(resp) = req.send() else {
            tell(Event::Offline);
            return Ok(true);
        };
        return match resp.status().as_u16() {
            200 => {
                for line in BufReader::new(resp)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    if let Some(e) = parse(&line)
                        && !tell(e)
                    {
                        break;
                    }
                }
                Ok(true)
            }
            401 if !fresh => {
                fresh = true;
                continue;
            }
            404 => {
                // Reachable, but without live updates: read once now, and again when asked to.
                tell(Event::Open);
                Ok(false)
            }
            _ => {
                tell(Event::Offline);
                Ok(true)
            }
        };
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
        let ended = read(session, &mut |e| {
            opened |= e == Event::Open;
            if current() {
                tell(e);
            }
            current()
        });
        if !current() {
            return;
        }
        match ended {
            Ok(true) => {}
            Ok(false) => return,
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

    #[test]
    fn says_what_changed_and_opens_again_when_it_ends() {
        let server = Server::start();
        let first = "data: {\"v\":1,\"topics\":[]}\n\n: still here\n\ndata: {\"v\":1,\"topics\":[\"approvals\"]}\n\n";
        let second = "data: {\"v\":1,\"topics\":[]}\n\n";
        server.answer(PATH, &[(200, first), (200, second)]);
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
    fn a_server_without_live_updates_is_read_once() {
        let server = Server::start();
        server.answer(PATH, &[(404, "{}")]);
        assert_eq!(told(&server.signed_in(), 9), [Event::Open]);
    }

    #[test]
    fn an_error_is_offline_and_then_it_tries_again() {
        let server = Server::start();
        server.answer(PATH, &[(503, "{}"), (404, "{}")]);
        assert_eq!(told(&server.signed_in(), 9), [Event::Offline, Event::Open]);
    }

    #[test]
    fn a_refused_token_is_renewed_once() {
        let server = Server::start();
        server.answer(PATH, &[(401, "{}"), (404, "{}")]);
        assert_eq!(told(&server.signed_in(), 9), [Event::Open]);
        assert!(server.last(PATH).contains("Bearer at-2"));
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
