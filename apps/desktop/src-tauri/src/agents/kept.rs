//! Whether a workspace keeps the hooks on. Owners and admins decide that in the console; here it is read for all of the
//! user's workspaces at once, so choosing another one does not end it.

use crate::api;
use crate::session::Session;
use serde::Deserialize;
use std::time::Duration;

/// It is read when the server says that something changed, and this often in any case: not every server says it.
const AGAIN: Duration = Duration::from_secs(6 * 60 * 60);
/// After a read that failed.
pub const SOON: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Page {
    items: Vec<Workspace>,
}

#[derive(Deserialize)]
struct Workspace {
    name: String,
    /// A server from before this has none.
    #[serde(default)]
    agent_hooks_required: bool,
}

/// The name of a workspace that keeps them on. None when that could not be read: then what was known stays.
pub fn by(session: &Session) -> Option<Option<String>> {
    let who = session.view().ok().filter(|v| v.signed_in)?.server;
    let answer = api::send(session, "GET", "/v1/orgs?limit=100", None).ok()?;
    let page: Page = serde_json::from_str(&answer.body)
        .ok()
        .filter(|_| answer.status == 200)?;
    // The user may have signed out, or in somewhere else, meanwhile.
    session
        .view()
        .ok()
        .filter(|v| v.signed_in && v.server == who)?;
    Some(
        page.items
            .into_iter()
            .find(|w| w.agent_hooks_required)
            .map(|w| w.name),
    )
}

/// How long until it is read again. While nobody is signed in there is nothing to read; a sign-in is heard.
pub fn wait(session: &Session, known: bool) -> Duration {
    if known || !session.view().is_ok_and(|v| v.signed_in) {
        AGAIN
    } else {
        SOON
    }
}

/// Whether what the server said changed (a `live` event; no topics: anything) can change the answer.
pub fn touches(topics: &str) -> bool {
    serde_json::from_str::<Vec<String>>(topics)
        .is_ok_and(|t| t.is_empty() || t.iter().any(|t| t == "access"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{Mem, Server};

    const PATH: &str = "/v1/orgs";

    #[test]
    fn any_workspace_of_the_user_can_keep_them_on() {
        let server = Server::start();
        let session = server.signed_in();
        session.choose_workspace("org_mine").unwrap();
        let old = r#"{"items":[{"id":"org_mine","name":"Mine","role":"owner"}]}"#;
        let kept = r#"{"items":[{"id":"org_mine","name":"Mine","agent_hooks_required":false},
            {"id":"org_acme","name":"Acme","agent_hooks_required":true}]}"#;
        for (status, body, expected) in [
            (200, old, Some(None)),
            (200, kept, Some(Some("Acme".to_owned()))),
            // Not known: not the same as nobody.
            (503, kept, None),
            (200, "<html>", None),
        ] {
            server.answer(PATH, &[(status, body)]);
            let found = by(&session);
            assert_eq!(found, expected, "{status} {body}");
            // A read that failed is tried again soon: on a server that tells no changes nothing else would.
            let soon = expected.is_none();
            assert_eq!(wait(&session, found.is_some()) == SOON, soon, "{status}");
        }
    }

    #[test]
    fn nobody_signed_in_is_not_known() {
        let session = Session::new(Mem::default());
        assert_eq!(by(&session), None);
        assert_eq!(wait(&session, false), AGAIN);
    }

    #[test]
    fn it_is_read_again_when_access_changed_or_anything_may_have() {
        assert!(touches("[]") && touches(r#"["inbox","access"]"#));
        assert!(!touches(r#"["sessions"]"#) && !touches("null"));
    }
}
