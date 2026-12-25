//! The window's way to the Locksmith API. The window names a path; the server's address, the workspace and the access
//! token are added here, so no token ever reaches the window.
//!
//! Only what [`allowed`] lists can be asked for. Reads carry names and states, never a value. What needs more than a
//! click (approving a call, moving a key) is not here: `presence` and `findings` do it in Rust through [`send`].

use crate::error::{Kind, Result, err};
use crate::session::{Pass, Session};
use serde::Serialize;
use sha2::Digest;
use std::io::Read;
use url::Url;

/// Largest answer handed to the window.
const MAX_ANSWER: u64 = 8 * 1024 * 1024;

/// What `GET` may read, with everything below it.
const READ: &[&str] = &[
    "/v1/agent-approvals",
    "/v1/agent-grants",
    "/v1/agent-profiles",
    "/v1/agent-sessions",
    "/v1/agents",
    "/v1/audit/events",
    "/v1/entitlements",
    "/v1/me",
    "/v1/orgs",
    "/v1/projects",
    "/v1/secrets",
];

/// What `POST` may do, on one item: a list, then what is done to the item.
const ACT: &[(&str, &str)] = &[
    ("/v1/agent-approvals/", "/deny"),
    ("/v1/agent-sessions/", "/revoke"),
];

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The JSON text; empty when the server sent nothing.
    pub body: String,
}

/// `path` as the server will read it (dots resolved), when the window may ask for it.
fn allowed(method: &str, path: &str) -> Option<String> {
    if !path.starts_with("/v1/") {
        return None;
    }
    let url = Url::parse("http://api.invalid").ok()?.join(path).ok()?;
    let p = url.path();
    // An encoded slash or dot could mean one thing here and another at the server.
    if url.host_str() != Some("api.invalid") || p.contains('%') || p.contains("//") {
        return None;
    }
    let yes = match method {
        "GET" => READ.iter().any(|r| {
            p.strip_prefix(r)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }),
        "POST" => ACT.iter().any(|(list, act)| {
            p.strip_prefix(list)
                .and_then(|rest| rest.strip_suffix(act))
                .is_some_and(|id| !id.is_empty() && !id.contains('/'))
        }),
        _ => false,
    };
    yes.then(|| match url.query() {
        Some(q) => format!("{p}?{q}"),
        None => p.to_owned(),
    })
}

/// One request as the signed-in user. For the parts of the app written in Rust; `path` is theirs, not the window's.
/// An access token the server refuses is renewed once.
pub fn send(session: &Session, method: &str, path: &str, body: Option<&str>) -> Result<Answer> {
    let http = crate::http::Http::new()?;
    let once = |pass: &Pass| -> Result<Answer> {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| err(Kind::BadRequest, "Unknown request."))?;
        let mut req = http
            .0
            .request(method, format!("{}{path}", pass.server))
            .headers(pass.headers()?)
            .header("accept", "application/json");
        // Who the user is and which workspaces they have must be readable after they lost the one shown.
        let own = matches!(path.split('?').next(), Some("/v1/me" | "/v1/orgs"));
        if let Some(w) = pass.workspace.as_ref().filter(|_| !own) {
            req = req.header("x-locksmith-org", w);
        }
        // The cloud API's edge signs each request and needs the hash of its body, an empty one too; others ignore it.
        let hash: String = sha2::Sha256::digest(body.unwrap_or_default().as_bytes())
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        req = req.header("x-amz-content-sha256", hash);
        if let Some(b) = body {
            req = req
                .header("content-type", "application/json")
                .body(b.to_owned());
        }
        let offline = |_| {
            err(
                Kind::Unavailable,
                format!("Could not reach Locksmith at {}.", pass.server),
            )
        };
        let resp = req.send().map_err(offline)?;
        let status = resp.status().as_u16();
        let mut text = String::new();
        resp.take(MAX_ANSWER)
            .read_to_string(&mut text)
            .map_err(|_| err(Kind::Unavailable, "Locksmith's answer could not be read."))?;
        Ok(Answer { status, body: text })
    };
    let first = once(&session.pass(false)?)?;
    if first.status == 401 {
        return once(&session.pass(true)?);
    }
    Ok(first)
}

/// A request of the window.
pub fn from_window(
    session: &Session,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Answer> {
    let path = allowed(method, path)
        .ok_or_else(|| err(Kind::BadRequest, "The app's window may not ask for that."))?;
    send(session, method, &path, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::tests::{Mem, Server};

    #[test]
    fn the_window_reads_names_and_does_two_things() {
        for (m, p) in [
            ("GET", "/v1/me"),
            ("GET", "/v1/agent-approvals?state=open"),
            ("GET", "/v1/projects/prj_1/environments/env_1/secrets"),
            ("POST", "/v1/agent-approvals/apr_1/deny"),
            ("POST", "/v1/agent-sessions/ses_1/revoke"),
        ] {
            assert_eq!(allowed(m, p).as_deref(), Some(p), "{m} {p}");
        }
    }

    #[test]
    fn the_window_cannot_approve_or_get_a_credential_or_leave_the_api() {
        for (m, p) in [
            ("POST", "/v1/agent-approvals/apr_1/approve"),
            ("POST", "/v1/agent-approvals/x/approve/../deny/../approve"),
            ("POST", "/v1/agent-approvals/a%2fapprove%3f/deny"),
            ("POST", "/v1/agent-approvals//deny"),
            ("POST", "/v1/agents"),
            ("POST", "/v1/agents/agt_1/enrollment-secret"),
            ("POST", "/v1/agent-tokens"),
            ("GET", "/v1/oauth/consent"),
            ("GET", "/v1/me/../oauth/consent"),
            ("GET", "/v1/meow"),
            ("GET", "/internal/v1/agent-access"),
            ("GET", "/v1/../internal/v1/agent-access"),
            ("GET", "//evil.example/v1/me"),
            ("GET", "https://evil.example/v1/me"),
            ("GET", "@evil.example/v1/me"),
            ("DELETE", "/v1/projects/prj_1"),
            ("get", "/v1/me"),
        ] {
            assert_eq!(allowed(m, p), None, "{m} {p}");
        }
    }

    #[test]
    fn a_request_carries_the_token_and_the_workspace() {
        let server = Server::start();
        let session = server.signed_in();
        session.choose_workspace("org_1").unwrap();
        for (path, names_it) in [("/v1/agents", true), ("/v1/me", false), ("/v1/orgs", false)] {
            let a = from_window(&session, "GET", path, None).unwrap();
            assert_eq!(a.status, 200);
            let seen = server.last(path);
            // Twice: a hosted server's edge puts its own signature in `authorization`.
            assert!(seen.contains("\r\nauthorization: Bearer at-1"), "{seen}");
            assert!(
                seen.contains("\r\nx-locksmith-authorization: Bearer at-1"),
                "{seen}"
            );
            assert_eq!(seen.contains("x-locksmith-org: org_1"), names_it, "{seen}");
            // The hash of no body.
            assert!(
                seen.contains("x-amz-content-sha256: e3b0c44298fc1c14"),
                "{seen}"
            );
        }
    }

    #[test]
    fn a_refused_token_is_renewed_once() {
        let server = Server::start();
        server.answer("/v1/orgs", &[(401, "{}"), (200, "[]")]);
        let a = from_window(&server.signed_in(), "GET", "/v1/orgs", None).unwrap();
        assert_eq!(a.status, 200);
        assert!(server.last("/v1/orgs").contains("Bearer at-2"));
        server.answer("/v1/orgs", &[(401, "{}"), (401, "{}"), (200, "[]")]);
        let a = from_window(&server.signed_in(), "GET", "/v1/orgs", None).unwrap();
        assert_eq!(a.status, 401);
    }

    #[test]
    fn a_body_is_sent_with_its_hash() {
        let server = Server::start();
        let path = "/v1/agent-approvals/apr_1/deny";
        from_window(&server.signed_in(), "POST", path, Some("{}")).unwrap();
        let seen = server.last(path);
        assert!(seen.starts_with("POST "));
        assert!(seen.contains(
            "x-amz-content-sha256: 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        ));
        assert!(seen.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn nothing_is_sent_when_nobody_is_signed_in_or_the_path_is_refused() {
        let nobody = Session::new(Mem::default());
        let e = from_window(&nobody, "GET", "/v1/me", None).unwrap_err();
        assert_eq!(e.kind, Kind::SignedOut);
        let e = from_window(&nobody, "GET", "/v1/oauth/token", None).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest);
    }
}
